// Encrypted full-backup format: round trips, metadata confidentiality, and
// tamper/corruption rejection.

import test from 'node:test';
import assert from 'node:assert/strict';
import {
  BackupError,
  BACKUP_FORMAT,
  BACKUP_KDF_PARAMS,
  BACKUP_VERSION,
  decryptBackup,
  encryptBackup,
  validateBackupPayload,
  type BackupPayload,
} from '../src/shared/backup';
import { fromBase64, toBase64 } from '../src/shared/bytes';
import { generateEd25519Material } from '../src/shared/keys';
import {
  normalizeCustomKeepassHelperId,
} from '../src/shared/keepass';
import { MAX_BACKUP_FILE_BYTES } from '../src/shared/protocol';
import {
  createVaultRecord,
  sealPrivateKey,
  validateVaultRecord,
  type StoredKey,
} from '../src/vault/vault';

const PASSWORD = 'correct horse battery staple';

function expectBackupError(code: string) {
  return (error: unknown): boolean => {
    assert.ok(error instanceof BackupError, `expected BackupError, got ${String(error)}`);
    assert.equal(error.code, code);
    return true;
  };
}

async function makePayload(): Promise<BackupPayload> {
  const { record, masterKey } = await createVaultRecord(PASSWORD);
  const material = await generateEd25519Material();
  const base: Omit<StoredKey, 'sealedPrivateKey'> = {
    id: 'key-1',
    name: 'Backup test key',
    algorithm: material.algorithm,
    publicBlob: toBase64(material.publicBlob),
    fingerprint: 'SHA256:backup-test-key',
    createdAt: 123456789,
    privateKeyFormat: 'jwk',
  };
  const stored: StoredKey = {
    ...base,
    sealedPrivateKey: await sealPrivateKey(
      { format: 'jwk', privateJwk: material.privateJwk },
      masterKey,
      record.kdf,
      base,
    ),
  };
  const vault = validateVaultRecord({
    ...record,
    keys: [stored],
    hostMappings: [{
      fingerprint: 'SHA256:backup-host',
      keyType: 'ssh-ed25519',
      label: 'Backup server',
      keyIds: ['key-1'],
    }],
    settings: {
      alwaysConfirmSelection: false,
      allowForwarding: true,
      unboundPolicy: 'offer-all',
      selectionTimedMinutes: 60,
      decryptionTimedMinutes: 15,
    },
  });
  const customId = normalizeCustomKeepassHelperId('bfmglfdehkodoiinbclgoppembjfgjkj');
  assert.equal(customId.ok, true);
  return {
    vault,
    preferences: {
      version: 1,
      keepassHelperExtensionId: customId.ok ? customId.value : null,
      autoLockEnabled: true,
    },
  };
}

test('encrypted backup round-trips all data without exposing metadata', { timeout: 60_000 }, async () => {
  const payload = await makePayload();
  const first = await encryptBackup(payload, PASSWORD);
  assert.match(first.filename, /^libre-ssh-agent-backup-\d{4}-\d{2}-\d{2}\.json$/);
  assert.ok(first.content.length <= MAX_BACKUP_FILE_BYTES);

  const envelope = JSON.parse(first.content);
  assert.equal(envelope.format, BACKUP_FORMAT);
  assert.equal(envelope.version, BACKUP_VERSION);
  assert.equal(envelope.kdf.algorithm, BACKUP_KDF_PARAMS.algorithm);
  assert.equal(envelope.kdf.memoryKiB, BACKUP_KDF_PARAMS.memoryKiB);
  assert.equal(envelope.kdf.iterations, BACKUP_KDF_PARAMS.iterations);
  assert.equal(envelope.cipher.algorithm, 'aes-256-gcm');
  assert.equal(fromBase64(envelope.cipher.iv).length, 12);

  // The outer envelope is not readable metadata.
  const serialized = first.content;
  for (const secret of [
    'Backup test key',
    'Backup server',
    'SHA256:backup-test-key',
    'SHA256:backup-host',
    'bfmglfdehkodoiinbclgoppembjfgjkj',
    payload.vault.keys[0].publicBlob,
  ]) {
    assert.equal(serialized.includes(secret), false, `envelope must not expose ${secret}`);
  }
  assert.equal(serialized.includes(PASSWORD), false);

  const decrypted = await decryptBackup(first.content, PASSWORD);
  assert.deepEqual(decrypted, payload);

  // Every export gets fresh KDF salt and IV, so the ciphertext differs.
  const second = await encryptBackup(payload, PASSWORD);
  const other = JSON.parse(second.content);
  assert.notEqual(other.kdf.salt, envelope.kdf.salt);
  assert.notEqual(other.cipher.iv, envelope.cipher.iv);
  assert.notEqual(other.cipher.ciphertext, envelope.cipher.ciphertext);
  assert.deepEqual(await decryptBackup(second.content, PASSWORD), payload);
});

test('backup rejects wrong passwords, tampering, and malformed envelopes', { timeout: 60_000 }, async () => {
  const payload = await makePayload();
  const exported = await encryptBackup(payload, PASSWORD);
  const envelope = JSON.parse(exported.content);

  await assert.rejects(decryptBackup(exported.content, 'wrong password entirely'), expectBackupError('wrong-password-or-corrupt'));
  await assert.rejects(decryptBackup(exported.content, ''), expectBackupError('invalid-password'));
  await assert.rejects(decryptBackup(exported.content, 'x'.repeat(1025)), expectBackupError('invalid-password'));

  // Ciphertext tampering fails authentication.
  const cipherBytes = fromBase64(envelope.cipher.ciphertext, MAX_BACKUP_FILE_BYTES);
  cipherBytes[Math.floor(cipherBytes.length / 2)] ^= 0x01;
  const tamperedCipher = JSON.parse(exported.content);
  tamperedCipher.cipher.ciphertext = toBase64(cipherBytes);
  await assert.rejects(decryptBackup(JSON.stringify(tamperedCipher), PASSWORD), expectBackupError('wrong-password-or-corrupt'));

  // IV and creation-time header fields are bound into the AAD.
  const tamperedIv = JSON.parse(exported.content);
  const iv = fromBase64(envelope.cipher.iv);
  iv[0] ^= 0x01;
  tamperedIv.cipher.iv = toBase64(iv);
  await assert.rejects(decryptBackup(JSON.stringify(tamperedIv), PASSWORD), expectBackupError('wrong-password-or-corrupt'));

  const tamperedTime = JSON.parse(exported.content);
  tamperedTime.createdAt = new Date(Date.parse(envelope.createdAt) + 1000).toISOString();
  await assert.rejects(decryptBackup(JSON.stringify(tamperedTime), PASSWORD), expectBackupError('wrong-password-or-corrupt'));

  const weakenedKdf = JSON.parse(exported.content);
  weakenedKdf.kdf.memoryKiB = 1024;
  await assert.rejects(decryptBackup(JSON.stringify(weakenedKdf), PASSWORD), expectBackupError('invalid-backup'));

  const unsupported = JSON.parse(exported.content);
  unsupported.version = BACKUP_VERSION + 1;
  await assert.rejects(decryptBackup(JSON.stringify(unsupported), PASSWORD), expectBackupError('unsupported-backup-version'));

  await assert.rejects(decryptBackup('not json', PASSWORD), expectBackupError('invalid-backup'));
  await assert.rejects(decryptBackup(JSON.stringify({ format: 'other' }), PASSWORD), expectBackupError('invalid-backup'));
  await assert.rejects(decryptBackup('', PASSWORD), expectBackupError('invalid-backup'));
  await assert.rejects(decryptBackup('x'.repeat(MAX_BACKUP_FILE_BYTES + 1), PASSWORD), expectBackupError('backup-too-large'));
});

test('backup validation rejects invalid vault and preference data and ignores legacy queries', async () => {
  const payload = await makePayload();

  assert.throws(
    () => validateBackupPayload({ ...payload, preferences: { version: 1, keepassHelperExtensionId: 'bad' } }),
    expectBackupError('invalid-backup'),
  );
  assert.throws(
    () => validateBackupPayload({ ...payload, preferences: { version: 2, keepassHelperExtensionId: null } }),
    expectBackupError('invalid-backup'),
  );
  const legacy = validateBackupPayload({
    ...payload,
    keepassQueries: { version: 1, master: 'Vault master entry', keys: { 'key-1': 'Backup key entry' } },
  });
  assert.deepEqual(legacy, payload, 'legacy query data is ignored');
  assert.throws(
    () => validateBackupPayload({
      ...payload,
      vault: { ...payload.vault, keys: 'not-an-array' },
    }),
    expectBackupError('invalid-backup'),
  );
  assert.throws(
    () => validateBackupPayload({ ...payload, vault: undefined }),
    expectBackupError('invalid-backup'),
  );
  assert.throws(
    () => validateBackupPayload({
      ...payload,
      preferences: {
        version: 1,
        keepassHelperExtensionId: null,
        autoLockEnabled: 'yes',
      },
    }),
    expectBackupError('invalid-backup'),
  );

  // Backups created before auto-lock existed remain importable with the
  // safer default of disabled.
  const legacyPreferences = validateBackupPayload({
    ...payload,
    preferences: { version: 1, keepassHelperExtensionId: null },
  });
  assert.deepEqual(legacyPreferences.preferences, {
    version: 1,
    keepassHelperExtensionId: null,
    autoLockEnabled: false,
  });

  await assert.rejects(
    encryptBackup({
      ...payload,
      preferences: { version: 1, keepassHelperExtensionId: 'bad', autoLockEnabled: false },
    }, PASSWORD),
    expectBackupError('invalid-backup'),
  );
});
