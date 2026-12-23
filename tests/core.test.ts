import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, randomBytes, sign as signData } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import {
  asBufferSource,
  concatBytes,
  fromBase64,
  fromBase64Url,
  toBase64,
  toBase64Url,
  utf8Encode,
} from '../src/shared/bytes';
import {
  mpint,
  mpintFromBigInt,
  parseSignatureBlob,
  Reader,
  signatureBlob,
  sshString,
  uint32,
  unsignedBytesToBigInt,
  WireError,
} from '../src/shared/ssh-wire';
import {
  ed25519PublicBlob,
  fingerprint,
  generateEcdsaP384Material,
  generateEd25519Material,
  generateRsaMaterial,
  importSigningKey,
  publicBlobFromJwk,
  publicKeyLine,
  signWithKey,
  UnsupportedKeyError,
} from '../src/shared/keys';
import { argon2id } from 'hash-wasm';
import { verifyHostKeyBinding } from '../src/shared/hostkey';
import { parseAppPreferences } from '../src/shared/keepass';
import { exportPrivateKeyOpenSsh } from '../src/shared/key-export';
import {
  encryptOpenSshPrivateKey,
  inspectOpenSshPrivateKey,
  OpenSshImportError,
  parseOpenSshPrivateKey,
  serializeOpenSshPrivateKey,
} from '../src/shared/openssh';
import {
  changeVaultPassword,
  createVaultRecord,
  MIN_PASSWORD_LENGTH,
  sealPrivateKey,
  unsealPrivateKey,
  unlockVaultRecord,
  unwrapPrivateJwk,
  validateVaultPayload,
  validateVaultRecord,
  VaultError,
  wrapPrivateJwk,
  type StoredKey,
} from '../src/vault/vault';

const here = dirname(fileURLToPath(import.meta.url));
const fixture = (name: string) => readFileSync(join(here, 'fixtures', name), 'utf8');

const FINGERPRINTS = {
  edPlain: 'SHA256:b+7y0AvUa2nJl5ciZI5yWpYXoyWg4bcAUNHZk7RNZv8',
  edEncrypted: 'SHA256:kUXZvEthYWb+JHm4n2m7GsgjMiEjZrGez+Flqg+k2j8',
  rsaPlain: 'SHA256:+HeaCkbnRrZthcjnzqd+N9pDL5ZBXh0gHrnUy3zjPNM',
  rsaEncrypted: 'SHA256:pVVK8R1MSsyatp0xInJCXtpDhrbsM5AfA66n3UkW9qk',
  ecdsaP384Plain: 'SHA256:SFjM5qIl6fMkrtt9GAzkl8F0OBxjmh16Ucje6KhCbEQ',
  ecdsaP384Encrypted: 'SHA256:VPsLxaKW2y1VfqOBCIqa4ipiUU1s//jeYRWH8LNRJU4',
};

async function verifySignature(
  privateJwk: JsonWebKey,
  algorithm: string,
  data: Uint8Array,
  sigBlob: Uint8Array,
): Promise<boolean> {
  const parsed = parseSignatureBlob(sigBlob);
  assert.equal(parsed.algorithm, algorithm);
  let publicJwk: JsonWebKey;
  if (algorithm === 'ssh-ed25519') {
    publicJwk = { kty: 'OKP', crv: 'Ed25519', x: privateJwk.x };
    const key = await crypto.subtle.importKey(
      'jwk',
      publicJwk,
      { name: 'Ed25519' } as unknown as AlgorithmIdentifier,
      false,
      ['verify'],
    );
    return crypto.subtle.verify(
      { name: 'Ed25519' } as unknown as AlgorithmIdentifier,
      key,
      asBufferSource(parsed.signature),
      asBufferSource(data),
    );
  }
  if (algorithm === 'ecdsa-sha2-nistp384') {
    const reader = new Reader(parsed.signature);
    const r = reader.readMpint();
    const s = reader.readMpint();
    assert.equal(reader.remaining, 0);
    assert.ok(r.length <= 48 && s.length <= 48);
    const raw = new Uint8Array(96);
    raw.set(r, 48 - r.length);
    raw.set(s, 96 - s.length);
    const key = await crypto.subtle.importKey(
      'jwk',
      { kty: 'EC', crv: 'P-384', x: privateJwk.x, y: privateJwk.y },
      { name: 'ECDSA', namedCurve: 'P-384' },
      false,
      ['verify'],
    );
    return crypto.subtle.verify(
      { name: 'ECDSA', hash: 'SHA-384' },
      key,
      asBufferSource(raw),
      asBufferSource(data),
    );
  }
  const hash = algorithm === 'rsa-sha2-512' ? 'SHA-512' : 'SHA-256';
  publicJwk = { kty: 'RSA', n: privateJwk.n, e: privateJwk.e };
  const key = await crypto.subtle.importKey(
    'jwk',
    publicJwk,
    { name: 'RSASSA-PKCS1-v1_5', hash },
    false,
    ['verify'],
  );
  return crypto.subtle.verify(
    { name: 'RSASSA-PKCS1-v1_5' },
    key,
    asBufferSource(parsed.signature),
    asBufferSource(data),
  );
}

test('SSH wire helpers round-trip and reject malformed data', () => {
  const blob = concatBytes(
    uint32(3),
    sshString('abc'),
    mpintFromBigInt(0x80ffn),
    mpintFromBigInt(0n),
    sshString(new Uint8Array(0)),
  );
  const reader = new Reader(blob);
  assert.equal(reader.readUint32(), 3);
  assert.equal(new TextDecoder().decode(reader.readString()), 'abc');
  assert.deepEqual(reader.readMpint(), new Uint8Array([0x80, 0xff]));
  assert.deepEqual(reader.readMpint(), new Uint8Array(0));
  assert.equal(reader.readString().length, 0);
  assert.equal(reader.remaining, 0);

  // Leading zero is required when the high bit is set.
  assert.deepEqual(mpint(new Uint8Array([0x80, 0x01])), sshString(new Uint8Array([0, 0x80, 0x01])));
  assert.equal(unsignedBytesToBigInt(new Uint8Array([1, 0, 1])), 65537n);

  assert.throws(() => new Reader(new Uint8Array([0, 0, 0, 5, 1])).readString(), WireError);
  // Non-canonical and negative mpints.
  assert.throws(() => new Reader(sshString(new Uint8Array([0, 1, 2]))).readMpint(), WireError);
  assert.throws(() => new Reader(sshString(new Uint8Array([0x80, 1]))).readMpint(), WireError);
});

test('signature blob round-trip', () => {
  const blob = signatureBlob('ssh-ed25519', new Uint8Array(64).fill(7));
  const parsed = parseSignatureBlob(blob);
  assert.equal(parsed.algorithm, 'ssh-ed25519');
  assert.equal(parsed.signature.length, 64);
  assert.throws(() => parseSignatureBlob(concatBytes(blob, new Uint8Array([1]))), WireError);
});

test('private-key envelopes, password checking, and tamper detection', async () => {
  const password = 'correct horse battery staple';
  const { record, masterKey } = await createVaultRecord(password, {
    memoryKiB: 1024,
    iterations: 1,
    parallelism: 1,
  });
  assert.equal(record.format, 3);
  assert.equal(record.kdf.algorithm, 'argon2id');
  assert.equal(record.keys.length, 0);
  assert.equal('cipher' in record, false, 'there is no record-wide ciphertext');
  assert.ok(!JSON.stringify(record).includes(password));

  const openedEmpty = await unlockVaultRecord(record, password);
  assert.deepEqual(openedEmpty.record, record);
  await assert.rejects(
    unlockVaultRecord(record, 'wrong password entirely'),
    (error: unknown) => error instanceof VaultError && error.code === 'invalid-password',
  );

  const material = await generateEd25519Material();
  const base: Omit<StoredKey, 'sealedPrivateKey'> = {
    id: 'key-1',
    name: 'Visible name',
    algorithm: material.algorithm,
    publicBlob: toBase64(material.publicBlob),
    fingerprint: 'SHA256:test',
    createdAt: Date.now(),
    privateKeyFormat: 'jwk',
  };
  const sealedPrivateKey = await sealPrivateKey(
    { format: 'jwk', privateJwk: material.privateJwk },
    masterKey,
    record.kdf,
    base,
  );
  const stored: StoredKey = { ...base, sealedPrivateKey };
  const withKey = validateVaultRecord({ ...record, keys: [stored] });
  const serialized = JSON.stringify(withKey);
  assert.ok(serialized.includes('Visible name'), 'key names stay readable');
  assert.ok(serialized.includes(base.publicBlob), 'public keys stay readable');
  assert.ok(!serialized.includes('"d"'), 'private key material must be encrypted');

  const opened = await unlockVaultRecord(withKey, password);
  const payload = await unsealPrivateKey(stored.sealedPrivateKey, opened.masterKey, opened.record.kdf, stored);
  assert.deepEqual(payload, { format: 'jwk', privateJwk: material.privateJwk });

  // Ciphertext tampering must fail authentication.
  const cipherBytes = fromBase64(stored.sealedPrivateKey.ciphertext);
  cipherBytes[cipherBytes.length - 1] ^= 0x01;
  await assert.rejects(
    unsealPrivateKey(
      { ...stored.sealedPrivateKey, ciphertext: toBase64(cipherBytes) },
      opened.masterKey,
      opened.record.kdf,
      stored,
    ),
    VaultError,
  );

  // IV tampering must fail because the IV is bound into the AAD.
  const iv = fromBase64(stored.sealedPrivateKey.iv);
  iv[0] ^= 0x01;
  await assert.rejects(
    unsealPrivateKey(
      { ...stored.sealedPrivateKey, iv: toBase64(iv) },
      opened.masterKey,
      opened.record.kdf,
      stored,
    ),
    VaultError,
  );

  // Moving a valid ciphertext to another key record must fail the key-bound AAD.
  const otherMaterial = await generateEd25519Material();
  const otherBase: Omit<StoredKey, 'sealedPrivateKey'> = {
    ...base,
    id: 'key-2',
    publicBlob: toBase64(otherMaterial.publicBlob),
    fingerprint: 'SHA256:other',
  };
  await assert.rejects(
    unsealPrivateKey(stored.sealedPrivateKey, opened.masterKey, opened.record.kdf, {
      ...otherBase,
      sealedPrivateKey: stored.sealedPrivateKey,
    }),
    VaultError,
  );

  // Plaintext private material is rejected instead of silently accepted.
  assert.throws(
    () => validateVaultRecord({
      ...record,
      keys: [{ ...stored, privateJwk: material.privateJwk }],
    }),
    VaultError,
  );
});

test('format 2 vaults unlock with legacy labels and migrate to format 3', async () => {
  const password = 'legacy v2 password';
  const kdf = {
    algorithm: 'argon2id' as const,
    salt: toBase64(randomBytes(16)),
    memoryKiB: 1024,
    iterations: 1,
    parallelism: 1,
    hashLength: 32,
  };
  const keyBytes = await argon2id({
    password,
    salt: fromBase64(kdf.salt),
    iterations: kdf.iterations,
    parallelism: kdf.parallelism,
    memorySize: kdf.memoryKiB,
    hashLength: kdf.hashLength,
    outputType: 'binary',
  });
  const masterKey = await crypto.subtle.importKey(
    'raw',
    asBufferSource(keyBytes),
    { name: 'AES-GCM' },
    false,
    ['encrypt', 'decrypt'],
  );
  const oldCheckInput = concatBytes(utf8Encode('chrome-ssh-agent:key-check:v2|'), keyBytes);
  const oldKeyCheck = toBase64(new Uint8Array(
    await crypto.subtle.digest('SHA-256', asBufferSource(oldCheckInput)),
  ));
  keyBytes.fill(0);

  const material = await generateEd25519Material();
  const base: Omit<StoredKey, 'sealedPrivateKey'> = {
    id: 'legacy-key',
    name: 'Legacy key',
    algorithm: material.algorithm,
    publicBlob: toBase64(material.publicBlob),
    fingerprint: 'SHA256:legacy-v2',
    createdAt: 1,
    privateKeyFormat: 'jwk',
  };
  const payload = { format: 'jwk' as const, privateJwk: material.privateJwk };
  const stored: StoredKey = {
    ...base,
    sealedPrivateKey: await sealPrivateKey(payload, masterKey, kdf, base, 2),
  };
  const rawV2 = {
    format: 2,
    kdf,
    keyCheck: oldKeyCheck,
    keys: [stored],
    hostMappings: [],
    settings: {
      alwaysConfirmSelection: true,
      allowForwarding: false,
      unboundPolicy: 'ask',
    },
  };
  const snapshot = structuredClone(rawV2);
  await assert.rejects(
    unlockVaultRecord(rawV2, 'wrong password entirely'),
    (error: unknown) => error instanceof VaultError && error.code === 'invalid-password',
  );
  assert.deepEqual(rawV2, snapshot, 'failed unlocks must not mutate the record');

  const opened = await unlockVaultRecord(rawV2, password);
  assert.equal(opened.migrated, true);
  assert.equal(opened.record.format, 3);
  assert.notEqual(opened.record.keyCheck, oldKeyCheck);
  assert.equal(opened.record.keys.length, 1);
  assert.deepEqual(
    await unsealPrivateKey(
      opened.record.keys[0].sealedPrivateKey,
      opened.masterKey,
      opened.record.kdf,
      opened.record.keys[0],
    ),
    payload,
  );
});

test('app preferences default auto-lock to off and parse only explicit true values', () => {
  assert.deepEqual(parseAppPreferences(undefined), {
    version: 1,
    keepassHelperExtensionId: null,
    autoLockEnabled: false,
  });
  assert.equal(parseAppPreferences({ version: 1 }).autoLockEnabled, false);
  assert.equal(parseAppPreferences({ version: 1, autoLockEnabled: 'true' }).autoLockEnabled, false);
  assert.equal(parseAppPreferences({ version: 1, autoLockEnabled: true }).autoLockEnabled, true);
});

test('master password minimum is 8 and changing rekeys all private-key formats', async () => {
  const kdfOverrides = { memoryKiB: 1024, iterations: 1, parallelism: 1 };
  assert.equal(MIN_PASSWORD_LENGTH, 8);
  await assert.rejects(
    createVaultRecord('1234567', kdfOverrides),
    (error: unknown) => error instanceof VaultError && error.code === 'weak-password',
  );

  const oldPassword = '12345678';
  const newPassword = '87654321';
  const { record, masterKey } = await createVaultRecord(oldPassword, kdfOverrides);
  const plainMaterial = await generateEd25519Material();
  const wrappedMaterial = await generateEd25519Material();
  const original = await parseOpenSshPrivateKey(fixture('id_ed25519_plain'));
  const encryptedOpenSsh = await encryptOpenSshPrivateKey(original, 'key pass phrase');
  const wrappedPrivateJwk = await wrapPrivateJwk(
    wrappedMaterial.privateJwk,
    'key pass phrase',
    kdfOverrides,
  );

  const jwkBase: Omit<StoredKey, 'sealedPrivateKey'> = {
    id: 'key-jwk',
    name: 'Plain key',
    algorithm: plainMaterial.algorithm,
    publicBlob: toBase64(plainMaterial.publicBlob),
    fingerprint: 'SHA256:plain',
    createdAt: 1,
    privateKeyFormat: 'jwk',
  };
  const opensshBase: Omit<StoredKey, 'sealedPrivateKey'> = {
    id: 'key-openssh',
    name: 'Protected imported key',
    algorithm: original.algorithm,
    publicBlob: toBase64(original.publicBlob),
    fingerprint: FINGERPRINTS.edPlain,
    createdAt: 2,
    privateKeyFormat: 'openssh-encrypted',
  };
  const wrappedBase: Omit<StoredKey, 'sealedPrivateKey'> = {
    id: 'key-wrapped',
    name: 'Wrapped key',
    algorithm: wrappedMaterial.algorithm,
    publicBlob: toBase64(wrappedMaterial.publicBlob),
    fingerprint: 'SHA256:wrapped',
    createdAt: 3,
    privateKeyFormat: 'wrapped-jwk',
  };
  const jwkPayload = { format: 'jwk' as const, privateJwk: plainMaterial.privateJwk };
  const opensshPayload = { format: 'openssh-encrypted' as const, encryptedOpenSsh };
  const wrappedPayload = { format: 'wrapped-jwk' as const, wrappedPrivateJwk };
  const keys: StoredKey[] = [
    {
      ...jwkBase,
      sealedPrivateKey: await sealPrivateKey(jwkPayload, masterKey, record.kdf, jwkBase),
    },
    {
      ...opensshBase,
      sealedPrivateKey: await sealPrivateKey(opensshPayload, masterKey, record.kdf, opensshBase),
    },
    {
      ...wrappedBase,
      sealedPrivateKey: await sealPrivateKey(wrappedPayload, masterKey, record.kdf, wrappedBase),
    },
  ];
  const hostMappings = [{
    fingerprint: 'SHA256:host',
    keyType: 'ssh-ed25519',
    label: 'Server',
    keyIds: ['key-jwk', 'key-openssh'],
  }];
  const settings = {
    alwaysConfirmSelection: false,
    allowForwarding: true,
    unboundPolicy: 'offer-all' as const,
    selectionTimedMinutes: 15 as const,
    decryptionTimedMinutes: 15 as const,
  };
  const vault = validateVaultRecord({ ...record, keys, hostMappings, settings });
  const before = JSON.stringify(vault);

  await assert.rejects(
    changeVaultPassword(vault, 'wrong password', newPassword),
    (error: unknown) => error instanceof VaultError && error.code === 'invalid-password',
  );
  await assert.rejects(
    changeVaultPassword(vault, oldPassword, '1234567'),
    (error: unknown) => error instanceof VaultError && error.code === 'weak-password',
  );
  assert.equal(JSON.stringify(vault), before, 'failed changes leave the record untouched');

  const changed = await changeVaultPassword(vault, oldPassword, newPassword);
  assert.notEqual(changed.record.kdf.salt, vault.kdf.salt);
  assert.notEqual(changed.record.keyCheck, vault.keyCheck);
  assert.deepEqual(changed.record.hostMappings, hostMappings);
  assert.deepEqual(changed.record.settings, settings);
  for (const [index, key] of changed.record.keys.entries()) {
    assert.notEqual(key.sealedPrivateKey.iv, vault.keys[index].sealedPrivateKey.iv);
    assert.notEqual(key.sealedPrivateKey.ciphertext, vault.keys[index].sealedPrivateKey.ciphertext);
    assert.equal(key.publicBlob, vault.keys[index].publicBlob);
    assert.equal(key.name, vault.keys[index].name);
  }

  await assert.rejects(
    unlockVaultRecord(changed.record, oldPassword),
    (error: unknown) => error instanceof VaultError && error.code === 'invalid-password',
  );
  const opened = await unlockVaultRecord(changed.record, newPassword);
  assert.deepEqual(
    await unsealPrivateKey(changed.record.keys[0].sealedPrivateKey, opened.masterKey, changed.record.kdf, changed.record.keys[0]),
    jwkPayload,
  );
  assert.deepEqual(
    await unsealPrivateKey(changed.record.keys[1].sealedPrivateKey, opened.masterKey, changed.record.kdf, changed.record.keys[1]),
    opensshPayload,
  );
  assert.deepEqual(
    await unsealPrivateKey(changed.record.keys[2].sealedPrivateKey, opened.masterKey, changed.record.kdf, changed.record.keys[2]),
    wrappedPayload,
  );
});

test('Ed25519 generation, signing, and verification', async () => {
  const material = await generateEd25519Material();
  assert.equal(material.algorithm, 'ssh-ed25519');
  const expectedBlob = ed25519PublicBlob(fromBase64Url(material.privateJwk.x!));
  assert.deepEqual(material.publicBlob, expectedBlob);
  assert.equal(await fingerprint(material.publicBlob), await fingerprint(expectedBlob));

  const signing = await importSigningKey('ssh-ed25519', material.privateJwk);
  const data = utf8Encode('ssh challenge');
  const { algorithm, signatureBlob: blob } = await signWithKey(signing, data, 0);
  assert.equal(algorithm, 'ssh-ed25519');
  assert.equal(blob.length, 4 + 11 + 4 + 64);
  assert.equal(await verifySignature(material.privateJwk, algorithm, data, blob), true);

  await assert.rejects(signWithKey(signing, data, 2), UnsupportedKeyError);
});

test('RSA generation, SHA-2 signing, and flag enforcement', async () => {
  const material = await generateRsaMaterial(3072);
  assert.equal(material.algorithm, 'ssh-rsa');
  assert.equal(material.modulusBits, 3072);
  const signing = await importSigningKey('ssh-rsa', material.privateJwk);
  const data = utf8Encode('rsa challenge');

  for (const [flags, algorithm] of [[2, 'rsa-sha2-256'], [4, 'rsa-sha2-512']] as const) {
    const result = await signWithKey(signing, data, flags);
    assert.equal(result.algorithm, algorithm);
    assert.equal(await verifySignature(material.privateJwk, algorithm, data, result.signatureBlob), true);
  }
  await assert.rejects(signWithKey(signing, data, 0), UnsupportedKeyError);
  await assert.rejects(signWithKey(signing, data, 6), UnsupportedKeyError);
});

test('ECDSA P-384 generation, signing, and flag enforcement', async () => {
  const material = await generateEcdsaP384Material();
  assert.equal(material.algorithm, 'ecdsa-sha2-nistp384');
  const reader = new Reader(material.publicBlob);
  assert.equal(reader.readUtf8(), 'ecdsa-sha2-nistp384');
  assert.equal(reader.readUtf8(), 'nistp384');
  const point = reader.readString();
  assert.equal(point.length, 97);
  assert.equal(point[0], 0x04);
  assert.equal(reader.remaining, 0);
  assert.equal(await fingerprint(material.publicBlob), await fingerprint(publicBlobFromJwk(material.algorithm, material.privateJwk)));

  const signing = await importSigningKey('ecdsa-sha2-nistp384', material.privateJwk);
  const data = utf8Encode('ecdsa challenge');
  const { algorithm, signatureBlob: blob } = await signWithKey(signing, data, 0);
  assert.equal(algorithm, 'ecdsa-sha2-nistp384');
  assert.equal(await verifySignature(material.privateJwk, algorithm, data, blob), true);
  assert.equal(await verifySignature(material.privateJwk, algorithm, utf8Encode('other data'), blob), false);

  await assert.rejects(signWithKey(signing, data, 2), UnsupportedKeyError);
});

test('imports unencrypted and encrypted OpenSSH Ed25519 keys', async () => {
  const plain = await parseOpenSshPrivateKey(fixture('id_ed25519_plain'));
  assert.equal(plain.algorithm, 'ssh-ed25519');
  assert.equal(plain.comment, 'ssh-ed25519-fixture');
  assert.equal(await fingerprint(plain.publicBlob), FINGERPRINTS.edPlain);
  assert.equal(
    publicKeyLine(plain.algorithm, plain.publicBlob, plain.comment),
    fixture('id_ed25519_plain.pub').trim(),
  );
  const signing = await importSigningKey(plain.algorithm, plain.privateJwk);
  const data = utf8Encode('fixture test');
  const signed = await signWithKey(signing, data, 0);
  assert.equal(await verifySignature(plain.privateJwk, 'ssh-ed25519', data, signed.signatureBlob), true);

  await assert.rejects(
    parseOpenSshPrivateKey(fixture('id_ed25519_encrypted')),
    (error: unknown) => error instanceof OpenSshImportError && error.code === 'passphrase-required',
  );
  await assert.rejects(
    parseOpenSshPrivateKey(fixture('id_ed25519_encrypted'), 'not the passphrase'),
    (error: unknown) => error instanceof OpenSshImportError && error.code === 'wrong-passphrase',
  );
  const encrypted = await parseOpenSshPrivateKey(
    fixture('id_ed25519_encrypted'),
    'correct horse battery staple',
  );
  assert.equal(encrypted.comment, 'fixture-ed25519-encrypted');
  assert.equal(await fingerprint(encrypted.publicBlob), FINGERPRINTS.edEncrypted);
  assert.deepEqual(
    encrypted.publicBlob,
    fromBase64(fixture('id_ed25519_encrypted.pub').trim().split(/\s+/)[1]),
  );
});

test('imports unencrypted and encrypted OpenSSH RSA keys and signs with them', async () => {
  for (const [file, passphrase, fp] of [
    ['id_rsa_plain', '', FINGERPRINTS.rsaPlain],
    ['id_rsa_encrypted', 'test-passphrase', FINGERPRINTS.rsaEncrypted],
  ] as const) {
    const imported = await parseOpenSshPrivateKey(fixture(file), passphrase);
    assert.equal(imported.algorithm, 'ssh-rsa');
    assert.equal(imported.modulusBits, 2048);
    assert.equal(await fingerprint(imported.publicBlob), fp);
    assert.deepEqual(
      imported.publicBlob,
      fromBase64(fixture(`${file}.pub`).trim().split(/\s+/)[1]),
    );
    const signing = await importSigningKey(imported.algorithm, imported.privateJwk);
    const data = utf8Encode('rsa fixture test');
    const signed256 = await signWithKey(signing, data, 2);
    const signed512 = await signWithKey(signing, data, 4);
    assert.equal(await verifySignature(imported.privateJwk, 'rsa-sha2-256', data, signed256.signatureBlob), true);
    assert.equal(await verifySignature(imported.privateJwk, 'rsa-sha2-512', data, signed512.signatureBlob), true);
  }
});

test('imports unencrypted and encrypted OpenSSH ECDSA P-384 keys and signs with them', async () => {
  for (const [file, passphrase, fp] of [
    ['id_ecdsa_p384_plain', '', FINGERPRINTS.ecdsaP384Plain],
    ['id_ecdsa_p384_encrypted', 'test-passphrase', FINGERPRINTS.ecdsaP384Encrypted],
  ] as const) {
    const imported = await parseOpenSshPrivateKey(fixture(file), passphrase);
    assert.equal(imported.algorithm, 'ecdsa-sha2-nistp384');
    assert.equal(await fingerprint(imported.publicBlob), fp);
    assert.deepEqual(
      imported.publicBlob,
      fromBase64(fixture(`${file}.pub`).trim().split(/\s+/)[1]),
    );
    assert.equal(
      publicKeyLine(imported.algorithm, imported.publicBlob, imported.comment),
      fixture(`${file}.pub`).trim(),
    );
    const signing = await importSigningKey(imported.algorithm, imported.privateJwk);
    const data = utf8Encode('ecdsa fixture test');
    const signed = await signWithKey(signing, data, 0);
    assert.equal(signed.algorithm, 'ecdsa-sha2-nistp384');
    assert.equal(await verifySignature(imported.privateJwk, 'ecdsa-sha2-nistp384', data, signed.signatureBlob), true);
  }
  await assert.rejects(
    parseOpenSshPrivateKey(fixture('id_ecdsa_p384_encrypted')),
    (error: unknown) => error instanceof OpenSshImportError && error.code === 'passphrase-required',
  );
});

test('serializes unencrypted OpenSSH private keys and preserves protection on export', async () => {
  for (const file of ['id_ed25519_plain', 'id_rsa_plain', 'id_ecdsa_p384_plain']) {
    const original = await parseOpenSshPrivateKey(fixture(file));
    const keyText = serializeOpenSshPrivateKey(original);
    const inspected = inspectOpenSshPrivateKey(keyText);
    assert.equal(inspected.encrypted, false);
    assert.equal(inspected.algorithm, original.algorithm);
    assert.deepEqual(inspected.publicBlob, original.publicBlob);
    const parsed = await parseOpenSshPrivateKey(keyText);
    assert.equal(parsed.algorithm, original.algorithm);
    assert.equal(parsed.comment, original.comment);
    assert.deepEqual(parsed.publicBlob, original.publicBlob);
    const signing = await importSigningKey(parsed.algorithm, parsed.privateJwk);
    const data = utf8Encode(`serialized export ${file}`);
    const flags = parsed.algorithm === 'ssh-rsa' ? 2 : 0;
    const signatureAlgorithm = parsed.algorithm === 'ssh-rsa' ? 'rsa-sha2-256' : parsed.algorithm;
    const signed = await signWithKey(signing, data, flags);
    assert.equal(await verifySignature(parsed.privateJwk, signatureAlgorithm, data, signed.signatureBlob), true);
  }

  const plain = await parseOpenSshPrivateKey(fixture('id_ed25519_plain'));
  const keyHeader = {
    algorithm: plain.algorithm,
    publicBlob: toBase64(plain.publicBlob),
    name: 'Generated key',
  };
  const jwkExport = await exportPrivateKeyOpenSsh(keyHeader, { format: 'jwk', privateJwk: plain.privateJwk });
  assert.equal(jwkExport.encrypted, false);
  assert.equal(inspectOpenSshPrivateKey(jwkExport.keyText).encrypted, false);
  assert.equal((await parseOpenSshPrivateKey(jwkExport.keyText)).comment, 'Generated key');

  const encryptedFixture = fixture('id_ed25519_encrypted');
  const encryptedText = inspectOpenSshPrivateKey(encryptedFixture).keyText;
  const encryptedExport = await exportPrivateKeyOpenSsh(
    { ...keyHeader, name: 'Imported key' },
    { format: 'openssh-encrypted', encryptedOpenSsh: encryptedText },
  );
  assert.equal(encryptedExport.encrypted, true);
  assert.equal(encryptedExport.keyText, encryptedText);

  const material = await generateEd25519Material();
  const wrapped = await wrapPrivateJwk(material.privateJwk, 'key pass phrase', {
    memoryKiB: 1024,
    iterations: 1,
    parallelism: 1,
  });
  const wrappedHeader = {
    algorithm: material.algorithm,
    publicBlob: toBase64(material.publicBlob),
    name: 'Legacy key',
  };
  await assert.rejects(
    exportPrivateKeyOpenSsh(wrappedHeader, { format: 'wrapped-jwk', wrappedPrivateJwk: wrapped }),
    (error: unknown) => error instanceof VaultError && error.code === 'passphrase-required',
  );
  await assert.rejects(
    exportPrivateKeyOpenSsh(wrappedHeader, { format: 'wrapped-jwk', wrappedPrivateJwk: wrapped }, 'wrong passphrase'),
    (error: unknown) => error instanceof VaultError && error.code === 'wrong-passphrase',
  );
  const wrappedExport = await exportPrivateKeyOpenSsh(
    wrappedHeader,
    { format: 'wrapped-jwk', wrappedPrivateJwk: wrapped },
    'key pass phrase',
  );
  assert.equal(wrappedExport.encrypted, true);
  const wrappedInspected = inspectOpenSshPrivateKey(wrappedExport.keyText);
  assert.equal(wrappedInspected.encrypted, true);
  assert.deepEqual(wrappedInspected.publicBlob, material.publicBlob);
  const wrappedParsed = await parseOpenSshPrivateKey(wrappedExport.keyText, 'key pass phrase');
  assert.equal(wrappedParsed.comment, 'Legacy key');
  assert.deepEqual(wrappedParsed.publicBlob, material.publicBlob);
});

test('encrypted OpenSSH keys can be inspected without a passphrase and round-trip', async () => {
  const encryptedFixture = fixture('id_ed25519_encrypted');
  const inspectedFixture = inspectOpenSshPrivateKey(encryptedFixture);
  assert.equal(inspectedFixture.encrypted, true);
  assert.equal(inspectedFixture.algorithm, 'ssh-ed25519');
  assert.equal(await fingerprint(inspectedFixture.publicBlob), FINGERPRINTS.edEncrypted);
  assert.match(inspectedFixture.keyText, /^-----BEGIN OPENSSH PRIVATE KEY-----\n/);
  await assert.rejects(
    parseOpenSshPrivateKey(inspectedFixture.keyText),
    (error: unknown) => error instanceof OpenSshImportError && error.code === 'passphrase-required',
  );

  for (const file of ['id_ed25519_plain', 'id_rsa_plain', 'id_ecdsa_p384_plain']) {
    const original = await parseOpenSshPrivateKey(fixture(file));
    const keyText = await encryptOpenSshPrivateKey(original, 'round-trip passphrase');
    const inspected = inspectOpenSshPrivateKey(keyText);
    assert.equal(inspected.encrypted, true);
    assert.equal(inspected.algorithm, original.algorithm);
    assert.deepEqual(inspected.publicBlob, original.publicBlob);
    assert.equal(inspected.modulusBits, original.modulusBits);

    await assert.rejects(
      parseOpenSshPrivateKey(keyText, 'wrong passphrase'),
      (error: unknown) => error instanceof OpenSshImportError && error.code === 'wrong-passphrase',
    );
    const parsed = await parseOpenSshPrivateKey(keyText, 'round-trip passphrase');
    assert.equal(parsed.algorithm, original.algorithm);
    assert.equal(parsed.comment, original.comment);
    assert.deepEqual(parsed.publicBlob, original.publicBlob);
    const signing = await importSigningKey(parsed.algorithm, parsed.privateJwk);
    const data = new TextEncoder().encode(`round trip ${file}`);
    const flags = parsed.algorithm === 'ssh-rsa' ? 2 : 0;
    const signatureAlgorithm = parsed.algorithm === 'ssh-rsa' ? 'rsa-sha2-256' : parsed.algorithm;
    const signed = await signWithKey(signing, data, flags);
    assert.equal(await verifySignature(parsed.privateJwk, signatureAlgorithm, data, signed.signatureBlob), true);
  }
});

test('rejects non-OpenSSH input with a clear error', async () => {
  await assert.rejects(parseOpenSshPrivateKey('not a key'), OpenSshImportError);
  await assert.rejects(
    parseOpenSshPrivateKey('-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----'),
    OpenSshImportError,
  );
});

test('public blob parser rejects malformed keys', () => {
  assert.throws(() => validateVaultPayload({ version: 1, keys: [{ id: 'x' }] }), VaultError);
  // A key blob with a bogus publicBlob field fails payload validation.
  assert.throws(() => validateVaultPayload({
    version: 1,
    keys: [{
      id: 'abc',
      name: 'bad',
      algorithm: 'ssh-ed25519',
      publicBlob: toBase64(utf8Encode('garbage')),
      fingerprint: 'SHA256:x',
      privateJwk: {},
      createdAt: Date.now(),
    }],
  }), VaultError);
  assert.equal(typeof publicBlobFromJwk, 'function');
  assert.equal(typeof toBase64Url, 'function');
});

test('vault payload defaults and validates destination mappings and settings', () => {
  const base = validateVaultPayload({ version: 1, keys: [] });
  assert.deepEqual(base.hostMappings, []);
  assert.deepEqual(base.settings, {
    alwaysConfirmSelection: true,
    allowForwarding: false,
    unboundPolicy: 'ask',
    selectionTimedMinutes: 15,
    decryptionTimedMinutes: 15,
  });

  const withMapping = {
    version: 1,
    keys: [],
    hostMappings: [{ fingerprint: 'SHA256:abc', keyType: 'ssh-ed25519', label: 'Build', keyIds: ['missing-key'] }],
    settings: { alwaysConfirmSelection: false, allowForwarding: true, unboundPolicy: 'none', timedGrantMinutes: 60 },
  };
  // Mappings that only reference removed keys are dropped.
  const parsed = validateVaultPayload(withMapping);
  assert.deepEqual(parsed.hostMappings, []);
  assert.deepEqual(parsed.settings, {
    alwaysConfirmSelection: false,
    allowForwarding: true,
    unboundPolicy: 'none',
    selectionTimedMinutes: 60,
    decryptionTimedMinutes: 60,
  });

  assert.throws(() => validateVaultPayload({ ...withMapping, hostMappings: 'nope' }), VaultError);
  assert.throws(() => validateVaultPayload({
    ...withMapping,
    hostMappings: [{ ...withMapping.hostMappings[0], keyType: '' }],
  }), VaultError);
  // Unknown setting values fall back to the defaults instead of crashing.
  const coerced = validateVaultPayload({
    ...withMapping,
    settings: { alwaysConfirmSelection: 'yes', allowForwarding: 1, unboundPolicy: 'sometimes' },
  });
  assert.deepEqual(coerced.settings, {
    alwaysConfirmSelection: true,
    allowForwarding: false,
    unboundPolicy: 'ask',
    selectionTimedMinutes: 15,
    decryptionTimedMinutes: 15,
  });

  // The new "offer all keys" policy is accepted and persisted.
  const offerAll = validateVaultPayload({
    version: 1,
    keys: [],
    settings: { alwaysConfirmSelection: true, allowForwarding: false, unboundPolicy: 'offer-all' },
  });
  assert.equal(offerAll.settings.unboundPolicy, 'offer-all');
  // Legacy "all" meant ask; it must not silently upgrade to offer-all.
  const legacy = validateVaultPayload({
    version: 1,
    keys: [],
    settings: { alwaysConfirmSelection: true, allowForwarding: false, unboundPolicy: 'all' },
  });
  assert.equal(legacy.settings.unboundPolicy, 'ask');
});

test('legacy wrapped private keys still unwrap and validate the vault schema', async () => {
  const material = await generateEd25519Material();
  const wrapped = await wrapPrivateJwk(material.privateJwk, 'key pass phrase', {
    memoryKiB: 1024,
    iterations: 1,
    parallelism: 1,
  });
  assert.equal(wrapped.format, 1);
  assert.equal(wrapped.kdf.algorithm, 'argon2id');
  assert.notEqual(wrapped.kdf.salt, '');
  assert.ok(!JSON.stringify(wrapped).includes('key pass phrase'));

  const recovered = await unwrapPrivateJwk(wrapped, 'key pass phrase');
  assert.deepEqual(recovered, material.privateJwk);
  await assert.rejects(
    unwrapPrivateJwk(wrapped, 'wrong key passphrase'),
    (error: unknown) => error instanceof VaultError && error.code === 'wrong-passphrase',
  );
  await assert.rejects(
    unwrapPrivateJwk(wrapped, ''),
    (error: unknown) => error instanceof VaultError && error.code === 'passphrase-required',
  );

  const protectedKey = {
    id: 'protected-key',
    name: 'Protected',
    algorithm: 'ssh-ed25519',
    publicBlob: toBase64(material.publicBlob),
    fingerprint: 'SHA256:protected',
    wrappedPrivateJwk: wrapped,
    createdAt: Date.now(),
  };
  const payload = validateVaultPayload({ version: 1, keys: [protectedKey] });
  assert.equal(payload.keys.length, 1);
  assert.equal(payload.keys[0].privateJwk, undefined);
  assert.deepEqual(payload.keys[0].wrappedPrivateJwk, wrapped);

  // A key record must carry exactly one form of private material.
  assert.throws(
    () => validateVaultPayload({ version: 1, keys: [{ ...protectedKey, privateJwk: material.privateJwk }] }),
    VaultError,
  );
  const { wrappedPrivateJwk: _wrapped, ...withoutPrivate } = protectedKey;
  assert.throws(() => validateVaultPayload({ version: 1, keys: [withoutPrivate] }), VaultError);
});

test('encrypted OpenSSH key records validate without decrypting private material', async () => {
  const original = await parseOpenSshPrivateKey(fixture('id_ed25519_plain'));
  const encryptedOpenSsh = await encryptOpenSshPrivateKey(original, 'key pass phrase');
  const protectedKey = {
    id: 'openssh-key',
    name: 'Imported',
    algorithm: original.algorithm,
    publicBlob: toBase64(original.publicBlob),
    fingerprint: 'SHA256:openssh',
    encryptedOpenSsh,
    createdAt: Date.now(),
  };
  const payload = validateVaultPayload({ version: 1, keys: [protectedKey] });
  assert.equal(payload.keys.length, 1);
  assert.equal(payload.keys[0].privateJwk, undefined);
  assert.match(payload.keys[0].encryptedOpenSsh!, /^-----BEGIN OPENSSH PRIVATE KEY-----\n/);
  assert.ok(!JSON.stringify(payload).includes('key pass phrase'));

  assert.throws(
    () => validateVaultPayload({ version: 1, keys: [{ ...protectedKey, encryptedOpenSsh: fixture('id_ed25519_plain') }] }),
    VaultError,
    'plaintext OpenSSH keys are not accepted as encrypted records',
  );
  const other = await generateEd25519Material();
  assert.throws(
    () => validateVaultPayload({ version: 1, keys: [{ ...protectedKey, publicBlob: toBase64(other.publicBlob) }] }),
    VaultError,
    'the encrypted key must match the stored public key',
  );
  assert.throws(
    () => validateVaultPayload({
      version: 1,
      keys: [{ ...protectedKey, privateJwk: original.privateJwk }],
    }),
    VaultError,
    'only one private key representation is allowed',
  );
});

test('session-bind host key signatures verify and reject tampering', async () => {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const jwk = publicKey.export({ format: 'jwk' }) as { x: string };
  const raw = fromBase64Url(jwk.x);
  const hostBlob = concatBytes(sshString('ssh-ed25519'), sshString(raw));
  const sessionId = new Uint8Array(32).fill(3);
  const signature = signData(null, sessionId, privateKey);
  const kexSignature = concatBytes(sshString('ssh-ed25519'), sshString(signature));
  const input = {
    hostKeyBlob: toBase64(hostBlob),
    sessionId: toBase64(sessionId),
    kexSignature: toBase64(kexSignature),
  };
  assert.equal(await verifyHostKeyBinding(input), true);
  assert.equal(await verifyHostKeyBinding({ ...input, sessionId: toBase64(new Uint8Array(32).fill(4)) }), false);
  assert.equal(
    await verifyHostKeyBinding({ ...input, hostKeyBlob: toBase64(concatBytes(hostBlob, new Uint8Array([1]))) }),
    false,
  );
  assert.equal(await verifyHostKeyBinding({ ...input, kexSignature: toBase64(utf8Encode('garbage')) }), false);
  assert.equal(await verifyHostKeyBinding({ hostKeyBlob: '', sessionId: '', kexSignature: '' }), false);

  // ECDSA host keys carry r and s as two mpints in the signature blob.
  const ec = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const ecJwk = ec.publicKey.export({ format: 'jwk' }) as { x: string; y: string };
  const point = concatBytes(new Uint8Array([0x04]), fromBase64Url(ecJwk.x), fromBase64Url(ecJwk.y));
  const ecHostBlob = concatBytes(sshString('ecdsa-sha2-nistp256'), sshString('nistp256'), sshString(point));
  const rawSig = signData('sha256', sessionId, { key: ec.privateKey, dsaEncoding: 'ieee-p1363' });
  const sshSig = concatBytes(mpint(rawSig.subarray(0, 32)), mpint(rawSig.subarray(32)));
  const ecKexSig = concatBytes(sshString('ecdsa-sha2-nistp256'), sshString(sshSig));
  assert.equal(await verifyHostKeyBinding({
    hostKeyBlob: toBase64(ecHostBlob),
    sessionId: toBase64(sessionId),
    kexSignature: toBase64(ecKexSig),
  }), true);
  assert.equal(await verifyHostKeyBinding({
    hostKeyBlob: toBase64(ecHostBlob),
    sessionId: toBase64(sessionId),
    kexSignature: toBase64(concatBytes(sshString('ecdsa-sha2-nistp256'), sshString(new Uint8Array(64)))),
  }), false);

  const ec384 = generateKeyPairSync('ec', { namedCurve: 'secp384r1' });
  const ec384Jwk = ec384.publicKey.export({ format: 'jwk' }) as { x: string; y: string };
  const point384 = concatBytes(
    new Uint8Array([0x04]),
    fromBase64Url(ec384Jwk.x),
    fromBase64Url(ec384Jwk.y),
  );
  const ec384HostBlob = concatBytes(
    sshString('ecdsa-sha2-nistp384'),
    sshString('nistp384'),
    sshString(point384),
  );
  const rawSig384 = signData('sha384', sessionId, { key: ec384.privateKey, dsaEncoding: 'ieee-p1363' });
  const sshSig384 = concatBytes(mpint(rawSig384.subarray(0, 48)), mpint(rawSig384.subarray(48)));
  const ec384KexSig = concatBytes(sshString('ecdsa-sha2-nistp384'), sshString(sshSig384));
  assert.equal(await verifyHostKeyBinding({
    hostKeyBlob: toBase64(ec384HostBlob),
    sessionId: toBase64(sessionId),
    kexSignature: toBase64(ec384KexSig),
  }), true);
  assert.equal(await verifyHostKeyBinding({
    hostKeyBlob: toBase64(ec384HostBlob),
    sessionId: toBase64(sessionId),
    kexSignature: toBase64(concatBytes(sshString('ecdsa-sha2-nistp384'), sshString(new Uint8Array(96)))),
  }), false);
});
