// Encrypted full backup format for the extension's local data.
//
// The outer envelope exposes only the format, creation time, KDF parameters,
// and AES-GCM IV/ciphertext. Everything else (vault metadata, sealed keys,
// and preferences) is inside the authenticated ciphertext. The KDF header is
// bound into the AAD so it cannot be weakened without breaking decryption.
// Imports from older builds may still contain a legacy keepassQueries field,
// which is ignored.

import { argon2id } from 'hash-wasm';
import {
  asBufferSource,
  fromBase64,
  randomBytes,
  toBase64,
  utf8Decode,
  utf8Encode,
} from './bytes';
import {
  MAX_KEEPASS_EXTENSION_ID_LENGTH,
  normalizeCustomKeepassHelperId,
  type AppPreferences,
} from './keepass';
import { isRecord, MAX_BACKUP_FILE_BYTES, type BackupExportResult } from './protocol';
import {
  validateVaultRecord,
  VaultError,
  type KdfParams,
  type VaultRecord,
} from '../vault/vault';

export const BACKUP_FORMAT = 'libre-ssh-agent-backup';
export const BACKUP_VERSION = 1;
export const MAX_BACKUP_PASSWORD_LENGTH = 1024;
export const BACKUP_KDF_PARAMS = {
  algorithm: 'argon2id' as const,
  memoryKiB: 65536,
  iterations: 3,
  parallelism: 1,
  hashLength: 32,
};
export interface BackupPayload {
  vault: VaultRecord;
  preferences: AppPreferences;
}

export interface EncryptedBackupEnvelope {
  format: typeof BACKUP_FORMAT;
  version: typeof BACKUP_VERSION;
  createdAt: string;
  kdf: KdfParams;
  cipher: {
    algorithm: 'aes-256-gcm';
    iv: string;
    ciphertext: string;
  };
}

export class BackupError extends Error {
  constructor(public readonly code: string, message: string) {
    super(message);
    this.name = 'BackupError';
  }
}

function invalid(message: string): never {
  throw new BackupError('invalid-backup', message);
}

function validatePassword(password: unknown): asserts password is string {
  if (typeof password !== 'string' || password.length === 0) {
    throw new BackupError('invalid-password', 'Enter the backup password.');
  }
  if (password.length > MAX_BACKUP_PASSWORD_LENGTH) {
    throw new BackupError('invalid-password', 'The password is too long.');
  }
}

function validateBackupKdf(value: unknown): KdfParams {
  if (!isRecord(value)) invalid('The backup encryption header is missing.');
  const salt = value.salt;
  if (typeof salt !== 'string') invalid('The backup encryption salt is missing.');
  let saltBytes: Uint8Array;
  try {
    saltBytes = fromBase64(salt, 256);
  } catch {
    invalid('The backup encryption salt is invalid.');
  }
  if (saltBytes.length < 16 || saltBytes.length > 64) {
    invalid('The backup encryption salt has an invalid length.');
  }
  if (
    value.algorithm !== 'argon2id' ||
    value.memoryKiB !== BACKUP_KDF_PARAMS.memoryKiB ||
    value.iterations !== BACKUP_KDF_PARAMS.iterations ||
    value.parallelism !== BACKUP_KDF_PARAMS.parallelism ||
    value.hashLength !== BACKUP_KDF_PARAMS.hashLength
  ) {
    invalid('The backup uses unsupported encryption parameters.');
  }
  return {
    algorithm: 'argon2id',
    salt,
    memoryKiB: BACKUP_KDF_PARAMS.memoryKiB,
    iterations: BACKUP_KDF_PARAMS.iterations,
    parallelism: BACKUP_KDF_PARAMS.parallelism,
    hashLength: BACKUP_KDF_PARAMS.hashLength,
  };
}

function validatePreferencesStrict(value: unknown): AppPreferences {
  if (!isRecord(value) || value.version !== 1) {
    invalid('The backup contains invalid preferences.');
  }
  const autoLockEnabled = value.autoLockEnabled;
  if (autoLockEnabled !== undefined && typeof autoLockEnabled !== 'boolean') {
    invalid('The backup contains an invalid auto-lock setting.');
  }
  const id = value.keepassHelperExtensionId;
  let keepassHelperExtensionId: string | null = null;
  if (id !== null) {
    if (typeof id !== 'string' || id.length === 0 || id.length > MAX_KEEPASS_EXTENSION_ID_LENGTH) {
      invalid('The backup contains an invalid KeePassHelper ID.');
    }
    const normalized = normalizeCustomKeepassHelperId(id);
    if (!normalized.ok || normalized.value === null) {
      invalid('The backup contains an invalid KeePassHelper ID.');
    }
    keepassHelperExtensionId = normalized.value;
  }
  return {
    version: 1,
    keepassHelperExtensionId,
    // Backups created before the preference existed stay disabled by default.
    autoLockEnabled: autoLockEnabled === true,
  };
}

export function validateBackupPayload(value: unknown): BackupPayload {
  if (!isRecord(value)) invalid('The backup content is missing.');
  let vault: VaultRecord;
  try {
    vault = validateVaultRecord(value.vault);
  } catch (error) {
    if (error instanceof VaultError) invalid('The backup contains invalid vault data.');
    throw error;
  }
  return {
    vault,
    preferences: validatePreferencesStrict(value.preferences),
  };
}

function backupAad(createdAt: string, kdf: KdfParams, iv: Uint8Array): Uint8Array {
  return utf8Encode(
    `${BACKUP_FORMAT}:v${BACKUP_VERSION}|${createdAt}|` +
    `${kdf.algorithm}|${kdf.salt}|${kdf.memoryKiB}|${kdf.iterations}|` +
    `${kdf.parallelism}|${kdf.hashLength}|${toBase64(iv)}`,
  );
}

async function deriveBackupKey(password: string, kdf: KdfParams): Promise<CryptoKey> {
  const keyBytes = await argon2id({
    password,
    salt: fromBase64(kdf.salt, 256),
    iterations: kdf.iterations,
    parallelism: kdf.parallelism,
    memorySize: kdf.memoryKiB,
    hashLength: kdf.hashLength,
    outputType: 'binary',
  });
  try {
    return await crypto.subtle.importKey(
      'raw',
      asBufferSource(keyBytes),
      { name: 'AES-GCM' },
      false,
      ['encrypt', 'decrypt'],
    );
  } finally {
    keyBytes.fill(0);
  }
}

function parseEnvelope(content: unknown): {
  createdAt: string;
  kdf: KdfParams;
  iv: Uint8Array;
  ciphertext: Uint8Array;
} {
  if (typeof content !== 'string' || content.length === 0) {
    invalid('Choose a Libre SSH Agent backup file.');
  }
  // Envelopes are ASCII JSON, so code-unit length is a safe upper bound on
  // the encoded byte length and avoids allocating before rejecting.
  if (content.length > MAX_BACKUP_FILE_BYTES) {
    throw new BackupError('backup-too-large', 'The backup file is too large.');
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(content);
  } catch {
    invalid('This is not a valid Libre SSH Agent backup file.');
  }
  if (!isRecord(parsed) || parsed.format !== BACKUP_FORMAT) {
    invalid('This is not a Libre SSH Agent backup file.');
  }
  if (typeof parsed.version !== 'number' || parsed.version !== BACKUP_VERSION) {
    throw new BackupError(
      'unsupported-backup-version',
      'This backup uses an unsupported format version.',
    );
  }
  const createdAt = parsed.createdAt;
  if (typeof createdAt !== 'string' || createdAt.length > 64) {
    invalid('The backup creation time is invalid.');
  }
  try {
    if (new Date(createdAt).toISOString() !== createdAt) {
      invalid('The backup creation time is invalid.');
    }
  } catch {
    invalid('The backup creation time is invalid.');
  }
  const kdf = validateBackupKdf(parsed.kdf);
  if (!isRecord(parsed.cipher) || parsed.cipher.algorithm !== 'aes-256-gcm') {
    invalid('The backup encryption header is invalid.');
  }
  const ivValue = parsed.cipher.iv;
  const ciphertextValue = parsed.cipher.ciphertext;
  if (typeof ivValue !== 'string' || typeof ciphertextValue !== 'string') {
    invalid('The backup encryption header is invalid.');
  }
  let iv: Uint8Array;
  try {
    iv = fromBase64(ivValue, 64);
  } catch {
    invalid('The backup encryption header is invalid.');
  }
  if (iv.length !== 12) invalid('The backup encryption header is invalid.');
  let ciphertext: Uint8Array;
  try {
    ciphertext = fromBase64(ciphertextValue, MAX_BACKUP_FILE_BYTES);
  } catch {
    invalid('The backup encryption data is invalid.');
  }
  if (ciphertext.length === 0 || ciphertext.length > MAX_BACKUP_FILE_BYTES) {
    throw new BackupError('backup-too-large', 'The backup file is too large.');
  }
  return {
    createdAt: createdAt as string,
    kdf,
    iv,
    ciphertext,
  };
}

export async function encryptBackup(payload: BackupPayload, password: string): Promise<BackupExportResult> {
  validatePassword(password);
  const validated = validateBackupPayload(payload);
  const createdAt = new Date().toISOString();
  const kdf: KdfParams = {
    algorithm: BACKUP_KDF_PARAMS.algorithm,
    salt: toBase64(randomBytes(16)),
    memoryKiB: BACKUP_KDF_PARAMS.memoryKiB,
    iterations: BACKUP_KDF_PARAMS.iterations,
    parallelism: BACKUP_KDF_PARAMS.parallelism,
    hashLength: BACKUP_KDF_PARAMS.hashLength,
  };
  const iv = randomBytes(12);
  const plaintext = utf8Encode(JSON.stringify(validated));
  try {
    const key = await deriveBackupKey(password, kdf);
    let encrypted: ArrayBuffer;
    try {
      encrypted = await crypto.subtle.encrypt(
        {
          name: 'AES-GCM',
          iv: asBufferSource(iv),
          additionalData: asBufferSource(backupAad(createdAt, kdf, iv)),
          tagLength: 128,
        },
        key,
        asBufferSource(plaintext),
      );
    } catch {
      throw new BackupError('invalid-backup', 'The backup could not be encrypted.');
    }
    const envelope: EncryptedBackupEnvelope = {
      format: BACKUP_FORMAT,
      version: BACKUP_VERSION,
      createdAt,
      kdf,
      cipher: {
        algorithm: 'aes-256-gcm',
        iv: toBase64(iv),
        ciphertext: toBase64(new Uint8Array(encrypted)),
      },
    };
    const content = JSON.stringify(envelope, null, 2) + '\n';
    if (content.length > MAX_BACKUP_FILE_BYTES) {
      throw new BackupError('backup-too-large', 'This backup is too large to export.');
    }
    return {
      filename: `libre-ssh-agent-backup-${createdAt.slice(0, 10)}.json`,
      content,
    };
  } finally {
    plaintext.fill(0);
  }
}

export async function decryptBackup(content: unknown, password: unknown): Promise<BackupPayload> {
  validatePassword(password);
  const envelope = parseEnvelope(content);
  let key: CryptoKey;
  try {
    key = await deriveBackupKey(password, envelope.kdf);
  } catch {
    throw new BackupError('invalid-backup', 'The backup encryption parameters are invalid.');
  }
  let plain: Uint8Array;
  try {
    const decrypted = await crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: asBufferSource(envelope.iv),
        additionalData: asBufferSource(backupAad(envelope.createdAt, envelope.kdf, envelope.iv)),
        tagLength: 128,
      },
      key,
      asBufferSource(envelope.ciphertext),
    );
    plain = new Uint8Array(decrypted);
  } catch {
    throw new BackupError(
      'wrong-password-or-corrupt',
      'Wrong password, or the backup file is damaged.',
    );
  }
  try {
    let parsed: unknown;
    try {
      parsed = JSON.parse(utf8Decode(plain));
    } catch {
      invalid('The backup content is damaged.');
    }
    return validateBackupPayload(parsed);
  } finally {
    plain.fill(0);
  }
}
