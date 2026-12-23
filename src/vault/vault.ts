// Password-based storage for the SSH agent.
//
// Password --Argon2id--> key-check value + AES-256-GCM master key.
// Only private key material is encrypted with the master key. Each private key
// has its own ciphertext with a unique IV and authenticated data binding the
// key record, so ciphertexts cannot be swapped between keys. Key names, public
// keys, destination mappings, and agent settings are stored in the clear so
// they remain usable while the key material is locked.
//
// Format 1 records encrypted the whole payload at once. Format 2 records used
// the legacy "chrome-ssh-agent" crypto labels. Both are still readable here so
// the service worker or vault module can migrate them when the user next
// unlocks.

import { argon2id } from 'hash-wasm';
import {
  asBufferSource,
  concatBytes,
  fromBase64,
  randomBytes,
  toBase64,
  utf8Encode,
  fromBase64Url,
} from '../shared/bytes';
import {
  KeyAlgorithm,
  parsePublicBlob,
  publicBlobFromJwk,
} from '../shared/keys';
import { inspectOpenSshPrivateKey } from '../shared/openssh';
import { MIN_MASTER_PASSWORD_LENGTH } from '../shared/password-policy';
import {
  DEFAULT_TIMED_GRANT_MINUTES,
  isTimedGrantMinutes,
  type TimedGrantMinutes,
} from '../shared/timed-grant';

export const VAULT_FORMAT = 3;
export const PREVIOUS_VAULT_FORMAT = 2;
export const LEGACY_VAULT_FORMAT = 1;
export const VAULT_STORAGE_KEY = 'vault';
export const MIN_PASSWORD_LENGTH = MIN_MASTER_PASSWORD_LENGTH;
export const MAX_KEY_COUNT = 100;
export const MAX_HOST_MAPPINGS = 200;

export interface KdfParams {
  algorithm: 'argon2id';
  salt: string;
  memoryKiB: number;
  iterations: number;
  parallelism: number;
  hashLength: number;
}

export interface SealedCipher {
  algorithm: 'aes-256-gcm';
  iv: string;
  ciphertext: string;
}

export interface WrappedCipher {
  algorithm: 'aes-256-gcm';
  iv: string;
  ciphertext: string;
}

export interface WrappedPrivateJwk {
  format: 1;
  kdf: KdfParams;
  cipher: WrappedCipher;
}

export type PrivateKeyFormat = 'jwk' | 'openssh-encrypted' | 'wrapped-jwk';

export type PrivateKeyPayload =
  | { format: 'jwk'; privateJwk: JsonWebKey }
  | { format: 'openssh-encrypted'; encryptedOpenSsh: string }
  | { format: 'wrapped-jwk'; wrappedPrivateJwk: WrappedPrivateJwk };

export interface StoredKey {
  id: string;
  name: string;
  algorithm: KeyAlgorithm;
  publicBlob: string;
  fingerprint: string;
  rsaBits?: number;
  createdAt: number;
  privateKeyFormat: PrivateKeyFormat;
  sealedPrivateKey: SealedCipher;
}

// Current and previous records share the same layout: everything except each
// key's sealedPrivateKey is plaintext metadata. There is no record-wide cipher.
export interface VaultRecordBase {
  kdf: KdfParams;
  keyCheck: string;
  keys: StoredKey[];
  hostMappings: HostMapping[];
  settings: AgentSettings;
}

export interface VaultRecord extends VaultRecordBase {
  format: typeof VAULT_FORMAT;
}

export interface PreviousVaultRecord extends VaultRecordBase {
  format: typeof PREVIOUS_VAULT_FORMAT;
}

export interface LegacyVaultRecord {
  format: 1;
  kdf: KdfParams;
  cipher: {
    algorithm: 'aes-256-gcm';
    iv: string;
    ciphertext: string;
  };
}

export interface LegacyStoredKey {
  id: string;
  name: string;
  algorithm: KeyAlgorithm;
  publicBlob: string;
  fingerprint: string;
  privateJwk?: JsonWebKey;
  wrappedPrivateJwk?: WrappedPrivateJwk;
  encryptedOpenSsh?: string;
  rsaBits?: number;
  createdAt: number;
}

// Destination remembered by host key fingerprint learned from session-bind.
// The host key itself is not stored; the fingerprint is enough to recognize
// the same server.
export interface HostMapping {
  fingerprint: string;
  keyType: string;
  label?: string;
  keyIds: string[];
}

export type UnboundPolicy = 'ask' | 'offer-all' | 'none';

export interface AgentSettings {
  alwaysConfirmSelection: boolean;
  allowForwarding: boolean;
  unboundPolicy: UnboundPolicy;
  // Timed destination key selection and timed key decryption are separate.
  selectionTimedMinutes: TimedGrantMinutes;
  decryptionTimedMinutes: TimedGrantMinutes;
}

export const DEFAULT_AGENT_SETTINGS: AgentSettings = {
  alwaysConfirmSelection: true,
  allowForwarding: false,
  unboundPolicy: 'ask',
  selectionTimedMinutes: DEFAULT_TIMED_GRANT_MINUTES,
  decryptionTimedMinutes: DEFAULT_TIMED_GRANT_MINUTES,
};

export function defaultAgentSettings(): AgentSettings {
  return { ...DEFAULT_AGENT_SETTINGS };
}

// Legacy (format 1) decrypted payload, kept for migration.
export interface VaultPayload {
  version: 1;
  keys: LegacyStoredKey[];
  hostMappings: HostMapping[];
  settings: AgentSettings;
}

export const DEFAULT_KDF_PARAMS: Omit<KdfParams, 'salt'> = {
  algorithm: 'argon2id',
  memoryKiB: 65536,
  iterations: 3,
  parallelism: 1,
  hashLength: 32,
};

export class VaultError extends Error {
  constructor(public readonly code: string, message: string) {
    super(message);
    this.name = 'VaultError';
  }
}

function validateKdf(kdf: unknown): KdfParams {
  if (!kdf || typeof kdf !== 'object') throw new VaultError('invalid-vault', 'KDF header is missing');
  const value = kdf as Record<string, unknown>;
  if (value.algorithm !== 'argon2id') throw new VaultError('invalid-vault', 'Unsupported KDF algorithm');
  const salt = value.salt;
  const memoryKiB = value.memoryKiB;
  const iterations = value.iterations;
  const parallelism = value.parallelism;
  const hashLength = value.hashLength;
  if (typeof salt !== 'string') throw new VaultError('invalid-vault', 'KDF salt is missing');
  let saltBytes: Uint8Array;
  try {
    saltBytes = fromBase64(salt);
  } catch {
    throw new VaultError('invalid-vault', 'KDF salt is invalid');
  }
  if (saltBytes.length < 16 || saltBytes.length > 64) {
    throw new VaultError('invalid-vault', 'KDF salt has an invalid length');
  }
  if (
    !Number.isInteger(memoryKiB) || (memoryKiB as number) < 1024 || (memoryKiB as number) > 1_048_576 ||
    !Number.isInteger(iterations) || (iterations as number) < 1 || (iterations as number) > 16 ||
    !Number.isInteger(parallelism) || (parallelism as number) < 1 || (parallelism as number) > 4 ||
    hashLength !== 32
  ) {
    throw new VaultError('invalid-vault', 'KDF parameters are out of range');
  }
  return {
    algorithm: 'argon2id',
    salt,
    memoryKiB: memoryKiB as number,
    iterations: iterations as number,
    parallelism: parallelism as number,
    hashLength: 32,
  };
}

async function deriveKeyBytes(password: string, kdf: KdfParams): Promise<Uint8Array> {
  return argon2id({
    password,
    salt: fromBase64(kdf.salt),
    iterations: kdf.iterations,
    parallelism: kdf.parallelism,
    memorySize: kdf.memoryKiB,
    hashLength: kdf.hashLength,
    outputType: 'binary',
  });
}

function keyCheckLabel(format: 2 | 3): string {
  return format === 3
    ? 'libre-ssh-agent:key-check:v3|'
    : 'chrome-ssh-agent:key-check:v2|';
}

async function computeKeyCheck(keyBytes: Uint8Array, format: 2 | 3): Promise<string> {
  const checkInput = concatBytes(utf8Encode(keyCheckLabel(format)), keyBytes);
  const check = new Uint8Array(await crypto.subtle.digest('SHA-256', asBufferSource(checkInput)));
  return toBase64(check);
}

// Derives the AES key and keeps the derived bytes available so callers that
// need checks for more than one format (vault migration) can reuse one Argon2
// evaluation. The caller must wipe keyBytes in a finally block.
async function deriveKeyMaterial(
  password: string,
  kdf: KdfParams,
): Promise<{ masterKey: CryptoKey; keyBytes: Uint8Array }> {
  const keyBytes = await deriveKeyBytes(password, kdf);
  try {
    const masterKey = await crypto.subtle.importKey(
      'raw',
      asBufferSource(keyBytes),
      { name: 'AES-GCM' },
      false,
      ['encrypt', 'decrypt'],
    );
    return { masterKey, keyBytes };
  } catch {
    keyBytes.fill(0);
    throw new VaultError('invalid-vault', 'Could not initialize the encryption key');
  }
}

// Derives the AES key and an independent key-check value. The check value
// authenticates the password without encrypting any non-key data.
async function deriveMasterKey(
  password: string,
  kdf: KdfParams,
  format: 2 | 3 = VAULT_FORMAT,
): Promise<{ masterKey: CryptoKey; keyCheck: string }> {
  const { masterKey, keyBytes } = await deriveKeyMaterial(password, kdf);
  try {
    const keyCheck = await computeKeyCheck(keyBytes, format);
    return { masterKey, keyCheck };
  } finally {
    keyBytes.fill(0);
  }
}

function normalizeUnboundPolicy(value: unknown): AgentSettings['unboundPolicy'] {
  if (value === 'none') return 'none';
  if (value === 'offer-all') return 'offer-all';
  // Older vaults stored "all" for the old "ask" behavior; keep it as ask so
  // upgrading never silently starts offering every key.
  return 'ask';
}

function validateSettings(value: unknown): AgentSettings {
  const raw = value && typeof value === 'object' && !Array.isArray(value)
    ? value as Record<string, unknown>
    : {};
  return {
    alwaysConfirmSelection: typeof raw.alwaysConfirmSelection === 'boolean'
      ? raw.alwaysConfirmSelection
      : DEFAULT_AGENT_SETTINGS.alwaysConfirmSelection,
    allowForwarding: typeof raw.allowForwarding === 'boolean'
      ? raw.allowForwarding
      : DEFAULT_AGENT_SETTINGS.allowForwarding,
    unboundPolicy: normalizeUnboundPolicy(raw.unboundPolicy),
    // Older vaults stored one timed duration for both purposes; keep it as the
    // starting value for both independent settings.
    selectionTimedMinutes: isTimedGrantMinutes(raw.selectionTimedMinutes)
      ? raw.selectionTimedMinutes
      : isTimedGrantMinutes(raw.timedGrantMinutes)
        ? raw.timedGrantMinutes
        : DEFAULT_AGENT_SETTINGS.selectionTimedMinutes,
    decryptionTimedMinutes: isTimedGrantMinutes(raw.decryptionTimedMinutes)
      ? raw.decryptionTimedMinutes
      : isTimedGrantMinutes(raw.timedGrantMinutes)
        ? raw.timedGrantMinutes
        : DEFAULT_AGENT_SETTINGS.decryptionTimedMinutes,
  };
}

const KEY_ID_PATTERN = /^[a-zA-Z0-9-]{1,64}$/;

function validateHostMappings(value: unknown, keyIds: Set<string>): HostMapping[] {
  if (value === undefined) return [];
  if (!Array.isArray(value)) throw new VaultError('invalid-vault', 'Host mappings are invalid');
  if (value.length > MAX_HOST_MAPPINGS) {
    throw new VaultError('invalid-vault', 'Contains too many host mappings');
  }
  const mappings: HostMapping[] = [];
  const seen = new Set<string>();
  for (const raw of value) {
    if (!raw || typeof raw !== 'object') throw new VaultError('invalid-vault', 'Invalid host mapping');
    const mapping = raw as Record<string, unknown>;
    if (
      typeof mapping.fingerprint !== 'string' ||
      mapping.fingerprint.length < 1 || mapping.fingerprint.length > 200 ||
      seen.has(mapping.fingerprint)
    ) {
      throw new VaultError('invalid-vault', 'Invalid host fingerprint');
    }
    if (typeof mapping.keyType !== 'string' || mapping.keyType.length < 1 || mapping.keyType.length > 64) {
      throw new VaultError('invalid-vault', 'Invalid host key type');
    }
    if (mapping.label !== undefined && (typeof mapping.label !== 'string' || mapping.label.length > 80)) {
      throw new VaultError('invalid-vault', 'Invalid host label');
    }
    if (!Array.isArray(mapping.keyIds)) throw new VaultError('invalid-vault', 'Invalid host key list');
    const ids: string[] = [];
    const idSeen = new Set<string>();
    for (const id of mapping.keyIds) {
      if (typeof id !== 'string' || !KEY_ID_PATTERN.test(id) || idSeen.has(id)) {
        throw new VaultError('invalid-vault', 'Invalid host key identifier');
      }
      idSeen.add(id);
      // Drop references to keys that are no longer present.
      if (keyIds.has(id)) ids.push(id);
    }
    if (ids.length === 0) continue;
    seen.add(mapping.fingerprint);
    mappings.push({
      fingerprint: mapping.fingerprint,
      keyType: mapping.keyType,
      ...(mapping.label ? { label: mapping.label } : {}),
      keyIds: ids,
    });
  }
  return mappings;
}

function validateKeyHeader(key: Record<string, unknown>, ids: Set<string>): {
  id: string;
  name: string;
  algorithm: KeyAlgorithm;
  publicBlob: string;
  fingerprint: string;
  rsaBits?: number;
  createdAt: number;
} {
  if (typeof key.id !== 'string' || !KEY_ID_PATTERN.test(key.id) || ids.has(key.id)) {
    throw new VaultError('invalid-vault', 'Invalid key identifier');
  }
  ids.add(key.id);
  if (typeof key.name !== 'string' || key.name.length < 1 || key.name.length > 80) {
    throw new VaultError('invalid-vault', 'Invalid key name');
  }
  if (
    key.algorithm !== 'ssh-ed25519' &&
    key.algorithm !== 'ssh-rsa' &&
    key.algorithm !== 'ecdsa-sha2-nistp384'
  ) {
    throw new VaultError('invalid-vault', 'Unsupported key algorithm');
  }
  if (typeof key.publicBlob !== 'string' || typeof key.fingerprint !== 'string') {
    throw new VaultError('invalid-vault', 'Invalid public key record');
  }
  if (typeof key.createdAt !== 'number' || !Number.isFinite(key.createdAt)) {
    throw new VaultError('invalid-vault', 'Invalid key timestamp');
  }
  let publicBlob: Uint8Array;
  try {
    publicBlob = fromBase64(key.publicBlob);
  } catch {
    throw new VaultError('invalid-vault', 'Invalid public key encoding');
  }
  let parsed;
  try {
    parsed = parsePublicBlob(publicBlob);
  } catch {
    throw new VaultError('invalid-vault', 'Invalid public key blob');
  }
  if (parsed.algorithm !== key.algorithm) throw new VaultError('invalid-vault', 'Key type mismatch');
  let rsaBits: number | undefined;
  if (key.algorithm === 'ssh-rsa') {
    if (typeof key.rsaBits !== 'number' || !Number.isInteger(key.rsaBits) || key.rsaBits < 2048 || key.rsaBits > 8192) {
      throw new VaultError('invalid-vault', 'Invalid RSA key size');
    }
    rsaBits = key.rsaBits;
  }
  return {
    id: key.id,
    name: key.name,
    algorithm: key.algorithm,
    publicBlob: key.publicBlob,
    fingerprint: key.fingerprint,
    ...(rsaBits !== undefined ? { rsaBits } : {}),
    createdAt: key.createdAt,
  };
}

function validateSealedCipher(value: unknown): SealedCipher {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new VaultError('invalid-vault', 'Sealed private key is missing');
  }
  const sealed = value as Record<string, unknown>;
  if (sealed.algorithm !== 'aes-256-gcm' || typeof sealed.iv !== 'string' || typeof sealed.ciphertext !== 'string') {
    throw new VaultError('invalid-vault', 'Invalid sealed private key');
  }
  let iv: Uint8Array;
  let ciphertext: Uint8Array;
  try {
    iv = fromBase64(sealed.iv);
    ciphertext = fromBase64(sealed.ciphertext);
  } catch {
    throw new VaultError('invalid-vault', 'Invalid sealed private key encoding');
  }
  if (iv.length !== 12 || ciphertext.length === 0 || ciphertext.length > 1_500_000) {
    throw new VaultError('invalid-vault', 'Invalid sealed private key encoding');
  }
  return { algorithm: 'aes-256-gcm', iv: sealed.iv, ciphertext: sealed.ciphertext };
}

function validatePrivateKeyFormat(value: unknown): PrivateKeyFormat {
  if (value === 'jwk' || value === 'openssh-encrypted' || value === 'wrapped-jwk') return value;
  throw new VaultError('invalid-vault', 'Invalid private key format');
}

function validateKeyCheck(value: unknown): string {
  if (typeof value !== 'string') throw new VaultError('invalid-vault', 'Key check is missing');
  let bytes: Uint8Array;
  try {
    bytes = fromBase64(value);
  } catch {
    throw new VaultError('invalid-vault', 'Key check is invalid');
  }
  if (bytes.length !== 32) throw new VaultError('invalid-vault', 'Key check is invalid');
  return value;
}

function parseVaultRecord(
  value: unknown,
  expectedFormat: 2 | 3,
): VaultRecordBase & { format: 2 | 3 } {
  if (!value || typeof value !== 'object') throw new VaultError('invalid-vault', 'Vault record is missing');
  const record = value as Record<string, unknown>;
  if (record.format !== expectedFormat) {
    throw new VaultError('invalid-vault', 'Unsupported vault format');
  }
  const kdf = validateKdf(record.kdf);
  const keyCheck = validateKeyCheck(record.keyCheck);
  if (!Array.isArray(record.keys)) throw new VaultError('invalid-vault', 'Keys are missing');
  if (record.keys.length > MAX_KEY_COUNT) throw new VaultError('invalid-vault', 'Contains too many keys');
  const keys: StoredKey[] = [];
  const ids = new Set<string>();
  for (const raw of record.keys) {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
      throw new VaultError('invalid-vault', 'Invalid key record');
    }
    const key = raw as Record<string, unknown>;
    if (
      key.privateJwk !== undefined ||
      key.wrappedPrivateJwk !== undefined ||
      key.encryptedOpenSsh !== undefined
    ) {
      throw new VaultError('invalid-vault', 'Plaintext private key material is not allowed');
    }
    const header = validateKeyHeader(key, ids);
    const privateKeyFormat = validatePrivateKeyFormat(key.privateKeyFormat);
    const sealedPrivateKey = validateSealedCipher(key.sealedPrivateKey);
    keys.push({ ...header, privateKeyFormat, sealedPrivateKey });
  }
  return {
    format: expectedFormat,
    kdf,
    keyCheck,
    keys,
    hostMappings: validateHostMappings(record.hostMappings, ids),
    settings: validateSettings(record.settings),
  };
}

export function validateVaultRecord(value: unknown): VaultRecord {
  return parseVaultRecord(value, VAULT_FORMAT) as VaultRecord;
}

export function validatePreviousVaultRecord(value: unknown): PreviousVaultRecord {
  return parseVaultRecord(value, PREVIOUS_VAULT_FORMAT) as PreviousVaultRecord;
}

export function validateStoredVaultRecord(value: unknown): VaultRecord | PreviousVaultRecord {
  if (!value || typeof value !== 'object') throw new VaultError('invalid-vault', 'Vault record is missing');
  const format = (value as { format?: unknown }).format;
  if (format === VAULT_FORMAT) return parseVaultRecord(value, VAULT_FORMAT) as VaultRecord;
  if (format === PREVIOUS_VAULT_FORMAT) return parseVaultRecord(value, PREVIOUS_VAULT_FORMAT) as PreviousVaultRecord;
  throw new VaultError('invalid-vault', 'Unsupported vault format');
}

export function isLegacyVaultRecord(value: unknown): boolean {
  return !!value && typeof value === 'object' && (value as { format?: unknown }).format === LEGACY_VAULT_FORMAT;
}

function privateKeyAad(
  format: 2 | 3,
  kdf: KdfParams,
  iv: Uint8Array,
  key: Pick<StoredKey, 'id' | 'algorithm' | 'fingerprint' | 'privateKeyFormat'>,
): Uint8Array {
  const label = format === 3
    ? 'libre-ssh-agent:private-key:v3|'
    : 'chrome-ssh-agent:private-key:v2|';
  return utf8Encode(
    `${label}${kdf.algorithm}|${kdf.salt}|` +
    `${kdf.memoryKiB}|${kdf.iterations}|${kdf.parallelism}|${kdf.hashLength}|${toBase64(iv)}|` +
    `${key.id}|${key.privateKeyFormat}|${key.algorithm}|${key.fingerprint}`,
  );
}

function validatePrivateKeyPayload(payload: unknown, key: StoredKey): PrivateKeyPayload {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    throw new VaultError('invalid-vault', 'Private key material is corrupt');
  }
  const raw = payload as Record<string, unknown>;
  if (raw.format !== key.privateKeyFormat) {
    throw new VaultError('invalid-vault', 'Private key format does not match its record');
  }
  if (key.privateKeyFormat === 'jwk') {
    if (!raw.privateJwk || typeof raw.privateJwk !== 'object' || Array.isArray(raw.privateJwk)) {
      throw new VaultError('invalid-vault', 'Private key material is missing');
    }
    const privateJwk = raw.privateJwk as JsonWebKey;
    try {
      const derived = publicBlobFromJwk(key.algorithm, privateJwk);
      if (toBase64(derived) !== key.publicBlob) {
        throw new VaultError('invalid-vault', 'Private key does not match its public key');
      }
    } catch (error) {
      if (error instanceof VaultError) throw error;
      throw new VaultError('invalid-vault', 'Invalid private key material');
    }
    return { format: 'jwk', privateJwk };
  }
  if (key.privateKeyFormat === 'openssh-encrypted') {
    if (
      typeof raw.encryptedOpenSsh !== 'string' ||
      raw.encryptedOpenSsh.length === 0 ||
      raw.encryptedOpenSsh.length > 1_500_000
    ) {
      throw new VaultError('invalid-vault', 'Invalid encrypted OpenSSH key');
    }
    let inspected;
    try {
      inspected = inspectOpenSshPrivateKey(raw.encryptedOpenSsh);
    } catch {
      throw new VaultError('invalid-vault', 'Invalid encrypted OpenSSH key');
    }
    if (!inspected.encrypted) {
      throw new VaultError('invalid-vault', 'Stored OpenSSH key is not encrypted');
    }
    if (inspected.algorithm !== key.algorithm || toBase64(inspected.publicBlob) !== key.publicBlob) {
      throw new VaultError('invalid-vault', 'Private key does not match its public key');
    }
    return { format: 'openssh-encrypted', encryptedOpenSsh: inspected.keyText };
  }
  const wrappedPrivateJwk = validateWrappedPrivateJwk(raw.wrappedPrivateJwk);
  return { format: 'wrapped-jwk', wrappedPrivateJwk };
}

export async function sealPrivateKey(
  rawPayload: PrivateKeyPayload,
  masterKey: CryptoKey,
  kdf: KdfParams,
  key: Pick<StoredKey, 'id' | 'algorithm' | 'publicBlob' | 'fingerprint' | 'privateKeyFormat'>,
  format: 2 | 3 = VAULT_FORMAT,
): Promise<SealedCipher> {
  const safeKdf = validateKdf(kdf);
  // Validate before encrypting so invalid material is never written.
  validatePrivateKeyPayload(rawPayload, {
    ...key,
    name: '',
    createdAt: 0,
    sealedPrivateKey: { algorithm: 'aes-256-gcm', iv: '', ciphertext: '' },
  });
  const iv = randomBytes(12);
  const plaintext = utf8Encode(JSON.stringify(rawPayload));
  try {
    const encrypted = await crypto.subtle.encrypt(
      {
        name: 'AES-GCM',
        iv: asBufferSource(iv),
        additionalData: asBufferSource(privateKeyAad(format, safeKdf, iv, key)),
        tagLength: 128,
      },
      masterKey,
      asBufferSource(plaintext),
    );
    return { algorithm: 'aes-256-gcm', iv: toBase64(iv), ciphertext: toBase64(new Uint8Array(encrypted)) };
  } finally {
    plaintext.fill(0);
  }
}

export async function unsealPrivateKey(
  rawSealed: unknown,
  masterKey: CryptoKey,
  kdf: KdfParams,
  key: StoredKey,
  format: 2 | 3 = VAULT_FORMAT,
): Promise<PrivateKeyPayload> {
  const safeKdf = validateKdf(kdf);
  const sealed = validateSealedCipher(rawSealed);
  const iv = fromBase64(sealed.iv);
  const ciphertext = fromBase64(sealed.ciphertext);
  let plain: Uint8Array;
  try {
    const decrypted = await crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: asBufferSource(iv),
        additionalData: asBufferSource(privateKeyAad(format, safeKdf, iv, key)),
        tagLength: 128,
      },
      masterKey,
      asBufferSource(ciphertext),
    );
    plain = new Uint8Array(decrypted);
  } catch {
    throw new VaultError('invalid-vault', 'Private key material is corrupt or was moved between keys');
  }
  try {
    let parsed: unknown;
    try {
      parsed = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(plain));
    } catch {
      throw new VaultError('invalid-vault', 'Private key material is corrupt');
    }
    return validatePrivateKeyPayload(parsed, key);
  } finally {
    plain.fill(0);
  }
}

export function validateNewMasterPassword(password: unknown): asserts password is string {
  if (typeof password !== 'string' || password.length < MIN_PASSWORD_LENGTH) {
    throw new VaultError('weak-password', `Master password must be at least ${MIN_PASSWORD_LENGTH} characters`);
  }
}

export async function createVaultRecord(
  password: string,
  kdfOverrides: Partial<Omit<KdfParams, 'salt' | 'algorithm' | 'hashLength'>> = {},
): Promise<{ record: VaultRecord; masterKey: CryptoKey }> {
  validateNewMasterPassword(password);
  const kdf: KdfParams = {
    algorithm: 'argon2id',
    salt: toBase64(randomBytes(16)),
    memoryKiB: kdfOverrides.memoryKiB ?? DEFAULT_KDF_PARAMS.memoryKiB,
    iterations: kdfOverrides.iterations ?? DEFAULT_KDF_PARAMS.iterations,
    parallelism: kdfOverrides.parallelism ?? DEFAULT_KDF_PARAMS.parallelism,
    hashLength: 32,
  };
  validateKdf(kdf);
  const { masterKey, keyCheck } = await deriveMasterKey(password, kdf);
  const record: VaultRecord = {
    format: VAULT_FORMAT,
    kdf,
    keyCheck,
    keys: [],
    hostMappings: [],
    settings: defaultAgentSettings(),
  };
  return { record, masterKey };
}

async function upgradePreviousVaultRecord(
  record: PreviousVaultRecord,
  password: string,
): Promise<{ record: VaultRecord; masterKey: CryptoKey }> {
  const { masterKey, keyBytes } = await deriveKeyMaterial(password, record.kdf);
  try {
    const previousCheck = await computeKeyCheck(keyBytes, PREVIOUS_VAULT_FORMAT);
    if (previousCheck !== record.keyCheck) {
      throw new VaultError('invalid-password', 'Wrong master password.');
    }
    const keyCheck = await computeKeyCheck(keyBytes, VAULT_FORMAT);
    const keys: StoredKey[] = [];
    for (const key of record.keys) {
      const payload = await unsealPrivateKey(
        key.sealedPrivateKey,
        masterKey,
        record.kdf,
        key,
        PREVIOUS_VAULT_FORMAT,
      );
      const sealedPrivateKey = await sealPrivateKey(payload, masterKey, record.kdf, key);
      keys.push({ ...key, sealedPrivateKey });
    }
    return {
      record: validateVaultRecord({
        ...record,
        format: VAULT_FORMAT,
        keyCheck,
        keys,
      }),
      masterKey,
    };
  } finally {
    keyBytes.fill(0);
  }
}

export async function unlockVaultRecord(
  rawRecord: unknown,
  password: string,
): Promise<{ record: VaultRecord; masterKey: CryptoKey; migrated: boolean }> {
  const record = validateStoredVaultRecord(rawRecord);
  if (typeof password !== 'string' || password.length === 0) {
    throw new VaultError('invalid-password', 'Master password is required');
  }
  if (record.format === PREVIOUS_VAULT_FORMAT) {
    const upgraded = await upgradePreviousVaultRecord(record, password);
    return { ...upgraded, migrated: true };
  }
  const { masterKey, keyCheck } = await deriveMasterKey(password, record.kdf);
  if (keyCheck !== record.keyCheck) {
    throw new VaultError('invalid-password', 'Wrong master password.');
  }
  return { record, masterKey, migrated: false };
}

// Verifies the current password, derives a fresh master key from the new
// password, and reseals every private key under it. Metadata, host mappings,
// and settings are preserved. Any failure aborts without producing a record.
export async function changeVaultPassword(
  rawRecord: unknown,
  currentPassword: string,
  newPassword: string,
): Promise<{ record: VaultRecord; masterKey: CryptoKey }> {
  validateNewMasterPassword(newPassword);
  const opened = await unlockVaultRecord(rawRecord, currentPassword);
  const created = await createVaultRecord(newPassword);
  const keys: StoredKey[] = [];
  for (const key of opened.record.keys) {
    const payload = await unsealPrivateKey(
      key.sealedPrivateKey,
      opened.masterKey,
      opened.record.kdf,
      key,
    );
    const sealedPrivateKey = await sealPrivateKey(
      payload,
      created.masterKey,
      created.record.kdf,
      key,
    );
    keys.push({ ...key, sealedPrivateKey });
  }
  const record = validateVaultRecord({
    ...opened.record,
    kdf: created.record.kdf,
    keyCheck: created.record.keyCheck,
    keys,
  });
  return { record, masterKey: created.masterKey };
}

export async function verifyVaultPassword(record: VaultRecord, password: string): Promise<void> {
  if (typeof password !== 'string' || password.length === 0) {
    throw new VaultError('invalid-password', 'Master password is required');
  }
  const { keyCheck } = await deriveMasterKey(password, record.kdf);
  if (keyCheck !== record.keyCheck) {
    throw new VaultError('invalid-password', 'Wrong master password.');
  }
}

// --- legacy format 1 ------------------------------------------------------

export function emptyVaultPayload(): VaultPayload {
  return { version: 1, keys: [], hostMappings: [], settings: defaultAgentSettings() };
}

function legacyAad(kdf: KdfParams, iv: Uint8Array): Uint8Array {
  return utf8Encode(
    `chrome-ssh-agent:vault:v1|${kdf.algorithm}|${kdf.salt}|` +
    `${kdf.memoryKiB}|${kdf.iterations}|${kdf.parallelism}|${kdf.hashLength}|${toBase64(iv)}`,
  );
}

function buildKeyWrapAad(kdf: KdfParams, iv: Uint8Array): Uint8Array {
  return utf8Encode(
    `chrome-ssh-agent:key:v1|${kdf.algorithm}|${kdf.salt}|` +
    `${kdf.memoryKiB}|${kdf.iterations}|${kdf.parallelism}|${kdf.hashLength}|${toBase64(iv)}`,
  );
}

function validateWrappedPrivateJwk(value: unknown): WrappedPrivateJwk {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new VaultError('invalid-vault', 'Invalid wrapped private key');
  }
  const wrapped = value as Record<string, unknown>;
  if (wrapped.format !== 1) {
    throw new VaultError('invalid-vault', 'Unsupported wrapped private key format');
  }
  let kdf: KdfParams;
  try {
    kdf = validateKdf(wrapped.kdf);
  } catch (error) {
    if (error instanceof VaultError) throw error;
    throw new VaultError('invalid-vault', 'Invalid private key wrapping parameters');
  }
  if (!wrapped.cipher || typeof wrapped.cipher !== 'object' || Array.isArray(wrapped.cipher)) {
    throw new VaultError('invalid-vault', 'Invalid wrapped private key cipher');
  }
  const cipher = wrapped.cipher as Record<string, unknown>;
  if (cipher.algorithm !== 'aes-256-gcm' || typeof cipher.iv !== 'string' || typeof cipher.ciphertext !== 'string') {
    throw new VaultError('invalid-vault', 'Invalid wrapped private key cipher');
  }
  let iv: Uint8Array;
  let ciphertext: Uint8Array;
  try {
    iv = fromBase64(cipher.iv);
    ciphertext = fromBase64(cipher.ciphertext);
  } catch {
    throw new VaultError('invalid-vault', 'Invalid wrapped private key encoding');
  }
  if (iv.length !== 12 || ciphertext.length === 0 || ciphertext.length > 64 * 1024) {
    throw new VaultError('invalid-vault', 'Invalid wrapped private key encoding');
  }
  return {
    format: 1,
    kdf,
    cipher: { algorithm: 'aes-256-gcm', iv: cipher.iv, ciphertext: cipher.ciphertext },
  };
}

async function importPassphraseKey(passphrase: string, kdf: KdfParams): Promise<CryptoKey> {
  const keyBytes = await deriveKeyBytes(passphrase, kdf);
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

export async function wrapPrivateJwk(
  privateJwk: JsonWebKey,
  passphrase: string,
  kdfOverrides: Partial<Omit<KdfParams, 'salt' | 'algorithm' | 'hashLength'>> = {},
): Promise<WrappedPrivateJwk> {
  if (typeof passphrase !== 'string' || passphrase.length === 0) {
    throw new VaultError('invalid-passphrase', 'Key passphrase is required');
  }
  if (passphrase.length > 1024) {
    throw new VaultError('invalid-passphrase', 'Key passphrase is too long');
  }
  const kdf: KdfParams = {
    algorithm: 'argon2id',
    salt: toBase64(randomBytes(16)),
    memoryKiB: kdfOverrides.memoryKiB ?? DEFAULT_KDF_PARAMS.memoryKiB,
    iterations: kdfOverrides.iterations ?? DEFAULT_KDF_PARAMS.iterations,
    parallelism: kdfOverrides.parallelism ?? DEFAULT_KDF_PARAMS.parallelism,
    hashLength: 32,
  };
  validateKdf(kdf);
  const wrappingKey = await importPassphraseKey(passphrase, kdf);
  const iv = randomBytes(12);
  const plaintext = utf8Encode(JSON.stringify(privateJwk));
  try {
    const encrypted = await crypto.subtle.encrypt(
      {
        name: 'AES-GCM',
        iv: asBufferSource(iv),
        additionalData: asBufferSource(buildKeyWrapAad(kdf, iv)),
        tagLength: 128,
      },
      wrappingKey,
      asBufferSource(plaintext),
    );
    return {
      format: 1,
      kdf,
      cipher: { algorithm: 'aes-256-gcm', iv: toBase64(iv), ciphertext: toBase64(new Uint8Array(encrypted)) },
    };
  } finally {
    plaintext.fill(0);
  }
}

export async function unwrapPrivateJwk(
  rawWrapped: unknown,
  passphrase: string,
): Promise<JsonWebKey> {
  const wrapped = validateWrappedPrivateJwk(rawWrapped);
  if (typeof passphrase !== 'string' || passphrase.length === 0) {
    throw new VaultError('passphrase-required', 'Enter the key password.');
  }
  if (passphrase.length > 1024) {
    throw new VaultError('wrong-passphrase', 'Wrong key password.');
  }
  const wrappingKey = await importPassphraseKey(passphrase, wrapped.kdf);
  const iv = fromBase64(wrapped.cipher.iv);
  const ciphertext = fromBase64(wrapped.cipher.ciphertext);
  let plain: Uint8Array;
  try {
    const decrypted = await crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: asBufferSource(iv),
        additionalData: asBufferSource(buildKeyWrapAad(wrapped.kdf, iv)),
        tagLength: 128,
      },
      wrappingKey,
      asBufferSource(ciphertext),
    );
    plain = new Uint8Array(decrypted);
  } catch {
    throw new VaultError('wrong-passphrase', 'Wrong key password.');
  }
  try {
    let parsed: unknown;
    try {
      parsed = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(plain));
    } catch {
      throw new VaultError('invalid-vault', 'Wrapped private key is corrupt');
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new VaultError('invalid-vault', 'Wrapped private key is corrupt');
    }
    return parsed as JsonWebKey;
  } finally {
    plain.fill(0);
  }
}

function validateLegacyVaultPayload(value: unknown): VaultPayload {
  if (!value || typeof value !== 'object') throw new VaultError('invalid-vault', 'Vault payload is invalid');
  const payload = value as Record<string, unknown>;
  if (payload.version !== 1) throw new VaultError('invalid-vault', 'Unsupported vault version');
  if (!Array.isArray(payload.keys)) throw new VaultError('invalid-vault', 'Vault keys are missing');
  if (payload.keys.length > MAX_KEY_COUNT) throw new VaultError('invalid-vault', 'Vault contains too many keys');
  const keys: LegacyStoredKey[] = [];
  const ids = new Set<string>();
  for (const raw of payload.keys) {
    if (!raw || typeof raw !== 'object') throw new VaultError('invalid-vault', 'Invalid key record');
    const key = raw as Record<string, unknown>;
    if (
      key.privateJwk !== undefined ||
      key.wrappedPrivateJwk !== undefined ||
      key.encryptedOpenSsh !== undefined
    ) {
      const header = validateLegacyKeyHeader(key, ids);
      const hasPlain = key.privateJwk !== undefined;
      const hasWrapped = key.wrappedPrivateJwk !== undefined;
      const hasOpenSsh = key.encryptedOpenSsh !== undefined;
      if (Number(hasPlain) + Number(hasWrapped) + Number(hasOpenSsh) !== 1) {
        throw new VaultError('invalid-vault', 'Private key material is missing');
      }
      let privateJwk: JsonWebKey | undefined;
      let wrappedPrivateJwk: WrappedPrivateJwk | undefined;
      let encryptedOpenSsh: string | undefined;
      if (hasPlain) {
        if (!key.privateJwk || typeof key.privateJwk !== 'object' || Array.isArray(key.privateJwk)) {
          throw new VaultError('invalid-vault', 'Private key material is missing');
        }
        privateJwk = key.privateJwk as JsonWebKey;
        try {
          const derived = publicBlobFromJwk(header.algorithm, privateJwk);
          if (toBase64(derived) !== header.publicBlob) {
            throw new VaultError('invalid-vault', 'Private key does not match its public key');
          }
        } catch (error) {
          if (error instanceof VaultError) throw error;
          throw new VaultError('invalid-vault', 'Invalid private key material in vault');
        }
      } else if (hasWrapped) {
        wrappedPrivateJwk = validateWrappedPrivateJwk(key.wrappedPrivateJwk);
      } else {
        if (
          typeof key.encryptedOpenSsh !== 'string' ||
          key.encryptedOpenSsh.length === 0 ||
          key.encryptedOpenSsh.length > 2 * 1024 * 1024
        ) {
          throw new VaultError('invalid-vault', 'Invalid encrypted OpenSSH key in vault');
        }
        let inspected;
        try {
          inspected = inspectOpenSshPrivateKey(key.encryptedOpenSsh);
        } catch {
          throw new VaultError('invalid-vault', 'Invalid encrypted OpenSSH key in vault');
        }
        if (!inspected.encrypted) {
          throw new VaultError('invalid-vault', 'Stored OpenSSH key is not encrypted');
        }
        if (inspected.algorithm !== header.algorithm || toBase64(inspected.publicBlob) !== header.publicBlob) {
          throw new VaultError('invalid-vault', 'Private key does not match its public key');
        }
        encryptedOpenSsh = inspected.keyText;
      }
      let rsaBits = header.rsaBits;
      if (header.algorithm === 'ssh-rsa' && privateJwk) {
        if (typeof key.rsaBits !== 'number' || !Number.isInteger(key.rsaBits) || key.rsaBits < 2048 || key.rsaBits > 8192) {
          const modulus = typeof privateJwk.n === 'string' ? fromBase64Url(privateJwk.n) : new Uint8Array(0);
          let start = 0;
          while (start < modulus.length && modulus[start] === 0) start++;
          rsaBits = (modulus.length - start - 1) * 8 + (modulus[start] ? 32 - Math.clz32(modulus[start]) : 0);
        }
      }
      keys.push({
        ...header,
        ...(privateJwk ? { privateJwk } : {}),
        ...(wrappedPrivateJwk ? { wrappedPrivateJwk } : {}),
        ...(encryptedOpenSsh ? { encryptedOpenSsh } : {}),
        ...(rsaBits !== undefined ? { rsaBits } : {}),
      });
    } else {
      throw new VaultError('invalid-vault', 'Private key material is missing');
    }
  }
  return {
    version: 1,
    keys,
    hostMappings: validateHostMappings(payload.hostMappings, ids),
    settings: validateSettings(payload.settings),
  };
}

function validateLegacyKeyHeader(key: Record<string, unknown>, ids: Set<string>): {
  id: string;
  name: string;
  algorithm: KeyAlgorithm;
  publicBlob: string;
  fingerprint: string;
  rsaBits?: number;
  createdAt: number;
} {
  if (typeof key.id !== 'string' || !KEY_ID_PATTERN.test(key.id) || ids.has(key.id)) {
    throw new VaultError('invalid-vault', 'Invalid key identifier');
  }
  ids.add(key.id);
  if (typeof key.name !== 'string' || key.name.length < 1 || key.name.length > 80) {
    throw new VaultError('invalid-vault', 'Invalid key name');
  }
  if (
    key.algorithm !== 'ssh-ed25519' &&
    key.algorithm !== 'ssh-rsa' &&
    key.algorithm !== 'ecdsa-sha2-nistp384'
  ) {
    throw new VaultError('invalid-vault', 'Unsupported key algorithm in vault');
  }
  if (typeof key.publicBlob !== 'string' || typeof key.fingerprint !== 'string') {
    throw new VaultError('invalid-vault', 'Invalid public key record');
  }
  if (typeof key.createdAt !== 'number' || !Number.isFinite(key.createdAt)) {
    throw new VaultError('invalid-vault', 'Invalid key timestamp');
  }
  let publicBlob: Uint8Array;
  try {
    publicBlob = fromBase64(key.publicBlob);
  } catch {
    throw new VaultError('invalid-vault', 'Invalid public key encoding in vault');
  }
  try {
    const parsed = parsePublicBlob(publicBlob);
    if (parsed.algorithm !== key.algorithm) throw new VaultError('invalid-vault', 'Key type mismatch in vault');
  } catch (error) {
    if (error instanceof VaultError) throw error;
    throw new VaultError('invalid-vault', 'Invalid public key blob in vault');
  }
  let rsaBits: number | undefined;
  if (key.algorithm === 'ssh-rsa') {
    if (typeof key.rsaBits !== 'number' || !Number.isInteger(key.rsaBits) || key.rsaBits < 2048 || key.rsaBits > 8192) {
      if (key.privateJwk) {
        const modulus = typeof (key.privateJwk as JsonWebKey).n === 'string'
          ? fromBase64Url((key.privateJwk as JsonWebKey).n as string)
          : new Uint8Array(0);
        let start = 0;
        while (start < modulus.length && modulus[start] === 0) start++;
        rsaBits = (modulus.length - start - 1) * 8 + (modulus[start] ? 32 - Math.clz32(modulus[start]) : 0);
      } else {
        throw new VaultError('invalid-vault', 'Invalid RSA key size in vault');
      }
    } else {
      rsaBits = key.rsaBits;
    }
  }
  return {
    id: key.id,
    name: key.name,
    algorithm: key.algorithm,
    publicBlob: key.publicBlob,
    fingerprint: key.fingerprint,
    ...(rsaBits !== undefined ? { rsaBits } : {}),
    createdAt: key.createdAt,
  };
}

function validateLegacyVaultRecord(value: unknown): LegacyVaultRecord {
  if (!value || typeof value !== 'object') throw new VaultError('invalid-vault', 'Vault record is missing');
  const record = value as Record<string, unknown>;
  if (record.format !== LEGACY_VAULT_FORMAT) throw new VaultError('invalid-vault', 'Unsupported vault format');
  const kdf = validateKdf(record.kdf);
  const cipher = record.cipher;
  if (!cipher || typeof cipher !== 'object') throw new VaultError('invalid-vault', 'Vault cipher is missing');
  const c = cipher as Record<string, unknown>;
  if (c.algorithm !== 'aes-256-gcm' || typeof c.iv !== 'string' || typeof c.ciphertext !== 'string') {
    throw new VaultError('invalid-vault', 'Invalid vault cipher');
  }
  let iv: Uint8Array;
  try {
    iv = fromBase64(c.iv);
  } catch {
    throw new VaultError('invalid-vault', 'Invalid vault IV');
  }
  if (iv.length !== 12) throw new VaultError('invalid-vault', 'Invalid vault IV length');
  return { format: LEGACY_VAULT_FORMAT, kdf, cipher: { algorithm: 'aes-256-gcm', iv: c.iv, ciphertext: c.ciphertext } };
}

export async function unlockLegacyVaultRecord(
  rawRecord: unknown,
  password: string,
): Promise<{ payload: VaultPayload; masterKey: CryptoKey }> {
  const record = validateLegacyVaultRecord(rawRecord);
  if (typeof password !== 'string' || password.length === 0) {
    throw new VaultError('invalid-password', 'Master password is required');
  }
  const masterKey = await importPassphraseKey(password, record.kdf);
  let plain: Uint8Array;
  try {
    const iv = fromBase64(record.cipher.iv);
    const ciphertext = fromBase64(record.cipher.ciphertext);
    const decrypted = await crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: asBufferSource(iv),
        additionalData: asBufferSource(legacyAad(record.kdf, iv)),
        tagLength: 128,
      },
      masterKey,
      asBufferSource(ciphertext),
    );
    plain = new Uint8Array(decrypted);
  } catch {
    throw new VaultError('invalid-password', 'Wrong master password, or the vault is corrupt');
  }
  try {
    let parsed: unknown;
    try {
      parsed = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(plain));
    } catch {
      throw new VaultError('invalid-vault', 'Vault payload is corrupt');
    }
    return { payload: validateLegacyVaultPayload(parsed), masterKey };
  } finally {
    plain.fill(0);
  }
}

// Kept for tests that construct legacy payloads.
export function validateVaultPayload(value: unknown): VaultPayload {
  return validateLegacyVaultPayload(value);
}
