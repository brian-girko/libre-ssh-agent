// Importer for OpenSSH private keys ("openssh-key-v1").
// Supports unencrypted keys and passphrase-protected keys using bcrypt KDF
// with aes128-ctr, aes192-ctr, or aes256-ctr.

import bcryptPbkdf from 'bcrypt-pbkdf';
import {
  asBufferSource,
  concatBytes,
  fromBase64,
  fromBase64Url,
  randomBytes,
  toBase64,
  toBase64Url,
  utf8Decode,
  utf8Encode,
  wipe,
} from './bytes';
import {
  bigIntToUnsignedBytes,
  mpint,
  Reader,
  sshString,
  uint32,
  unsignedBytesToBigInt,
  WireError,
} from './ssh-wire';
import {
  bitLength,
  KeyAlgorithm,
  MIN_RSA_BITS,
  parsePublicBlob,
  publicBlobFromJwk,
} from './keys';

const MAGIC = utf8Encode('openssh-key-v1\0');
const MAX_KEY_FILE_BYTES = 512 * 1024;
const MAX_BCRYPT_ROUNDS = 1_000_000;
const MAX_RSA_BITS = 8192;
const GENERATED_CIPHER = 'aes256-ctr';
const GENERATED_BCRYPT_ROUNDS = 16;
const ARMOR_LINE_LENGTH = 70;

interface CipherSpec {
  keyLength: number;
  ivLength: number;
}

const CTR_CIPHERS: Record<string, CipherSpec> = {
  'aes128-ctr': { keyLength: 16, ivLength: 16 },
  'aes192-ctr': { keyLength: 24, ivLength: 16 },
  'aes256-ctr': { keyLength: 32, ivLength: 16 },
};

export class OpenSshImportError extends Error {
  constructor(message: string, public readonly code: string = 'import-failed') {
    super(message);
    this.name = 'OpenSshImportError';
  }
}

export interface ImportedOpenSshKey {
  algorithm: KeyAlgorithm;
  privateJwk: JsonWebKey;
  publicBlob: Uint8Array;
  comment: string;
  modulusBits?: number;
}

export interface InspectedOpenSshKey {
  encrypted: boolean;
  keyText: string;
  algorithm: KeyAlgorithm;
  publicBlob: Uint8Array;
  modulusBits?: number;
}

export interface OpenSshKeyMaterial {
  algorithm: KeyAlgorithm;
  privateJwk: JsonWebKey;
  publicBlob: Uint8Array;
  comment: string;
}

function startsWith(bytes: Uint8Array, prefix: Uint8Array): boolean {
  if (bytes.length < prefix.length) return false;
  for (let i = 0; i < prefix.length; i++) if (bytes[i] !== prefix[i]) return false;
  return true;
}

function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

function decodeArmor(text: string): Uint8Array {
  if (typeof text !== 'string' || text.length > MAX_KEY_FILE_BYTES * 2) {
    throw new OpenSshImportError('Key file is too large');
  }
  const match = /-----BEGIN OPENSSH PRIVATE KEY-----([\s\S]*?)-----END OPENSSH PRIVATE KEY-----/.exec(text);
  if (!match) {
    throw new OpenSshImportError(
      'Not an OpenSSH private key. Expected a file starting with "-----BEGIN OPENSSH PRIVATE KEY-----".',
    );
  }
  const compact = match[1].replace(/\s+/g, '');
  if (!compact) throw new OpenSshImportError('Key file is empty');
  let bytes: Uint8Array;
  try {
    bytes = fromBase64(compact);
  } catch {
    throw new OpenSshImportError('Key file contains invalid base64');
  }
  if (bytes.length > MAX_KEY_FILE_BYTES) throw new OpenSshImportError('Key file is too large');
  return bytes;
}

function encodeArmor(bytes: Uint8Array): string {
  const base64 = toBase64(bytes);
  const lines: string[] = [];
  for (let i = 0; i < base64.length; i += ARMOR_LINE_LENGTH) {
    lines.push(base64.slice(i, i + ARMOR_LINE_LENGTH));
  }
  return `-----BEGIN OPENSSH PRIVATE KEY-----\n${lines.join('\n')}\n-----END OPENSSH PRIVATE KEY-----\n`;
}

interface OpenSshEnvelope {
  keyText: string;
  cipherName: string;
  kdfName: string;
  kdfOptions: Uint8Array;
  outerPublicBlob: Uint8Array;
  encrypted: Uint8Array;
}

function parseEnvelope(keyText: string): OpenSshEnvelope {
  const bytes = decodeArmor(keyText);
  if (!startsWith(bytes, MAGIC)) {
    throw new OpenSshImportError('Unsupported private key format (expected openssh-key-v1)');
  }
  try {
    const reader = new Reader(bytes.subarray(MAGIC.length));
    const cipherName = reader.readUtf8();
    const kdfName = reader.readUtf8();
    const kdfOptions = reader.readString();
    const keyCount = reader.readUint32();
    if (keyCount !== 1) throw new OpenSshImportError('OpenSSH key files with multiple keys are not supported');
    const outerPublicBlob = reader.readString();
    const encrypted = reader.readString();
    if (reader.remaining !== 0) throw new OpenSshImportError('Unexpected trailing data in key file');
    return {
      keyText: encodeArmor(bytes),
      cipherName,
      kdfName,
      kdfOptions,
      outerPublicBlob,
      encrypted,
    };
  } catch (error) {
    if (error instanceof OpenSshImportError) throw error;
    if (error instanceof WireError) {
      throw new OpenSshImportError(`Could not parse OpenSSH key file: ${error.message}`);
    }
    throw error;
  }
}

interface EncryptionHeader {
  encrypted: boolean;
  spec?: CipherSpec;
  salt?: Uint8Array;
  rounds?: number;
}

function parseEncryptionHeader(
  cipherName: string,
  kdfName: string,
  kdfOptions: Uint8Array,
): EncryptionHeader {
  if (cipherName === 'none' && kdfName === 'none') {
    if (kdfOptions.length !== 0) throw new OpenSshImportError('Invalid unencrypted key header');
    return { encrypted: false };
  }
  if (cipherName === 'none' || kdfName === 'none') {
    throw new OpenSshImportError('Invalid OpenSSH key encryption header');
  }
  const spec = CTR_CIPHERS[cipherName];
  if (!spec) {
    throw new OpenSshImportError(
      `Unsupported private key cipher "${cipherName}". Re-encrypt it with: ssh-keygen -p -Z aes256-ctr -f <keyfile>`,
    );
  }
  if (kdfName !== 'bcrypt') {
    throw new OpenSshImportError(`Unsupported private key KDF "${kdfName}"`);
  }
  let salt: Uint8Array;
  let rounds: number;
  try {
    const kdfReader = new Reader(kdfOptions);
    salt = kdfReader.readString();
    rounds = kdfReader.readUint32();
    if (kdfReader.remaining !== 0) throw new OpenSshImportError('Invalid bcrypt KDF options');
  } catch (error) {
    if (error instanceof OpenSshImportError) throw error;
    if (error instanceof WireError) throw new OpenSshImportError('Invalid bcrypt KDF options');
    throw error;
  }
  if (rounds < 1 || rounds > MAX_BCRYPT_ROUNDS) {
    throw new OpenSshImportError('Unsupported bcrypt round count');
  }
  if (salt.length < 4 || salt.length > 1024) throw new OpenSshImportError('Invalid bcrypt salt');
  return { encrypted: true, spec, salt, rounds };
}

export function inspectOpenSshPrivateKey(keyText: string): InspectedOpenSshKey {
  const envelope = parseEnvelope(keyText);
  const header = parseEncryptionHeader(envelope.cipherName, envelope.kdfName, envelope.kdfOptions);
  if (header.encrypted && (envelope.encrypted.length === 0 || envelope.encrypted.length % 16 !== 0)) {
    throw new OpenSshImportError('Invalid encrypted private key section');
  }
  let publicInfo: ReturnType<typeof parsePublicBlob>;
  try {
    publicInfo = parsePublicBlob(envelope.outerPublicBlob);
  } catch (error) {
    if (error instanceof WireError) throw new OpenSshImportError(error.message);
    throw new OpenSshImportError(error instanceof Error ? error.message : 'Invalid public key');
  }
  return {
    encrypted: header.encrypted,
    keyText: envelope.keyText,
    algorithm: publicInfo.algorithm,
    publicBlob: envelope.outerPublicBlob,
    modulusBits: publicInfo.modulusBits,
  };
}

function readPrivateSection(
  section: Uint8Array,
  outerPublicBlob: Uint8Array,
): ImportedOpenSshKey {
  const reader = new Reader(section);
  const check1 = reader.readUint32();
  const check2 = reader.readUint32();
  if (check1 !== check2) {
    throw new OpenSshImportError('Wrong passphrase, or the OpenSSH key file is corrupt', 'wrong-passphrase');
  }
  const keyType = reader.readUtf8();
  let algorithm: KeyAlgorithm;
  let privateJwk: JsonWebKey;
  let publicBlob: Uint8Array;
  let comment: string;
  let modulusBits: number | undefined;

  if (keyType === 'ssh-ed25519') {
    algorithm = 'ssh-ed25519';
    const publicKey = reader.readString();
    const privateKey = reader.readString();
    comment = reader.readUtf8();
    if (publicKey.length !== 32 || privateKey.length !== 64) {
      throw new OpenSshImportError('Invalid Ed25519 key data');
    }
    if (!equalBytes(privateKey.subarray(32), publicKey)) {
      throw new OpenSshImportError('Ed25519 key data is inconsistent');
    }
    const seed = privateKey.subarray(0, 32);
    privateJwk = {
      kty: 'OKP',
      crv: 'Ed25519',
      x: toBase64Url(publicKey),
      d: toBase64Url(seed),
    };
    publicBlob = publicBlobFromJwk(algorithm, privateJwk);
  } else if (keyType === 'ssh-rsa') {
    algorithm = 'ssh-rsa';
    const n = reader.readMpint();
    const e = reader.readMpint();
    const d = reader.readMpint();
    const iqmp = reader.readMpint();
    const p = reader.readMpint();
    const q = reader.readMpint();
    comment = reader.readUtf8();

    const nInt = unsignedBytesToBigInt(n);
    const eInt = unsignedBytesToBigInt(e);
    const dInt = unsignedBytesToBigInt(d);
    const pInt = unsignedBytesToBigInt(p);
    const qInt = unsignedBytesToBigInt(q);
    const iqmpInt = unsignedBytesToBigInt(iqmp);
    const bits = bitLength(n);
    if (bits < MIN_RSA_BITS) {
      throw new OpenSshImportError('RSA keys smaller than 2048 bits are not supported');
    }
    if (bits > MAX_RSA_BITS) {
      throw new OpenSshImportError('RSA keys larger than 8192 bits are not supported');
    }
    if (eInt < 3n || (eInt & 1n) === 0n || pInt < 3n || qInt < 3n) {
      throw new OpenSshImportError('Invalid RSA key parameters');
    }
    if (pInt * qInt !== nInt) {
      throw new OpenSshImportError('Invalid RSA key: factors do not match the modulus');
    }
    if ((iqmpInt * qInt) % pInt !== 1n) {
      throw new OpenSshImportError('Invalid RSA key: CRT coefficient is inconsistent');
    }
    const dp = dInt % (pInt - 1n);
    const dq = dInt % (qInt - 1n);
    if ((eInt * dInt) % (pInt - 1n) !== 1n || (eInt * dInt) % (qInt - 1n) !== 1n) {
      throw new OpenSshImportError('Invalid RSA key: private exponent is inconsistent');
    }
    modulusBits = bits;
    privateJwk = {
      kty: 'RSA',
      n: toBase64Url(bigIntToUnsignedBytes(nInt)),
      e: toBase64Url(bigIntToUnsignedBytes(eInt)),
      d: toBase64Url(bigIntToUnsignedBytes(dInt)),
      p: toBase64Url(bigIntToUnsignedBytes(pInt)),
      q: toBase64Url(bigIntToUnsignedBytes(qInt)),
      dp: toBase64Url(bigIntToUnsignedBytes(dp)),
      dq: toBase64Url(bigIntToUnsignedBytes(dq)),
      qi: toBase64Url(bigIntToUnsignedBytes(iqmpInt)),
    };
    publicBlob = publicBlobFromJwk(algorithm, privateJwk);
  } else if (keyType === 'ecdsa-sha2-nistp384') {
    algorithm = 'ecdsa-sha2-nistp384';
    const curve = reader.readUtf8();
    const point = reader.readString();
    const scalar = reader.readMpint();
    comment = reader.readUtf8();
    if (curve !== 'nistp384') {
      throw new OpenSshImportError('Invalid ECDSA key curve');
    }
    if (point.length !== 97 || point[0] !== 0x04) {
      throw new OpenSshImportError('Invalid ECDSA P-384 public key data');
    }
    if (scalar.length === 0 || scalar.length > 48 || !scalar.some((byte) => byte !== 0)) {
      throw new OpenSshImportError('Invalid ECDSA P-384 private key data');
    }
    const d = new Uint8Array(48);
    d.set(scalar, 48 - scalar.length);
    privateJwk = {
      kty: 'EC',
      crv: 'P-384',
      x: toBase64Url(point.subarray(1, 49)),
      y: toBase64Url(point.subarray(49, 97)),
      d: toBase64Url(d),
    };
    publicBlob = publicBlobFromJwk(algorithm, privateJwk);
  } else {
    throw new OpenSshImportError(`Unsupported OpenSSH key type: ${keyType}`);
  }

  if (!equalBytes(publicBlob, outerPublicBlob)) {
    throw new OpenSshImportError('Embedded public key does not match the private key');
  }

  // OpenSSH pads the private section with 1, 2, 3, ... bytes.
  const padding = reader.readRest();
  if (padding.length === 0) throw new OpenSshImportError('OpenSSH key has no padding');
  for (let i = 0; i < padding.length; i++) {
    if (padding[i] !== i + 1) {
      throw new OpenSshImportError('OpenSSH key padding is invalid');
    }
  }

  return {
    algorithm,
    privateJwk,
    publicBlob,
    comment,
    modulusBits,
  };
}

async function deriveOpenSshCipherKey(
  spec: CipherSpec,
  salt: Uint8Array,
  rounds: number,
  passphrase: string,
  usage: 'encrypt' | 'decrypt',
): Promise<{ key: CryptoKey; iv: Uint8Array }> {
  const passwordBytes = utf8Encode(passphrase);
  const derived = new Uint8Array(spec.keyLength + spec.ivLength);
  try {
    bcryptPbkdf.pbkdf(
      passwordBytes,
      passwordBytes.length,
      salt,
      salt.length,
      derived,
      derived.length,
      rounds,
    );
    const keyBytes = derived.subarray(0, spec.keyLength);
    const iv = derived.slice(spec.keyLength, spec.keyLength + spec.ivLength);
    const key = await crypto.subtle.importKey(
      'raw',
      asBufferSource(keyBytes),
      { name: 'AES-CTR' },
      false,
      [usage],
    );
    return { key, iv };
  } finally {
    wipe(passwordBytes);
    wipe(derived);
  }
}

async function decryptPrivateSection(
  encrypted: Uint8Array,
  cipherName: string,
  kdfName: string,
  kdfOptions: Uint8Array,
  passphrase: string,
): Promise<Uint8Array> {
  const header = parseEncryptionHeader(cipherName, kdfName, kdfOptions);
  if (!header.encrypted) return encrypted.slice();
  if (typeof passphrase !== 'string' || passphrase.length === 0) {
    throw new OpenSshImportError('This key is encrypted. Enter its passphrase.', 'passphrase-required');
  }
  try {
    const { key, iv } = await deriveOpenSshCipherKey(
      header.spec!,
      header.salt!,
      header.rounds!,
      passphrase,
      'decrypt',
    );
    const plain = await crypto.subtle.decrypt(
      { name: 'AES-CTR', counter: asBufferSource(iv), length: 128 },
      key,
      asBufferSource(encrypted),
    );
    return new Uint8Array(plain);
  } catch (error) {
    if (error instanceof OpenSshImportError) throw error;
    throw new OpenSshImportError('Could not decrypt the OpenSSH key', 'wrong-passphrase');
  }
}

async function validateEcdsaP384KeyPair(privateJwk: JsonWebKey): Promise<void> {
  try {
    const privateKey = await crypto.subtle.importKey(
      'jwk',
      privateJwk,
      { name: 'ECDSA', namedCurve: 'P-384' },
      false,
      ['sign'],
    );
    const publicKey = await crypto.subtle.importKey(
      'jwk',
      { kty: 'EC', crv: 'P-384', x: privateJwk.x, y: privateJwk.y },
      { name: 'ECDSA', namedCurve: 'P-384' },
      false,
      ['verify'],
    );
    const probe = utf8Encode('openssh-key-consistency-check');
    const signature = await crypto.subtle.sign(
      { name: 'ECDSA', hash: 'SHA-384' },
      privateKey,
      asBufferSource(probe),
    );
    const valid = await crypto.subtle.verify(
      { name: 'ECDSA', hash: 'SHA-384' },
      publicKey,
      signature,
      asBufferSource(probe),
    );
    if (!valid) throw new Error('key mismatch');
  } catch {
    throw new OpenSshImportError('ECDSA private key does not match its public key');
  }
}

function requireJwkBytes(jwk: JsonWebKey, field: string): Uint8Array {
  const value = (jwk as Record<string, unknown>)[field];
  if (typeof value !== 'string' || value.length === 0) {
    throw new OpenSshImportError(`Private key is missing the ${field} field`);
  }
  return fromBase64Url(value);
}

function fixedWidthBytes(bytes: Uint8Array, size: number, field: string): Uint8Array {
  let start = 0;
  while (start < bytes.length && bytes[start] === 0) start++;
  const significant = bytes.subarray(start);
  if (significant.length > size) throw new OpenSshImportError(`Private key ${field} is too large`);
  const out = new Uint8Array(size);
  out.set(significant, size - significant.length);
  return out;
}

function buildPrivateSection(material: OpenSshKeyMaterial): Uint8Array {
  const { algorithm, privateJwk, comment } = material;
  let derived: Uint8Array;
  try {
    derived = publicBlobFromJwk(algorithm, privateJwk);
  } catch (error) {
    throw new OpenSshImportError(error instanceof Error ? error.message : 'Invalid private key material');
  }
  if (!equalBytes(derived, material.publicBlob)) {
    throw new OpenSshImportError('Private key does not match its public key');
  }

  const check = randomBytes(4);
  const parts: Uint8Array[] = [check, check];
  if (algorithm === 'ssh-ed25519') {
    const x = fixedWidthBytes(requireJwkBytes(privateJwk, 'x'), 32, 'x');
    const seed = fixedWidthBytes(requireJwkBytes(privateJwk, 'd'), 32, 'd');
    parts.push(
      sshString('ssh-ed25519'),
      sshString(x),
      sshString(concatBytes(seed, x)),
      sshString(comment),
    );
  } else if (algorithm === 'ssh-rsa') {
    const n = requireJwkBytes(privateJwk, 'n');
    const e = requireJwkBytes(privateJwk, 'e');
    const d = requireJwkBytes(privateJwk, 'd');
    const p = requireJwkBytes(privateJwk, 'p');
    const q = requireJwkBytes(privateJwk, 'q');
    const qi = requireJwkBytes(privateJwk, 'qi');
    parts.push(
      sshString('ssh-rsa'),
      mpint(n),
      mpint(e),
      mpint(d),
      mpint(qi),
      mpint(p),
      mpint(q),
      sshString(comment),
    );
  } else {
    const x = fixedWidthBytes(requireJwkBytes(privateJwk, 'x'), 48, 'x');
    const y = fixedWidthBytes(requireJwkBytes(privateJwk, 'y'), 48, 'y');
    const d = fixedWidthBytes(requireJwkBytes(privateJwk, 'd'), 48, 'd');
    parts.push(
      sshString('ecdsa-sha2-nistp384'),
      sshString('nistp384'),
      sshString(concatBytes(new Uint8Array([0x04]), x, y)),
      mpint(d),
      sshString(comment),
    );
  }

  const unpadded = concatBytes(...parts);
  const padLength = 16 - (unpadded.length % 16);
  const padding = new Uint8Array(padLength);
  for (let i = 0; i < padLength; i++) padding[i] = i + 1;
  return concatBytes(unpadded, padding);
}

export function serializeOpenSshPrivateKey(material: OpenSshKeyMaterial): string {
  const comment = material.comment.replace(/[\r\n]+/g, ' ').trim();
  const plain = buildPrivateSection({ ...material, comment });
  try {
    const blob = concatBytes(
      MAGIC,
      sshString('none'),
      sshString('none'),
      sshString(''),
      uint32(1),
      sshString(material.publicBlob),
      sshString(plain),
    );
    return encodeArmor(blob);
  } finally {
    wipe(plain);
  }
}

export async function encryptOpenSshPrivateKey(
  material: OpenSshKeyMaterial,
  passphrase: string,
): Promise<string> {
  if (typeof passphrase !== 'string' || passphrase.length === 0) {
    throw new OpenSshImportError('A key passphrase is required');
  }
  if (passphrase.length > 1024) {
    throw new OpenSshImportError('Key passphrase is too long');
  }
  const comment = material.comment.replace(/[\r\n]+/g, ' ').trim();
  const plain = buildPrivateSection({ ...material, comment });
  const salt = randomBytes(16);
  const rounds = GENERATED_BCRYPT_ROUNDS;
  const kdfOptions = concatBytes(sshString(salt), uint32(rounds));
  const spec = CTR_CIPHERS[GENERATED_CIPHER];
  try {
    const { key, iv } = await deriveOpenSshCipherKey(spec, salt, rounds, passphrase, 'encrypt');
    const ciphertext = new Uint8Array(await crypto.subtle.encrypt(
      { name: 'AES-CTR', counter: asBufferSource(iv), length: 128 },
      key,
      asBufferSource(plain),
    ));
    const blob = concatBytes(
      MAGIC,
      sshString(GENERATED_CIPHER),
      sshString('bcrypt'),
      sshString(kdfOptions),
      uint32(1),
      sshString(material.publicBlob),
      sshString(ciphertext),
    );
    return encodeArmor(blob);
  } finally {
    wipe(plain);
  }
}

export async function parseOpenSshPrivateKey(
  keyText: string,
  passphrase = '',
): Promise<ImportedOpenSshKey> {
  const envelope = parseEnvelope(keyText);
  const plain = await decryptPrivateSection(
    envelope.encrypted,
    envelope.cipherName,
    envelope.kdfName,
    envelope.kdfOptions,
    passphrase,
  );
  try {
    try {
      const imported = readPrivateSection(plain, envelope.outerPublicBlob);
      if (imported.algorithm === 'ecdsa-sha2-nistp384') {
        await validateEcdsaP384KeyPair(imported.privateJwk);
      }
      return imported;
    } catch (error) {
      if (error instanceof OpenSshImportError) throw error;
      if (error instanceof WireError) {
        throw new OpenSshImportError(`Could not parse OpenSSH private key: ${error.message}`);
      }
      throw error;
    }
  } finally {
    wipe(plain);
  }
}

export function readUtf8(bytes: Uint8Array): string {
  return utf8Decode(bytes);
}

export { sshString, mpint };
