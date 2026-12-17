// Key generation, import/export, and signing primitives for Ed25519, RSA, and
// ECDSA P-384.
// Private key material is handled as JWK only inside the service worker and is
// never sent to native-client or any extension page.

import {
  asBufferSource,
  concatBytes,
  fromBase64Url,
  toBase64,
  toBase64Url,
  utf8Encode,
} from './bytes';
import {
  mpint,
  Reader,
  signatureBlob,
  sshString,
  WireError,
} from './ssh-wire';

export type KeyAlgorithm = 'ssh-ed25519' | 'ssh-rsa' | 'ecdsa-sha2-nistp384';
export const RSA_SHA2_256 = 2;
export const RSA_SHA2_512 = 4;
export const MIN_RSA_BITS = 2048;
const ECDSA_P384_SIZE = 48;

export interface GeneratedKeyMaterial {
  algorithm: KeyAlgorithm;
  privateJwk: JsonWebKey;
  publicBlob: Uint8Array;
  modulusBits?: number;
}

export interface SigningKey {
  algorithm: KeyAlgorithm;
  ed25519?: CryptoKey;
  rsaSha256?: CryptoKey;
  rsaSha512?: CryptoKey;
  ecdsaP384?: CryptoKey;
  modulusBits?: number;
}

export class UnsupportedKeyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'UnsupportedKeyError';
  }
}

function subtle(): SubtleCrypto {
  return crypto.subtle;
}

function ed25519Params(): AlgorithmIdentifier {
  return { name: 'Ed25519' } as unknown as AlgorithmIdentifier;
}

function jwkUnsignedBytes(value: string | undefined, field: string): Uint8Array {
  if (!value) throw new UnsupportedKeyError(`Key is missing the ${field} field`);
  return fromBase64Url(value);
}

function fixedWidthUnsigned(bytes: Uint8Array, size: number): Uint8Array {
  let start = 0;
  while (start < bytes.length && bytes[start] === 0) start++;
  const significant = bytes.subarray(start);
  if (significant.length > size) throw new UnsupportedKeyError('Key component is too large');
  const out = new Uint8Array(size);
  out.set(significant, size - significant.length);
  return out;
}

function ecdsaP384Coordinate(value: string | undefined, field: string): Uint8Array {
  return fixedWidthUnsigned(jwkUnsignedBytes(value, field), ECDSA_P384_SIZE);
}

export function bitLength(bytes: Uint8Array): number {
  let i = 0;
  while (i < bytes.length && bytes[i] === 0) i++;
  if (i === bytes.length) return 0;
  return (bytes.length - i - 1) * 8 + (32 - Math.clz32(bytes[i]));
}

export function ed25519PublicBlob(publicKey: Uint8Array): Uint8Array {
  if (publicKey.length !== 32) throw new UnsupportedKeyError('Invalid Ed25519 public key');
  return concatBytes(sshString('ssh-ed25519'), sshString(publicKey));
}

export function rsaPublicBlob(exponent: Uint8Array, modulus: Uint8Array): Uint8Array {
  return concatBytes(sshString('ssh-rsa'), mpint(exponent), mpint(modulus));
}

export function publicBlobFromJwk(algorithm: KeyAlgorithm, jwk: JsonWebKey): Uint8Array {
  if (algorithm === 'ssh-ed25519') {
    if (jwk.kty !== 'OKP' || jwk.crv !== 'Ed25519') {
      throw new UnsupportedKeyError('JWK is not an Ed25519 key');
    }
    return ed25519PublicBlob(jwkUnsignedBytes(jwk.x, 'x'));
  }
  if (algorithm === 'ssh-rsa') {
    if (jwk.kty !== 'RSA') throw new UnsupportedKeyError('JWK is not an RSA key');
    return rsaPublicBlob(jwkUnsignedBytes(jwk.e, 'e'), jwkUnsignedBytes(jwk.n, 'n'));
  }
  if (algorithm === 'ecdsa-sha2-nistp384') {
    if (jwk.kty !== 'EC' || jwk.crv !== 'P-384') {
      throw new UnsupportedKeyError('JWK is not an ECDSA P-384 key');
    }
    const x = ecdsaP384Coordinate(jwk.x, 'x');
    const y = ecdsaP384Coordinate(jwk.y, 'y');
    const point = concatBytes(new Uint8Array([0x04]), x, y);
    return concatBytes(
      sshString('ecdsa-sha2-nistp384'),
      sshString('nistp384'),
      sshString(point),
    );
  }
  throw new UnsupportedKeyError('Unsupported key algorithm');
}

export function parsePublicBlob(blob: Uint8Array): { algorithm: KeyAlgorithm; modulusBits?: number } {
  let reader: Reader;
  let keyType: string;
  try {
    reader = new Reader(blob);
    keyType = reader.readUtf8();
  } catch (error) {
    throw new UnsupportedKeyError(error instanceof WireError ? error.message : 'Invalid public key');
  }
  let modulusBits: number | undefined;
  if (keyType === 'ssh-ed25519') {
    const publicKey = reader.readString();
    if (publicKey.length !== 32) throw new UnsupportedKeyError('Invalid Ed25519 public key');
  } else if (keyType === 'ssh-rsa') {
    reader.readMpint(); // e
    const modulus = reader.readMpint(); // n
    const bits = bitLength(modulus);
    if (bits < MIN_RSA_BITS) {
      throw new UnsupportedKeyError('RSA keys smaller than 2048 bits are not supported');
    }
    if (bits > 8192) {
      throw new UnsupportedKeyError('RSA keys larger than 8192 bits are not supported');
    }
    modulusBits = bits;
  } else if (keyType === 'ecdsa-sha2-nistp384') {
    if (reader.readUtf8() !== 'nistp384') {
      throw new UnsupportedKeyError('Invalid ECDSA curve');
    }
    const point = reader.readString();
    if (point.length !== 1 + ECDSA_P384_SIZE * 2 || point[0] !== 0x04) {
      throw new UnsupportedKeyError('Invalid ECDSA P-384 public key');
    }
  } else {
    throw new UnsupportedKeyError(`Unsupported SSH key type: ${keyType}`);
  }
  if (reader.remaining !== 0) throw new UnsupportedKeyError('Trailing bytes in public key');
  return { algorithm: keyType, modulusBits };
}

export async function fingerprint(publicBlob: Uint8Array): Promise<string> {
  const digest = new Uint8Array(await subtle().digest('SHA-256', asBufferSource(publicBlob)));
  return `SHA256:${toBase64(digest).replace(/=+$/, '')}`;
}

export function publicKeyLine(algorithm: KeyAlgorithm, publicBlob: Uint8Array, comment: string): string {
  const cleanComment = comment.replace(/[\r\n]+/g, ' ').trim();
  return `${algorithm} ${toBase64(publicBlob)}${cleanComment ? ` ${cleanComment}` : ''}`;
}

export async function generateEd25519Material(): Promise<GeneratedKeyMaterial> {
  const pair = (await subtle().generateKey(ed25519Params(), true, ['sign', 'verify'])) as CryptoKeyPair;
  const privateJwk = await subtle().exportKey('jwk', pair.privateKey);
  return {
    algorithm: 'ssh-ed25519',
    privateJwk,
    publicBlob: publicBlobFromJwk('ssh-ed25519', privateJwk),
  };
}

export async function generateRsaMaterial(bits: 3072 | 4096): Promise<GeneratedKeyMaterial> {
  const pair = (await subtle().generateKey(
    {
      name: 'RSASSA-PKCS1-v1_5',
      modulusLength: bits,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-256',
    },
    true,
    ['sign', 'verify'],
  )) as CryptoKeyPair;
  const privateJwk = await subtle().exportKey('jwk', pair.privateKey);
  return {
    algorithm: 'ssh-rsa',
    privateJwk,
    publicBlob: publicBlobFromJwk('ssh-rsa', privateJwk),
    modulusBits: bits,
  };
}

export async function generateEcdsaP384Material(): Promise<GeneratedKeyMaterial> {
  const pair = (await subtle().generateKey(
    { name: 'ECDSA', namedCurve: 'P-384' },
    true,
    ['sign', 'verify'],
  )) as CryptoKeyPair;
  const privateJwk = await subtle().exportKey('jwk', pair.privateKey);
  return {
    algorithm: 'ecdsa-sha2-nistp384',
    privateJwk,
    publicBlob: publicBlobFromJwk('ecdsa-sha2-nistp384', privateJwk),
  };
}

export async function importSigningKey(
  algorithm: KeyAlgorithm,
  privateJwk: JsonWebKey,
): Promise<SigningKey> {
  if (algorithm === 'ssh-ed25519') {
    if (privateJwk.kty !== 'OKP' || privateJwk.crv !== 'Ed25519' || !privateJwk.d) {
      throw new UnsupportedKeyError('Invalid Ed25519 private key');
    }
    // Strip non-key JWK members (alg/key_ops/ext): WebCrypto implementations
    // reject an "alg" that was bound to a different algorithm or hash.
    const x = jwkUnsignedBytes(privateJwk.x, 'x');
    const d = jwkUnsignedBytes(privateJwk.d, 'd');
    if (x.length !== 32 || d.length !== 32) {
      throw new UnsupportedKeyError('Invalid Ed25519 private key');
    }
    const clean: JsonWebKey = {
      kty: 'OKP',
      crv: 'Ed25519',
      x: toBase64Url(x),
      d: toBase64Url(d),
    };
    const key = await subtle().importKey('jwk', clean, ed25519Params(), false, ['sign']);
    return { algorithm, ed25519: key };
  }
  if (algorithm === 'ssh-rsa') {
    if (privateJwk.kty !== 'RSA' || !privateJwk.d) {
      throw new UnsupportedKeyError('Invalid RSA private key');
    }
    const modulus = jwkUnsignedBytes(privateJwk.n, 'n');
    const bits = bitLength(modulus);
    if (bits < MIN_RSA_BITS || bits > 8192) {
      throw new UnsupportedKeyError('RSA keys must be between 2048 and 8192 bits');
    }
    const clean: JsonWebKey = {
      kty: 'RSA',
      n: toBase64Url(jwkUnsignedBytes(privateJwk.n, 'n')),
      e: toBase64Url(jwkUnsignedBytes(privateJwk.e, 'e')),
      d: toBase64Url(jwkUnsignedBytes(privateJwk.d, 'd')),
      p: toBase64Url(jwkUnsignedBytes(privateJwk.p, 'p')),
      q: toBase64Url(jwkUnsignedBytes(privateJwk.q, 'q')),
      dp: toBase64Url(jwkUnsignedBytes(privateJwk.dp, 'dp')),
      dq: toBase64Url(jwkUnsignedBytes(privateJwk.dq, 'dq')),
      qi: toBase64Url(jwkUnsignedBytes(privateJwk.qi, 'qi')),
    };
    const sha256 = await subtle().importKey(
      'jwk',
      clean,
      { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
      false,
      ['sign'],
    );
    const sha512 = await subtle().importKey(
      'jwk',
      clean,
      { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-512' },
      false,
      ['sign'],
    );
    return { algorithm, rsaSha256: sha256, rsaSha512: sha512, modulusBits: bits };
  }
  if (algorithm === 'ecdsa-sha2-nistp384') {
    if (privateJwk.kty !== 'EC' || privateJwk.crv !== 'P-384' || !privateJwk.d) {
      throw new UnsupportedKeyError('Invalid ECDSA P-384 private key');
    }
    const x = ecdsaP384Coordinate(privateJwk.x, 'x');
    const y = ecdsaP384Coordinate(privateJwk.y, 'y');
    const d = ecdsaP384Coordinate(privateJwk.d, 'd');
    if (!d.some((byte) => byte !== 0)) {
      throw new UnsupportedKeyError('Invalid ECDSA P-384 private key');
    }
    const clean: JsonWebKey = {
      kty: 'EC',
      crv: 'P-384',
      x: toBase64Url(x),
      y: toBase64Url(y),
      d: toBase64Url(d),
    };
    const key = await subtle().importKey(
      'jwk',
      clean,
      { name: 'ECDSA', namedCurve: 'P-384' },
      false,
      ['sign'],
    );
    return { algorithm, ecdsaP384: key };
  }
  throw new UnsupportedKeyError('Unsupported key algorithm');
}

export function signatureAlgorithmFor(algorithm: KeyAlgorithm, flags: number): string {
  if (!Number.isInteger(flags) || flags < 0) throw new UnsupportedKeyError('Invalid signature flags');
  if (algorithm === 'ssh-ed25519') {
    if (flags !== 0) throw new UnsupportedKeyError('Unexpected signature flags for Ed25519');
    return 'ssh-ed25519';
  }
  if (algorithm === 'ecdsa-sha2-nistp384') {
    if (flags !== 0) throw new UnsupportedKeyError('Unexpected signature flags for ECDSA');
    return 'ecdsa-sha2-nistp384';
  }
  if (flags === RSA_SHA2_256) return 'rsa-sha2-256';
  if (flags === RSA_SHA2_512) return 'rsa-sha2-512';
  // Flags without a SHA-2 selector request legacy ssh-rsa (SHA-1), which is refused.
  throw new UnsupportedKeyError('RSA signatures require rsa-sha2-256 or rsa-sha2-512');
}

/**
 * Sign data for an SSH agent SIGN_REQUEST.
 * Returns the RFC 4253 signature blob to embed in SSH_AGENT_SIGN_RESPONSE.
 */
export async function signWithKey(
  key: SigningKey,
  data: Uint8Array,
  flags: number,
): Promise<{ algorithm: string; signatureBlob: Uint8Array }> {
  const algorithm = signatureAlgorithmFor(key.algorithm, flags);
  let signature: Uint8Array;
  if (key.algorithm === 'ssh-ed25519') {
    if (!key.ed25519) throw new UnsupportedKeyError('Ed25519 key is not loaded');
    signature = new Uint8Array(await subtle().sign(ed25519Params(), key.ed25519, asBufferSource(data)));
    if (signature.length !== 64) throw new Error('Unexpected Ed25519 signature length');
  } else if (algorithm === 'ecdsa-sha2-nistp384') {
    if (!key.ecdsaP384) throw new UnsupportedKeyError('ECDSA P-384 key is not loaded');
    const raw = new Uint8Array(await subtle().sign(
      { name: 'ECDSA', hash: 'SHA-384' },
      key.ecdsaP384,
      asBufferSource(data),
    ));
    if (raw.length !== ECDSA_P384_SIZE * 2) {
      throw new Error('Unexpected ECDSA P-384 signature length');
    }
    // RFC 5656 encodes an ECDSA signature as two mpints, r then s;
    // WebCrypto returns fixed-width r || s.
    signature = concatBytes(
      mpint(raw.subarray(0, ECDSA_P384_SIZE)),
      mpint(raw.subarray(ECDSA_P384_SIZE)),
    );
  } else if (algorithm === 'rsa-sha2-256') {
    if (!key.rsaSha256) throw new UnsupportedKeyError('RSA key is not loaded');
    signature = new Uint8Array(await subtle().sign(
      { name: 'RSASSA-PKCS1-v1_5' },
      key.rsaSha256,
      asBufferSource(data),
    ));
  } else {
    if (!key.rsaSha512) throw new UnsupportedKeyError('RSA key is not loaded');
    signature = new Uint8Array(await subtle().sign(
      { name: 'RSASSA-PKCS1-v1_5' },
      key.rsaSha512,
      asBufferSource(data),
    ));
  }
  return { algorithm, signatureBlob: signatureBlob(algorithm, signature) };
}

export function toBase64UrlString(bytes: Uint8Array): string {
  return toBase64Url(bytes);
}

export function keyTypeLabel(algorithm: KeyAlgorithm): string {
  if (algorithm === 'ssh-ed25519') return 'Ed25519';
  if (algorithm === 'ecdsa-sha2-nistp384') return 'ECDSA P-384';
  return 'RSA';
}

export function normalizeKeyName(value: unknown, fallback = ''): string {
  const text = typeof value === 'string' ? value : '';
  const clean = text.replace(/[\u0000-\u001f\u007f]+/g, ' ').replace(/\s+/g, ' ').trim();
  const name = clean || fallback;
  if (!name) throw new UnsupportedKeyError('Key name is required');
  if (name.length > 80) throw new UnsupportedKeyError('Key name must be at most 80 characters');
  return name;
}

export function assertCommentLength(comment: string): string {
  const clean = comment.replace(/[\u0000-\u001f\u007f]+/g, ' ').trim();
  return clean.slice(0, 120);
}

export { utf8Encode };
