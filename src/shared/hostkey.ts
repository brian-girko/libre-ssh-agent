// Verification of session-bind@openssh.com host key bindings.
//
// OpenSSH sends the server host public key, the initial KEX exchange hash, and
// the server's signature over that hash. Verifying it proves that the agent
// connection really completed a key exchange with that host. The binding is
// used only to decide which keys to advertise; signing always requires an
// explicit approval in the service worker.

import { asBufferSource, fromBase64, toBase64Url } from './bytes';
import { Reader, WireError } from './ssh-wire';

export interface HostBindingInput {
  hostKeyBlob: string; // base64 SSH host public key blob
  sessionId: string; // base64 initial KEX exchange hash
  kexSignature: string; // base64 RFC 4253 signature blob from KEX
}

const ECDSA_CURVES: Record<string, { crv: string; hash: string; size: number }> = {
  'ecdsa-sha2-nistp256': { crv: 'P-256', hash: 'SHA-256', size: 32 },
  'ecdsa-sha2-nistp384': { crv: 'P-384', hash: 'SHA-384', size: 48 },
  'ecdsa-sha2-nistp521': { crv: 'P-521', hash: 'SHA-512', size: 66 },
};

interface HostVerifier {
  type: string;
  verify(signature: Uint8Array, algorithm: string, data: Uint8Array): Promise<boolean>;
}

async function importHostKey(blob: Uint8Array): Promise<HostVerifier | null> {
  const reader = new Reader(blob);
  const type = reader.readUtf8();

  if (type === 'ssh-ed25519') {
    const publicKey = reader.readString();
    if (publicKey.length !== 32 || reader.remaining !== 0) return null;
    const key = await crypto.subtle.importKey(
      'raw',
      asBufferSource(publicKey),
      { name: 'Ed25519' } as unknown as AlgorithmIdentifier,
      false,
      ['verify'],
    );
    return {
      type,
      async verify(signature, algorithm, data) {
        if (algorithm !== 'ssh-ed25519' || signature.length !== 64) return false;
        return crypto.subtle.verify(
          { name: 'Ed25519' } as unknown as AlgorithmIdentifier,
          key,
          asBufferSource(signature),
          asBufferSource(data),
        );
      },
    };
  }

  if (type === 'ssh-rsa') {
    const exponent = reader.readMpint();
    const modulus = reader.readMpint();
    if (exponent.length === 0 || modulus.length === 0 || reader.remaining !== 0) return null;
    const jwk: JsonWebKey = {
      kty: 'RSA',
      e: toBase64Url(exponent),
      n: toBase64Url(modulus),
    };
    const keys = new Map<string, CryptoKey>();
    return {
      type,
      async verify(signature, algorithm, data) {
        let hash: string;
        if (algorithm === 'rsa-sha2-256') hash = 'SHA-256';
        else if (algorithm === 'rsa-sha2-512') hash = 'SHA-512';
        else return false; // Legacy ssh-rsa (SHA-1) is refused.
        let key = keys.get(hash);
        if (!key) {
          key = await crypto.subtle.importKey(
            'jwk',
            jwk,
            { name: 'RSASSA-PKCS1-v1_5', hash },
            false,
            ['verify'],
          );
          keys.set(hash, key);
        }
        return crypto.subtle.verify(
          { name: 'RSASSA-PKCS1-v1_5' },
          key,
          asBufferSource(signature),
          asBufferSource(data),
        );
      },
    };
  }

  const ecdsa = ECDSA_CURVES[type];
  if (ecdsa) {
    const curveName = reader.readUtf8();
    const point = reader.readString();
    if (curveName !== type.slice('ecdsa-sha2-'.length) || reader.remaining !== 0) return null;
    if (point.length !== 1 + ecdsa.size * 2 || point[0] !== 0x04) return null;
    const jwk: JsonWebKey = {
      kty: 'EC',
      crv: ecdsa.crv,
      x: toBase64Url(point.subarray(1, 1 + ecdsa.size)),
      y: toBase64Url(point.subarray(1 + ecdsa.size)),
    };
    const key = await crypto.subtle.importKey(
      'jwk',
      jwk,
      { name: 'ECDSA', namedCurve: ecdsa.crv },
      false,
      ['verify'],
    );
    return {
      type,
      async verify(signature, algorithm, data) {
        if (algorithm !== type) return false;
        // RFC 5656 encodes an ECDSA signature as two mpints, r then s;
        // WebCrypto expects fixed-width r || s.
        let r: Uint8Array;
        let s: Uint8Array;
        try {
          const sigReader = new Reader(signature);
          r = sigReader.readMpint();
          s = sigReader.readMpint();
          if (sigReader.remaining !== 0 || r.length === 0 || s.length === 0) return false;
        } catch {
          return false;
        }
        if (r.length > ecdsa.size || s.length > ecdsa.size) return false;
        const raw = new Uint8Array(ecdsa.size * 2);
        raw.set(r, ecdsa.size - r.length);
        raw.set(s, ecdsa.size * 2 - s.length);
        return crypto.subtle.verify(
          { name: 'ECDSA', hash: ecdsa.hash },
          key,
          asBufferSource(raw),
          asBufferSource(data),
        );
      },
    };
  }

  // FIDO/sk-* and other host key types are not verified; the caller treats the
  // connection as having no trustworthy destination.
  return null;
}

/**
 * Returns true only when the KEX signature verifies against the supplied host
 * key over the supplied session identifier.
 */
export async function verifyHostKeyBinding(input: HostBindingInput): Promise<boolean> {
  try {
    const hostBlob = fromBase64(input.hostKeyBlob);
    const sessionId = fromBase64(input.sessionId);
    const signatureBlob = fromBase64(input.kexSignature);
    if (hostBlob.length === 0 || hostBlob.length > 16 * 1024) return false;
    if (sessionId.length === 0 || sessionId.length > 128) return false;
    if (signatureBlob.length === 0 || signatureBlob.length > 16 * 1024) return false;

    const host = await importHostKey(hostBlob);
    if (!host) return false;

    const reader = new Reader(signatureBlob);
    const algorithm = reader.readUtf8();
    const signature = reader.readString();
    if (reader.remaining !== 0 || signature.length === 0) return false;

    return await host.verify(signature, algorithm, sessionId);
  } catch (error) {
    if (error instanceof WireError) return false;
    return false;
  }
}
