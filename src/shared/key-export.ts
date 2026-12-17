// Converts an unsealed private-key payload into OpenSSH text for clipboard
// export. Protection is preserved: unprotected keys export unencrypted, while
// protected keys stay encrypted OpenSSH and keep requiring their key password.

import { fromBase64, toBase64 } from './bytes';
import { publicBlobFromJwk } from './keys';
import { encryptOpenSshPrivateKey, serializeOpenSshPrivateKey } from './openssh';
import { unwrapPrivateJwk, VaultError, type PrivateKeyPayload, type StoredKey } from '../vault/vault';

export interface ExportedPrivateKey {
  keyText: string;
  encrypted: boolean;
}

export async function exportPrivateKeyOpenSsh(
  key: Pick<StoredKey, 'algorithm' | 'publicBlob' | 'name'>,
  payload: PrivateKeyPayload,
  keyPassword?: string,
): Promise<ExportedPrivateKey> {
  const publicBlob = fromBase64(key.publicBlob);
  if (payload.format === 'jwk') {
    return {
      keyText: serializeOpenSshPrivateKey({
        algorithm: key.algorithm,
        privateJwk: payload.privateJwk,
        publicBlob,
        comment: key.name,
      }),
      encrypted: false,
    };
  }
  if (payload.format === 'openssh-encrypted') {
    return { keyText: payload.encryptedOpenSsh, encrypted: true };
  }

  // Older wrapped-JWK records have no OpenSSH ciphertext to copy. Ask for the
  // key password, unwrap the JWK, and emit an encrypted OpenSSH copy that keeps
  // the same key-password protection.
  if (typeof keyPassword !== 'string' || keyPassword.length === 0) {
    throw new VaultError('passphrase-required', 'Enter the key password.');
  }
  const privateJwk = await unwrapPrivateJwk(payload.wrappedPrivateJwk, keyPassword);
  let derived: Uint8Array;
  try {
    derived = publicBlobFromJwk(key.algorithm, privateJwk);
  } catch {
    throw new VaultError('invalid-vault', 'The unwrapped private key is invalid.');
  }
  if (toBase64(derived) !== key.publicBlob) {
    throw new VaultError('invalid-vault', 'The decrypted private key does not match its public key.');
  }
  const keyText = await encryptOpenSshPrivateKey(
    { algorithm: key.algorithm, privateJwk, publicBlob, comment: key.name },
    keyPassword,
  );
  return { keyText, encrypted: true };
}
