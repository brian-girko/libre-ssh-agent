// SSH wire-format helpers (RFC 4251): uint32, string, and mpint.
// These are used for public keys and RFC 4253 signature blobs.

import { concatBytes, utf8Decode, utf8Encode } from './bytes';

export class WireError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'WireError';
  }
}

export function uint32(value: number): Uint8Array {
  if (!Number.isInteger(value) || value < 0 || value > 0xffffffff) {
    throw new WireError('uint32 out of range');
  }
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, value, false);
  return out;
}

export function sshString(value: Uint8Array | string): Uint8Array {
  const bytes = typeof value === 'string' ? utf8Encode(value) : value;
  return concatBytes(uint32(bytes.length), bytes);
}

/** Unsigned big-endian bytes to a canonical SSH mpint (two's-complement, positive). */
export function mpint(bytes: Uint8Array): Uint8Array {
  let start = 0;
  while (start < bytes.length && bytes[start] === 0) start++;
  let body = bytes.subarray(start);
  if (body.length === 0) return sshString(new Uint8Array(0));
  if ((body[0] & 0x80) !== 0) {
    const prefixed = new Uint8Array(body.length + 1);
    prefixed.set(body, 1);
    body = prefixed;
  }
  return sshString(body);
}

export function unsignedBytesToBigInt(bytes: Uint8Array): bigint {
  let value = 0n;
  for (const byte of bytes) value = (value << 8n) | BigInt(byte);
  return value;
}

export function bigIntToUnsignedBytes(value: bigint): Uint8Array {
  if (value < 0n) throw new WireError('negative integer');
  if (value === 0n) return new Uint8Array([0]);
  let hex = value.toString(16);
  if (hex.length % 2) hex = '0' + hex;
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export function mpintFromBigInt(value: bigint): Uint8Array {
  return mpint(bigIntToUnsignedBytes(value));
}

export class Reader {
  private offset = 0;
  private readonly view: DataView;

  constructor(private readonly bytes: Uint8Array) {
    this.view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  }

  get remaining(): number {
    return this.bytes.length - this.offset;
  }

  readUint32(): number {
    this.need(4);
    const value = this.view.getUint32(this.offset, false);
    this.offset += 4;
    return value;
  }

  readBytes(length: number): Uint8Array {
    if (!Number.isInteger(length) || length < 0) throw new WireError('invalid length');
    this.need(length);
    const out = this.bytes.slice(this.offset, this.offset + length);
    this.offset += length;
    return out;
  }

  readString(): Uint8Array {
    const length = this.readUint32();
    if (length > this.remaining) throw new WireError('string exceeds message');
    return this.readBytes(length);
  }

  readUtf8(): string {
    try {
      return utf8Decode(this.readString());
    } catch (error) {
      if (error instanceof WireError) throw error;
      throw new WireError('invalid UTF-8 string');
    }
  }

  /** Reads a non-negative canonical mpint; rejects negative values. */
  readMpint(): Uint8Array {
    const raw = this.readString();
    if (raw.length === 0) return new Uint8Array(0);
    if ((raw[0] & 0x80) !== 0) throw new WireError('negative mpint');
    if (raw.length > 1 && raw[0] === 0 && (raw[1] & 0x80) === 0) {
      throw new WireError('non-canonical mpint');
    }
    let start = 0;
    while (start < raw.length - 1 && raw[start] === 0) start++;
    return raw.slice(start);
  }

  readRest(): Uint8Array {
    return this.readBytes(this.remaining);
  }

  private need(length: number): void {
    if (length > this.remaining) throw new WireError('truncated message');
  }
}

/** Builds an RFC 4253 signature blob: string algorithm + string signature. */
export function signatureBlob(algorithm: string, signature: Uint8Array): Uint8Array {
  return concatBytes(sshString(algorithm), sshString(signature));
}

export interface ParsedSignatureBlob {
  algorithm: string;
  signature: Uint8Array;
}

export function parseSignatureBlob(blob: Uint8Array): ParsedSignatureBlob {
  const reader = new Reader(blob);
  const algorithm = reader.readUtf8();
  const signature = reader.readString();
  if (reader.remaining !== 0) throw new WireError('trailing bytes in signature blob');
  return { algorithm, signature };
}
