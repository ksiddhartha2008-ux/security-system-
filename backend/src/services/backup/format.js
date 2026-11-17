import { Buffer } from 'node:buffer';

/**
 * Backup envelope, version 1.
 *
 *   offset  size  content
 *   0       4     ASCII "SFBK"
 *   4       1     format version (1)
 *   5       1     algorithm (1 = AES-256-GCM)
 *   6       4     header length, unsigned 32 bit big endian
 *   10      n     header JSON, UTF-8
 *   ...           ciphertext (exactly plaintextBytes bytes)
 *   end-16  16    GCM authentication tag
 *
 * The bytes from 0 through the end of the header are authenticated as additional
 * data, so the format version, algorithm, key id, creation time and nonce cannot be
 * edited without breaking decryption. The tag lives at the end so the ciphertext can
 * be streamed without buffering the whole file.
 *
 * The header holds nothing secret: a key id, a timestamp, a random nonce and the
 * plaintext length.
 */
export const MAGIC = Buffer.from('SFBK', 'ascii');
export const FORMAT_VERSION = 1;
export const ALG_AES_256_GCM = 1;
export const NONCE_BYTES = 12;
export const TAG_BYTES = 16;
export const HEADER_PREFIX_BYTES = 10;
export const MAX_HEADER_BYTES = 4096;
export const KEY_ID_PATTERN = /^[A-Za-z0-9._-]{1,64}$/;

export class BackupFormatError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BackupFormatError';
    this.code = code;
  }
}

export function encodeHeader({ keyId, createdAt, nonce, plaintextBytes }) {
  if (!KEY_ID_PATTERN.test(String(keyId ?? ''))) {
    throw new BackupFormatError('invalid_key_id', 'The backup key id is not valid.');
  }
  const header = {
    keyId,
    createdAt,
    nonce: Buffer.from(nonce).toString('base64url'),
    plaintextBytes,
  };
  const json = Buffer.from(JSON.stringify(header), 'utf8');
  if (json.length > MAX_HEADER_BYTES) throw new BackupFormatError('invalid_header', 'The backup header is too large.');
  const prefix = Buffer.alloc(HEADER_PREFIX_BYTES);
  MAGIC.copy(prefix, 0);
  prefix.writeUInt8(FORMAT_VERSION, 4);
  prefix.writeUInt8(ALG_AES_256_GCM, 5);
  prefix.writeUInt32BE(json.length, 6);
  return { prefix, json, aad: Buffer.concat([prefix, json]), header };
}

/** Parse the fixed prefix. Throws a typed error for anything unsupported. */
export function parsePrefix(prefix) {
  if (prefix.length < HEADER_PREFIX_BYTES) throw new BackupFormatError('truncated', 'The file is too short to be a SecureFlow backup.');
  if (!prefix.subarray(0, 4).equals(MAGIC)) {
    throw new BackupFormatError('not_a_backup', 'This file is not a SecureFlow encrypted backup.');
  }
  const version = prefix.readUInt8(4);
  if (version !== FORMAT_VERSION) {
    throw new BackupFormatError('unsupported_version', `Unsupported backup format version ${version}.`);
  }
  const algorithm = prefix.readUInt8(5);
  if (algorithm !== ALG_AES_256_GCM) {
    throw new BackupFormatError('unsupported_algorithm', `Unsupported backup algorithm ${algorithm}.`);
  }
  const headerLength = prefix.readUInt32BE(6);
  if (headerLength === 0 || headerLength > MAX_HEADER_BYTES) {
    throw new BackupFormatError('invalid_header', 'The backup header length is out of range.');
  }
  return { version, algorithm, headerLength };
}

export function decodeHeader(jsonBuffer) {
  let parsed;
  try {
    parsed = JSON.parse(jsonBuffer.toString('utf8'));
  } catch {
    throw new BackupFormatError('invalid_header', 'The backup header is not valid JSON.');
  }
  const { keyId, createdAt, nonce, plaintextBytes } = parsed ?? {};
  if (!KEY_ID_PATTERN.test(String(keyId ?? ''))) throw new BackupFormatError('invalid_header', 'The backup header has no valid key id.');
  if (typeof createdAt !== 'string' || Number.isNaN(Date.parse(createdAt))) {
    throw new BackupFormatError('invalid_header', 'The backup header has no valid creation time.');
  }
  if (!Number.isSafeInteger(plaintextBytes) || plaintextBytes < 0) {
    throw new BackupFormatError('invalid_header', 'The backup header has no valid payload length.');
  }
  let nonceBytes;
  try {
    nonceBytes = Buffer.from(String(nonce), 'base64url');
  } catch {
    throw new BackupFormatError('invalid_header', 'The backup header has no valid nonce.');
  }
  if (nonceBytes.length !== NONCE_BYTES) throw new BackupFormatError('invalid_header', 'The backup nonce is not 12 bytes.');
  return { keyId, createdAt, nonce: nonceBytes, plaintextBytes };
}
