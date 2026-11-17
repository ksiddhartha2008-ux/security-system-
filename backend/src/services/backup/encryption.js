import { Buffer } from 'node:buffer';
import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { createReadStream, createWriteStream, openSync, closeSync, fsyncSync } from 'node:fs';
import { open, stat } from 'node:fs/promises';
import { Writable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import {
  ALG_AES_256_GCM, BackupFormatError, HEADER_PREFIX_BYTES, NONCE_BYTES, TAG_BYTES,
  decodeHeader, encodeHeader, parsePrefix,
} from './format.js';

const CIPHER = 'aes-256-gcm';

async function readEnvelope(path) {
  const info = await stat(path);
  const handle = await open(path, 'r');
  try {
    const prefix = Buffer.alloc(HEADER_PREFIX_BYTES);
    const prefixRead = await handle.read(prefix, 0, HEADER_PREFIX_BYTES, 0);
    if (prefixRead.bytesRead !== HEADER_PREFIX_BYTES) {
      throw new BackupFormatError('truncated', 'The file is too short to be a SecureFlow backup.');
    }
    const { version, algorithm, headerLength } = parsePrefix(prefix);
    const headerBuffer = Buffer.alloc(headerLength);
    const headerRead = await handle.read(headerBuffer, 0, headerLength, HEADER_PREFIX_BYTES);
    if (headerRead.bytesRead !== headerLength) {
      throw new BackupFormatError('truncated', 'The backup header is incomplete.');
    }
    const header = decodeHeader(headerBuffer);
    const ciphertextBytes = info.size - HEADER_PREFIX_BYTES - headerLength - TAG_BYTES;
    if (ciphertextBytes < 0) throw new BackupFormatError('truncated', 'The backup is missing its authentication tag.');
    if (ciphertextBytes !== header.plaintextBytes) {
      throw new BackupFormatError('length_mismatch', 'The ciphertext length does not match the authenticated header.');
    }
    const tag = Buffer.alloc(TAG_BYTES);
    const tagRead = await handle.read(tag, 0, TAG_BYTES, info.size - TAG_BYTES);
    if (tagRead.bytesRead !== TAG_BYTES) throw new BackupFormatError('truncated', 'The backup authentication tag is incomplete.');
    return {
      version,
      algorithm,
      header,
      tag,
      dataOffset: HEADER_PREFIX_BYTES + headerLength,
      ciphertextBytes,
      fileBytes: info.size,
      aad: Buffer.concat([prefix, headerBuffer]),
    };
  } finally {
    await handle.close();
  }
}

/** Header only, no key needed and no decryption. Safe for `--inspect`. */
export async function inspectBackup(path) {
  const envelope = await readEnvelope(path);
  return {
    formatVersion: envelope.version,
    algorithm: 'AES-256-GCM',
    keyId: envelope.header.keyId,
    createdAt: envelope.header.createdAt,
    plaintextBytes: envelope.header.plaintextBytes,
    fileBytes: envelope.fileBytes,
  };
}

/**
 * Encrypt a snapshot into a new file. The destination is created exclusively, so an
 * existing artifact is never overwritten, and the caller publishes it by renaming.
 */
export async function encryptFile({ sourcePath, destPath, key, keyId, createdAt = new Date().toISOString() }) {
  const info = await stat(sourcePath);
  const nonce = randomBytes(NONCE_BYTES);
  const { prefix, json, aad } = encodeHeader({ keyId, createdAt, nonce, plaintextBytes: info.size });

  const handle = await open(destPath, 'wx', 0o600);
  try {
    await handle.writeFile(prefix);
    await handle.writeFile(json);
    const cipher = createCipheriv(CIPHER, key, nonce, { authTagLength: TAG_BYTES });
    cipher.setAAD(aad);
    let written = 0;
    for await (const chunk of createReadStream(sourcePath)) {
      const out = cipher.update(chunk);
      if (out.length) {
        await handle.write(out);
        written += out.length;
      }
    }
    const final = cipher.final();
    if (final.length) {
      await handle.write(final);
      written += final.length;
    }
    const tag = cipher.getAuthTag();
    await handle.write(tag);
    await handle.sync();
    return { ciphertextBytes: written, tagBytes: tag.length, nonce: nonce.toString('base64url'), fileBytes: info.size };
  } finally {
    await handle.close();
  }
}

/**
 * Decrypt and authenticate. With `verifyOnly` nothing is written; the tag is still
 * checked, so a modified ciphertext, tag or header fails here.
 */
export async function decryptFile({ path, key, destPath = null, verifyOnly = false }) {
  const envelope = await readEnvelope(path);
  const decipher = createDecipheriv(CIPHER, key, envelope.header.nonce, { authTagLength: TAG_BYTES });
  decipher.setAAD(envelope.aad);
  decipher.setAuthTag(envelope.tag);

  const source = createReadStream(path, {
    start: envelope.dataOffset,
    end: envelope.dataOffset + envelope.ciphertextBytes - 1,
  });

  try {
    if (verifyOnly) {
      let bytes = 0;
      await pipeline(source, decipher, new Writable({
        write(chunk, _encoding, callback) {
          bytes += chunk.length;
          callback();
        },
      }));
      return { header: envelope.header, plaintextBytes: bytes };
    }
    await pipeline(source, decipher, createWriteStream(destPath, { flags: 'wx', mode: 0o600 }));
    return { header: envelope.header, plaintextBytes: envelope.ciphertextBytes };
  } catch (error) {
    if (/authenticate|unsupported state/i.test(String(error?.message ?? ''))) {
      throw new BackupFormatError('authentication_failed', 'The backup failed authentication. It was modified, corrupted or encrypted with another key.');
    }
    throw error;
  }
}

/** Best effort resync of a directory entry after a rename, where the platform allows it. */
export function syncDirectory(path) {
  let fd;
  try {
    fd = openSync(path, 'r');
    fsyncSync(fd);
  } catch {
    // Windows cannot open a directory this way. The file handle was already synced.
  } finally {
    if (fd !== undefined) {
      try { closeSync(fd); } catch { /* already closed */ }
    }
  }
}
