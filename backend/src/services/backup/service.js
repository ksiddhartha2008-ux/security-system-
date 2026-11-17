import { Buffer } from 'node:buffer';
import { createHash, randomBytes } from 'node:crypto';
import {
  closeSync, createReadStream, existsSync, mkdirSync, mkdtempSync, openSync, readdirSync,
  readFileSync, renameSync, rmSync, statSync, unlinkSync, writeFileSync, writeSync, fsyncSync, chmodSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, join, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { decryptFile, encryptFile, inspectBackup, syncDirectory } from './encryption.js';
import { BackupFormatError } from './format.js';
import { BackupKeyError, loadKeyring } from './keys.js';

/**
 * Encrypted backup service.
 *
 * A backup is a snapshot taken with VACUUM INTO inside a private staging directory,
 * encrypted with AES-256-GCM into the destination filesystem, verified by
 * decrypting it again, and only then published with an atomic rename. The plaintext
 * snapshot never appears in the backup directory and is removed on both paths.
 */

const FORMAT = 'sfbk';
const META_VERSION = 1;
const STALE_LOCK_MS = 6 * 60 * 60 * 1000;

export class BackupError extends Error {
  constructor(code, message, extra = {}) {
    super(message);
    this.name = 'BackupError';
    this.code = code;
    Object.assign(this, extra);
  }
}

export const integrityCheck = (path) => validateDatabase(path);

/** Read-only structural validation of a SQLite file. */
export function validateDatabase(path) {
  let db;
  try {
    db = new DatabaseSync(path, { readOnly: true });
    const row = db.prepare('PRAGMA integrity_check').get();
    const value = row?.integrity_check ?? Object.values(row ?? {})[0];
    if (value !== 'ok') return { ok: false, reason: 'integrity_check_failed', detail: String(value) };
    const schemaVersion = db.prepare('PRAGMA user_version').get()?.user_version ?? 0;
    const users = db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'users'").get();
    if (!users) return { ok: false, reason: 'schema_invalid', detail: 'The snapshot has no users table.' };
    return { ok: true, integrity: value, schemaVersion };
  } catch (error) {
    return { ok: false, reason: 'unreadable', detail: String(error?.message ?? error).slice(0, 200) };
  } finally {
    try { db?.close(); } catch { /* already closed */ }
  }
}

function sha256File(path) {
  return new Promise((done, fail) => {
    const hash = createHash('sha256');
    createReadStream(path)
      .on('data', (chunk) => hash.update(chunk))
      .on('error', fail)
      .on('end', () => done(hash.digest('hex')));
  });
}

function privateDir(prefix = 'sf-backup-') {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  try { chmodSync(dir, 0o700); } catch { /* Windows has no POSIX modes */ }
  return dir;
}

/** Overwrite the snapshot with zeros before unlinking. Best effort only. */
function shred(path) {
  try {
    const size = statSync(path).size;
    if (size > 0) {
      const fd = openSync(path, 'r+');
      try {
        const zeros = Buffer.alloc(Math.min(size, 1024 * 1024));
        let written = 0;
        while (written < size) {
          const chunk = Math.min(zeros.length, size - written);
          writeSync(fd, zeros, 0, chunk, written);
          written += chunk;
        }
        fsyncSync(fd);
      } finally {
        closeSync(fd);
      }
    }
  } catch { /* a missing or locked file is still removed next */ }
  try { unlinkSync(path); } catch { /* already gone */ }
}

function acquireLock(dir, name, code) {
  const path = join(dir, name);
  const open = () => {
    const fd = openSync(path, 'wx', 0o600);
    writeSync(fd, JSON.stringify({ pid: process.pid, at: new Date().toISOString() }));
    return fd;
  };
  let fd;
  try {
    fd = open();
  } catch (error) {
    if (error.code !== 'EEXIST') throw error;
    const age = Date.now() - statSync(path).mtimeMs;
    if (age > STALE_LOCK_MS) {
      rmSync(path, { force: true });
      fd = open();
    } else {
      throw new BackupError(code, `Another backup operation holds ${basename(path)}. Retry when it finishes.`);
    }
  }
  return () => {
    try { closeSync(fd); } catch { /* already closed */ }
    rmSync(path, { force: true });
  };
}

function sanitizeLabel(label) {
  const value = String(label ?? 'manual').toLowerCase().replace(/[^a-z0-9-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 32);
  return value || 'manual';
}

function baseName(source) {
  return sanitizeLabel(basename(source, '.db'));
}

/** Write a small file through a temp file and a rename. */
function writeAtomic(path, content) {
  const temp = `${path}.tmp-${randomBytes(4).toString('hex')}`;
  writeFileSync(temp, content, { mode: 0o600 });
  const fd = openSync(temp, 'r+');
  try { fsyncSync(fd); } finally { closeSync(fd); }
  renameSync(temp, path);
  syncDirectory(dirname(path));
}

/* ------------------------------- auditing ------------------------------- */

let auditOverride = null;
let auditModulePromise = null;

/** Replace the audit sink. Tests use this; production uses the system chain. */
export function setBackupAudit(fn) {
  auditOverride = fn;
}

/**
 * Write one audit entry. `sink` is true for the application chain, false to stay
 * silent, or a function for tests and drills. A sink function never falls back to
 * the application database by accident.
 */
async function record(event, { result = 'success', id = null, metadata = {} } = {}, sink = true) {
  if (sink === false) return null;
  try {
    if (typeof sink === 'function') {
      await sink(event, { result, id, metadata });
      return null;
    }
    if (auditOverride) {
      await auditOverride(event, { result, id, metadata });
      return null;
    }
    auditModulePromise ??= import('../../lib/audit.js');
    const { audit } = await auditModulePromise;
    audit(null, event, 'backup', id, metadata, { orgId: 'system', result });
    return null;
  } catch (error) {
    // The audit chain is not available when backing up an arbitrary SQLite file on a
    // host without the application database. The operator sees the warning and the
    // result carries auditError; nothing about the key or the data is printed.
    console.warn(`[backup] audit entry ${event} could not be written: ${error.code ?? error.message}`);
    return 'audit_unavailable';
  }
}

/* ------------------------------- creation ------------------------------- */

function snapshotDatabase(source, stagingDir) {
  if (!existsSync(source)) throw new BackupError('source_missing', `Database not found: ${source}`);
  const snapshot = join(stagingDir, 'snapshot.db');
  const db = new DatabaseSync(source);
  try {
    db.exec('PRAGMA wal_checkpoint(TRUNCATE);');
    db.exec(`VACUUM INTO '${snapshot.replace(/\\/g, '/').replace(/'/g, "''")}';`);
  } finally {
    db.close();
  }
  return snapshot;
}

/**
 * Create one encrypted backup artifact.
 * Returns the published path, key id, checksum and retention result.
 */
export async function createBackup({
  source,
  outDir,
  label = 'manual',
  keep = 7,
  keyring,
  audit = true,
  now = new Date(),
}) {
  const startedAt = Date.now();
  const resolvedSource = resolve(source);
  const resolvedOut = resolve(outDir);
  mkdirSync(resolvedOut, { recursive: true, mode: 0o700 });

  const ring = keyring ?? loadKeyring();
  if (!ring.activeId || !ring.key(ring.activeId)) {
    throw new BackupKeyError('backup_key_missing', 'No active backup encryption key is configured.');
  }

  const release = acquireLock(resolvedOut, '.backup.lock', 'backup_in_progress');
  let staging = null;
  let tempFile = null;
  const base = baseName(resolvedSource);
  const stamp = now.toISOString().replace(/[:.]/g, '-');
  const name = `${base}-${stamp}-${sanitizeLabel(label)}-${randomBytes(4).toString('hex')}.${FORMAT}`;
  const finalPath = join(resolvedOut, name);

  await record('backup.create_started', { metadata: { keyId: ring.activeId, label: sanitizeLabel(label) } }, audit);

  try {
    staging = privateDir();
    const snapshot = snapshotDatabase(resolvedSource, staging);
    const structural = validateDatabase(snapshot);
    if (!structural.ok) {
      throw new BackupError(structural.reason, `The snapshot failed validation: ${structural.detail}`);
    }

    tempFile = join(resolvedOut, `.${name}.part-${randomBytes(4).toString('hex')}`);
    const encrypted = await encryptFile({
      sourcePath: snapshot,
      destPath: tempFile,
      key: ring.key(ring.activeId),
      keyId: ring.activeId,
      createdAt: now.toISOString(),
    });

    // Verify what will actually be published before it is published.
    const recheck = await decryptFile({ path: tempFile, key: ring.key(ring.activeId), verifyOnly: true });
    if (recheck.plaintextBytes !== encrypted.fileBytes) {
      throw new BackupError('verification_failed', 'The encrypted artifact does not decrypt to the expected length.');
    }

    const digest = await sha256File(tempFile);
    renameSync(tempFile, finalPath);
    tempFile = null;
    syncDirectory(resolvedOut);

    const meta = {
      tool: 'secureflow-backup',
      metaVersion: META_VERSION,
      file: name,
      formatVersion: 1,
      algorithm: 'AES-256-GCM',
      keyId: ring.activeId,
      createdAt: now.toISOString(),
      plaintextBytes: encrypted.fileBytes,
      fileBytes: statSync(finalPath).size,
      sha256: digest,
      schemaVersion: structural.schemaVersion,
      integrity: structural.integrity,
    };
    writeAtomic(`${finalPath}.sha256`, `${digest}  ${name}\n`);
    writeAtomic(`${finalPath}.meta.json`, `${JSON.stringify(meta, null, 2)}\n`);

    const pruned = await pruneBackups({ outDir: resolvedOut, base, keep, audit });

    await record('backup.created', {
      id: name,
      metadata: { keyId: ring.activeId, sha256: digest, plaintextBytes: encrypted.fileBytes, fileBytes: meta.fileBytes, durationMs: Date.now() - startedAt, pruned: pruned.removed.length },
    }, audit);
    if (ring.warnings.length) {
      for (const warning of ring.warnings) console.warn(`[backup] ${warning}`);
    }
    return {
      path: finalPath,
      name,
      keyId: ring.activeId,
      sha256: digest,
      size: meta.fileBytes,
      plaintextBytes: encrypted.fileBytes,
      createdAt: now.toISOString(),
      integrity: structural.integrity,
      schemaVersion: structural.schemaVersion,
      pruned: pruned.removed.length,
      durationMs: Date.now() - startedAt,
    };
  } catch (error) {
    if (tempFile) rmSync(tempFile, { force: true });
    await record('backup.create_failed', {
      result: 'failure',
      metadata: { keyId: ring.activeId, code: error.code ?? 'unknown', durationMs: Date.now() - startedAt },
    }, audit);
    if (error instanceof BackupError || error instanceof BackupKeyError || error instanceof BackupFormatError) throw error;
    throw new BackupError('backup_failed', `The backup failed: ${String(error?.message ?? error).slice(0, 200)}`);
  } finally {
    if (staging) {
      try { shred(join(staging, 'snapshot.db')); } catch { /* already gone */ }
      rmSync(staging, { recursive: true, force: true });
    }
    release();
  }
}

/* ----------------------------- verification ----------------------------- */

/**
 * Verify one artifact: format, key availability, checksum, authenticated
 * decryption and, optionally, the SQLite structure of the decrypted snapshot.
 */
export async function verifyBackup({ path, keyring, deep = true, audit = true }) {
  const startedAt = Date.now();
  const resolved = resolve(path);
  if (!existsSync(resolved)) throw new BackupError('backup_missing', `Backup not found: ${resolved}`);

  let header;
  try {
    header = await inspectBackup(resolved);
  } catch (error) {
    await record('backup.verify_failed', { result: 'failure', id: basename(resolved), metadata: { code: error.code ?? 'format_invalid' } }, audit);
    return { ok: false, reason: error.code ?? 'format_invalid', detail: String(error.message ?? error).slice(0, 200) };
  }

  let ring;
  try {
    ring = keyring ?? loadKeyring();
  } catch (error) {
    await record('backup.verify_failed', { result: 'failure', id: basename(resolved), metadata: { code: error.code ?? 'key_unavailable', keyId: header.keyId } }, audit);
    return { ok: false, reason: error.code ?? 'key_unavailable', detail: String(error.message ?? error).slice(0, 200), keyId: header.keyId };
  }

  const key = ring.key(header.keyId);
  if (!key) {
    await record('backup.verify_failed', { result: 'failure', id: basename(resolved), metadata: { code: 'key_unavailable', keyId: header.keyId } }, audit);
    return { ok: false, reason: 'key_unavailable', keyId: header.keyId, detail: `The key "${header.keyId}" is not configured.` };
  }

  const sidecar = `${resolved}.sha256`;
  const digest = await sha256File(resolved);
  if (existsSync(sidecar)) {
    const expected = readFileSync(sidecar, 'utf8').trim().split(/\s+/)[0];
    if (expected && expected !== digest) {
      await record('backup.verify_failed', { result: 'failure', id: basename(resolved), metadata: { code: 'checksum_mismatch', keyId: header.keyId } }, audit);
      return { ok: false, reason: 'checksum_mismatch', expected, actual: digest, keyId: header.keyId };
    }
  }

  let structural = null;
  const staging = deep ? privateDir() : null;
  try {
    if (deep) {
      const decrypted = join(staging, 'verify.db');
      try {
        await decryptFile({ path: resolved, key, destPath: decrypted });
      } catch (error) {
        const reason = error.code ?? 'decryption_failed';
        await record('backup.verify_failed', { result: 'failure', id: basename(resolved), metadata: { code: reason, keyId: header.keyId } }, audit);
        return { ok: false, reason, detail: String(error.message ?? error).slice(0, 200), keyId: header.keyId };
      }
      structural = validateDatabase(decrypted);
      if (!structural.ok) {
        await record('backup.verify_failed', { result: 'failure', id: basename(resolved), metadata: { code: structural.reason, keyId: header.keyId } }, audit);
        return { ok: false, reason: structural.reason, detail: structural.detail, keyId: header.keyId };
      }
      shred(decrypted);
    } else {
      await decryptFile({ path: resolved, key, verifyOnly: true });
    }
  } finally {
    if (staging) rmSync(staging, { recursive: true, force: true });
  }

  await record('backup.verified', {
    id: basename(resolved),
    metadata: { keyId: header.keyId, sha256: digest, durationMs: Date.now() - startedAt },
  }, audit);
  return {
    ok: true,
    keyId: header.keyId,
    createdAt: header.createdAt,
    formatVersion: header.formatVersion,
    plaintextBytes: header.plaintextBytes,
    fileBytes: header.fileBytes,
    sha256: digest,
    schemaVersion: structural?.schemaVersion ?? null,
    integrity: structural?.integrity ?? null,
  };
}

/* ------------------------------- retention ------------------------------ */

/**
 * Delete complete artifacts beyond the retention count. Only files matching this
 * backup's own name pattern, with both companions present, are considered; the
 * newest artifact is never removed.
 */
export async function pruneBackups({ outDir, base, keep = 7, audit = true }) {
  const dir = resolve(outDir);
  if (!existsSync(dir)) return { kept: [], removed: [], bytesFreed: 0 };
  const limit = Math.max(1, Number.isFinite(keep) ? Math.trunc(keep) : 7);
  const pattern = new RegExp(`^${base.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}-[0-9TZ-]+-[a-z0-9-]+-[0-9a-f]{8}\\.${FORMAT}$`);

  const artifacts = [];
  for (const name of readdirSync(dir)) {
    if (!pattern.test(name)) continue;
    const path = join(dir, name);
    const metaPath = `${path}.meta.json`;
    const sidecar = `${path}.sha256`;
    if (!existsSync(metaPath) || !existsSync(sidecar)) continue;
    let meta = null;
    try { meta = JSON.parse(readFileSync(metaPath, 'utf8')); } catch { continue; }
    if (!meta?.createdAt || !Number.isFinite(Date.parse(meta.createdAt))) continue;
    artifacts.push({ name, path, createdAt: Date.parse(meta.createdAt) });
  }

  artifacts.sort((a, b) => b.createdAt - a.createdAt);
  const stale = artifacts.slice(limit);
  let bytesFreed = 0;
  for (const item of stale) {
    try { bytesFreed += statSync(item.path).size; } catch { /* size is informational */ }
    rmSync(item.path, { force: true });
    rmSync(`${item.path}.sha256`, { force: true });
    rmSync(`${item.path}.meta.json`, { force: true });
  }
  if (audit && stale.length) {
    await record('backup.pruned', { metadata: { removed: stale.length, kept: artifacts.length - stale.length } }, audit);
  }
  return { kept: artifacts.slice(0, limit).map((item) => item.name), removed: stale.map((item) => item.name), bytesFreed };
}

/* -------------------------------- restore ------------------------------- */

/**
 * Restore an encrypted artifact into a target path.
 *
 * Authenticity is checked before anything is written to the destination. A live
 * database is replaced only with `force`, and its previous file is kept as a
 * `.pre-restore-*` copy. Stale WAL and SHM files are removed so the restored file
 * cannot be rolled forward with old pages.
 */
export async function restoreBackup({ backup, target, force = false, keyring, audit = true, allowLive = false }) {
  const resolvedTarget = resolve(target);
  // Verify without a second audit event: restore_started is the record for this run.
  const verified = await verifyBackup({ path: backup, keyring, deep: true, audit: false });
  if (!verified.ok) {
    throw new BackupError(verified.reason ?? 'verification_failed', `Refusing to restore: ${verified.reason}${verified.detail ? ` (${verified.detail})` : ''}`, { keyId: verified.keyId });
  }
  const exists = existsSync(resolvedTarget);
  if (exists && !force) {
    throw new BackupError('target_exists', 'The target database exists. Take a backup and pass --force to replace it.');
  }

  const ring = keyring ?? loadKeyring();
  const key = ring.key(verified.keyId);
  if (!key) throw new BackupKeyError('backup_key_unavailable', `The key "${verified.keyId}" is not configured.`);

  mkdirSync(dirname(resolvedTarget), { recursive: true, mode: 0o700 });
  const release = acquireLock(dirname(resolvedTarget), `${basename(resolvedTarget)}.restore.lock`, 'restore_in_progress');
  const staging = privateDir();
  let previous = null;
  let mode = null;

  if (exists) {
    try { mode = statSync(resolvedTarget).mode & 0o777; } catch { /* keep default */ }
  }
  await record('backup.restore_started', { id: basename(String(backup)), metadata: { keyId: verified.keyId, target: basename(resolvedTarget) } }, audit);

  try {
    const decrypted = join(staging, 'restore.db');
    await decryptFile({ path: resolve(backup), key, destPath: decrypted });
    const structural = validateDatabase(decrypted);
    if (!structural.ok) throw new BackupError(structural.reason, `The decrypted database failed validation: ${structural.detail}`);
    if (mode) {
      try { chmodSync(decrypted, mode); } catch { /* Windows */ }
    }
    const fd = openSync(decrypted, 'r+');
    try { fsyncSync(fd); } finally { closeSync(fd); }

    // A stale WAL beside the target would be replayed into the restored file.
    for (const suffix of ['-wal', '-shm']) {
      const sidecar = `${resolvedTarget}${suffix}`;
      if (existsSync(sidecar)) {
        const livePages = suffix === '-wal' && statSync(sidecar).size > 0;
        if (livePages && !allowLive) {
          throw new BackupError('target_in_use', 'The target has a non empty write ahead log, which means the database is in use. Stop the application, or pass --allow-live for a copy that is not serving traffic.');
        }
        rmSync(sidecar, { force: true });
      }
    }

    if (exists) {
      previous = `${resolvedTarget}.pre-restore-${new Date().toISOString().replace(/[:.]/g, '-')}`;
      renameSync(resolvedTarget, previous);
    }
    renameSync(decrypted, resolvedTarget);
    syncDirectory(dirname(resolvedTarget));

    await record('backup.restored', {
      id: basename(String(backup)),
      metadata: { keyId: verified.keyId, target: basename(resolvedTarget), schemaVersion: structural.schemaVersion, replacedExisting: exists },
    }, audit);
    return {
      ok: true,
      target: resolvedTarget,
      previous,
      restoredFrom: resolve(backup),
      keyId: verified.keyId,
      schemaVersion: structural.schemaVersion,
      integrity: structural.integrity,
    };
  } catch (error) {
    await record('backup.restore_failed', {
      result: 'failure',
      id: basename(String(backup)),
      metadata: { keyId: verified.keyId, code: error.code ?? 'unknown' },
    }, audit);
    if (error instanceof BackupError || error instanceof BackupKeyError || error instanceof BackupFormatError) throw error;
    throw new BackupError('restore_failed', `The restore failed: ${String(error?.message ?? error).slice(0, 200)}`);
  } finally {
    rmSync(staging, { recursive: true, force: true });
    release();
  }
}

