import { createHash, randomUUID } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import {
  closeSync, existsSync, fsyncSync, linkSync, lstatSync, openSync, readFileSync, readdirSync,
  renameSync, rmSync, unlinkSync, writeSync,
} from 'node:fs';
import { hostname } from 'node:os';
import { basename, dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

/**
 * Migration runner.
 *
 * The schema pointer stays PRAGMA user_version, because it is atomic with the
 * migration transaction and every previous version already used it. A
 * schema_migrations table records history and the checksum of each file, so an
 * applied migration that is later edited is detected instead of silently ignored.
 *
 * Each migration runs inside BEGIN IMMEDIATE together with its user_version bump and
 * its history row: a failure rolls the schema, the version and the history back
 * together. A lock file stops two processes migrating at once, and an upgrade of a
 * database that already holds data takes a verified encrypted backup first.
 */

const here = dirname(fileURLToPath(import.meta.url));
export const DEFAULT_MIGRATIONS_DIR = join(here, '..', '..', 'migrations');
export const LOCK_NAME = 'migrate.lock';
// Age alone never makes a lock stale. This window only bounds the clock skew tolerated
// when validating a recorded timestamp that claims to sit in the future.
export const LOCK_CLOCK_SKEW_MS = 5 * 60 * 1000;

export const REQUIRED_COLUMNS = Object.freeze({
  users: ['id', 'org_id', 'email', 'password_hash', 'role', 'status', 'mfa_secret', 'email_verified'],
  sessions: ['id', 'user_id', 'org_id', 'expires_at', 'csrf_hash'],
  audit_logs: ['id', 'org_id', 'action', 'prev_hash', 'hash', 'result'],
  organizations: ['id', 'name', 'slug', 'settings'],
  incidents: ['id', 'org_id', 'ref', 'title', 'severity', 'status'],
  schema_migrations: ['version', 'name', 'checksum', 'applied_at', 'duration_ms', 'origin'],
});

export const REQUIRED_INDEXES = Object.freeze([
  'idx_users_org',
  'idx_audit_org',
  'idx_audit_org_created',
  'idx_incidents_org',
]);

// No trigger exists in migrations 001..009. Keeping the list explicit means a future
// trigger is a deliberate addition, not an accident.
export const REQUIRED_TRIGGERS = Object.freeze([]);

export const REQUIRED_TABLES = Object.freeze([
  'organizations', 'users', 'sessions', 'audit_logs', 'assets', 'security_events',
  'incidents', 'detections', 'investigations', 'forensic_evidence', 'workflow_executions',
  'schema_migrations',
]);

export class MigrationError extends Error {
  constructor(code, message, details = {}) {
    super(message);
    this.name = 'MigrationError';
    this.code = code;
    Object.assign(this, details);
  }
}

const checksumOf = (path) => createHash('sha256').update(readFileSync(path)).digest('hex');

/** Discover migration files and prove the sequence is unambiguous. */
export function discoverMigrations({ dir = DEFAULT_MIGRATIONS_DIR } = {}) {
  if (!existsSync(dir)) throw new MigrationError('migration_directory_missing', `Migration directory not found: ${dir}`);
  const found = [];
  for (const fileName of readdirSync(dir).sort()) {
    if (!fileName.endsWith('.sql')) continue;
    const match = /^(\d{3})_([a-z0-9_]+)\.sql$/.exec(fileName);
    if (!match) {
      throw new MigrationError('migration_name_invalid', `Migration file name is not NNN_name.sql: ${fileName}`, { fileName });
    }
    found.push({ version: Number(match[1]), name: match[2], fileName, path: join(dir, fileName) });
  }
  if (found.length === 0) throw new MigrationError('migration_directory_empty', 'No migration files were found.');

  found.sort((a, b) => a.version - b.version);
  for (let index = 0; index < found.length; index += 1) {
    const expected = index + 1;
    if (found[index].version !== expected) {
      const duplicate = found.some((item, other) => other !== index && item.version === found[index].version);
      const code = duplicate ? 'migration_duplicate_version' : 'migration_sequence_gap';
      throw new MigrationError(
        code,
        code === 'migration_duplicate_version'
          ? `Two migrations share version ${found[index].version}.`
          : `Migration versions must run 1..N without gaps; expected ${expected}, found ${found[index].version}.`,
        { version: found[index].version, expected },
      );
    }
  }
  return found.map((migration) => ({ ...migration, checksum: checksumOf(migration.path) }));
}

export const readUserVersion = (db) => Number(db.prepare('PRAGMA user_version').get()?.user_version ?? 0);

/** Decide what is pending, refusing a database from a newer build. */
export function planMigrations(migrations, current) {
  const latest = migrations[migrations.length - 1].version;
  if (current > latest) {
    throw new MigrationError(
      'schema_version_unknown',
      `The database is at schema version ${current} but this build knows only up to ${latest}. Refusing to run against a newer schema; deploy the matching application version.`,
      { current, latest },
    );
  }
  return migrations.filter((migration) => migration.version > current);
}

/* --------------------------------- locking -------------------------------- */

/**
 * A lock is never reclaimed because it is old. It is reclaimed only when the recorded
 * owner is on this host and its process is verified gone. Every other state is treated
 * as possibly live and stops the migration with a manual recovery instruction: a lock
 * that cannot be interpreted is a lock that cannot be proven free.
 */
function lockPath(dbPath) {
  const dir = dirname(resolve(dbPath));
  const path = join(dir, LOCK_NAME);
  if (basename(path) !== LOCK_NAME || dirname(path) !== dir) {
    throw new MigrationError('migration_lock_path_invalid', 'The migration lock path escapes the database directory.');
  }
  return path;
}

function processAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    // EPERM means the process exists but belongs to another account.
    return error.code === 'EPERM';
  }
}

function describeHolder(holder) {
  if (!holder) return 'an unidentified owner';
  return `pid ${holder.pid} on ${holder.host ?? 'an unknown host'}`;
}

/**
 * Classify the lock file without following a symbolic link. Returns one of:
 *   { state: 'missing' }
 *   { state: 'invalid', text, reason }
 *   { state: 'ok', text, payload }
 * Throws when the path is unsafe or cannot be read, because an uninspectable lock
 * must stop the migration instead of being deleted.
 */
function inspectLock(path) {
  let stat;
  try {
    stat = lstatSync(path);
  } catch (error) {
    if (error.code === 'ENOENT') return { state: 'missing' };
    throw new MigrationError(
      'migration_lock_unreadable',
      `The migration lock at ${path} cannot be inspected (${error.code}), so it cannot be proven free. Stop and inspect it by hand.`,
      { lockPath: path, cause: error.code },
    );
  }
  if (stat.isSymbolicLink() || !stat.isFile()) {
    throw new MigrationError(
      'migration_lock_unsafe_path',
      `The migration lock path ${path} is not a regular file. Refusing to follow or delete it.`,
      { lockPath: path },
    );
  }

  let text;
  try {
    text = readFileSync(path, 'utf8');
  } catch (error) {
    throw new MigrationError(
      'migration_lock_unreadable',
      `The migration lock at ${path} exists but cannot be read (${error.code}). Stop and inspect it by hand.`,
      { lockPath: path, cause: error.code },
    );
  }

  let payload;
  try {
    payload = JSON.parse(text);
  } catch {
    return { state: 'invalid', text, reason: 'not valid JSON' };
  }
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    return { state: 'invalid', text, reason: 'not a JSON object' };
  }

  const pid = Number(payload.pid);
  const host = typeof payload.host === 'string' ? payload.host.trim() : '';
  const atMs = typeof payload.at === 'string' ? Date.parse(payload.at) : NaN;
  if (!Number.isInteger(pid) || pid <= 0) return { state: 'invalid', text, payload, reason: 'missing or non-numeric pid' };
  if (!host) return { state: 'invalid', text, payload, reason: 'missing host' };
  if (!Number.isFinite(atMs)) return { state: 'invalid', text, payload, reason: 'missing or unparseable timestamp' };
  return { state: 'ok', text, payload: { pid, host, at: payload.at, atMs } };
}

/** Exclusive create plus write, removing the file if the write fails. */
function writeExclusive(path, payload) {
  const fd = openSync(path, 'wx', 0o600);
  let written = false;
  try {
    writeSync(fd, payload);
    fsyncSync(fd);
    written = true;
  } finally {
    try { closeSync(fd); } catch { /* already closed */ }
    if (!written) {
      // Never leave a half-written lock behind: a partial file is unverifiable and
      // would force a manual recovery for a transient write error.
      try { rmSync(path, { force: true }); } catch { /* best effort */ }
    }
  }
}

/**
 * Create the lock atomically with its content already present: the payload is written
 * and flushed to a private temporary file, then hard linked into place. The link either
 * fails with EEXIST or publishes a complete lock, so a reader never observes a partial
 * file. Mode 0600 is applied at creation.
 *
 * Filesystems without hard links (some network shares and removable media) fall back to
 * an exclusive create followed by a write. That keeps the mutual exclusion of O_EXCL but
 * reopens a very small window in which the file exists empty; a reader treats an empty
 * or partial lock as unverifiable and stops, so the fallback cannot start a second
 * writer.
 */
function createLockFile(path, payload) {
  const temp = `${path}.${process.pid}.${randomUUID().slice(0, 8)}.tmp`;
  let published = false;
  try {
    const fd = openSync(temp, 'wx', 0o600);
    try {
      writeSync(fd, payload);
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    try {
      linkSync(temp, path);
      published = true;
    } catch (error) {
      if (!['EPERM', 'ENOTSUP', 'EXDEV'].includes(error.code)) throw error;
    }
  } finally {
    rmSync(temp, { force: true });
  }
  if (!published) writeExclusive(path, payload);
}

/**
 * Reclaim a lock whose owner is on this host and verified dead. The move is atomic, so
 * only one of several waiting processes can win it, and the moved content is compared
 * with what was inspected before it is discarded.
 */
function reclaimVerifiedDeadLock(path, inspected, log) {
  const quarantine = `${path}.${process.pid}.${randomUUID().slice(0, 8)}.stale`;
  try {
    renameSync(path, quarantine);
  } catch (error) {
    // Another process moved or released it first; the retry loop decides what is left.
    if (error.code === 'ENOENT') return;
    throw error;
  }

  let moved = null;
  try { moved = readFileSync(quarantine, 'utf8'); } catch { moved = null; }
  if (moved !== inspected.text) {
    try { linkSync(quarantine, path); } catch { /* the original may already be back */ }
    if (existsSync(path)) rmSync(quarantine, { force: true });
    throw new MigrationError(
      'migration_lock_unverifiable',
      `The migration lock at ${path} changed while it was being inspected, so its owner could not be proven dead. Stop and inspect it by hand.`,
      { lockPath: path },
    );
  }

  rmSync(quarantine, { force: true });
  log.warn?.(`[db] reclaimed the migration lock at ${path}: ${describeHolder(inspected.payload)} is verified dead on this host`);
}

/**
 * Acquire the migration lock, failing closed when ownership cannot be proven.
 *
 * | state                                   | action                    |
 * | --------------------------------------- | ------------------------- |
 * | no lock                                 | create atomically         |
 * | same host, pid verified alive           | refuse, migration running |
 * | same host, pid verified dead            | validate, then reclaim    |
 * | another host                            | refuse, manual recovery   |
 * | unreadable, malformed, missing pid/host | refuse, manual recovery   |
 * | symbolic link or directory              | refuse, unsafe path       |
 */
export function acquireMigrationLock(dbPath, { now = Date.now(), pid = process.pid, log = console } = {}) {
  const path = lockPath(dbPath);
  const host = hostname();
  const payload = JSON.stringify({ pid, host, at: new Date(now).toISOString() });

  for (let attempt = 0; attempt < 3; attempt += 1) {
    try {
      createLockFile(path, payload);
      return () => releaseLock(path, payload, log);
    } catch (error) {
      if (error.code === 'ENOENT') {
        throw new MigrationError(
          'migration_lock_unavailable',
          `The migration lock at ${path} could not be created because its directory is missing.`,
          { lockPath: path },
        );
      }
      if (error.code !== 'EEXIST') throw error;
    }

    const inspected = inspectLock(path);
    if (inspected.state === 'missing') continue;

    if (inspected.state === 'invalid') {
      throw new MigrationError(
        'migration_lock_unverifiable',
        `The migration lock at ${path} cannot be interpreted (${inspected.reason}), so it cannot be proven free. Stop and follow the manual recovery procedure.`,
        { lockPath: path, reason: inspected.reason },
      );
    }

    const holder = inspected.payload;
    if (holder.host !== host) {
      throw new MigrationError(
        'migration_lock_foreign_host',
        `The migration lock at ${path} belongs to ${describeHolder(holder)}, which is not this host. This host cannot prove that process is gone, so the lock is not reclaimed. Follow the manual recovery procedure.`,
        { lockPath: path, holder },
      );
    }
    if (holder.pid === pid || processAlive(holder.pid)) {
      throw new MigrationError(
        'migration_in_progress',
        `Another process (${describeHolder(holder)}) is migrating this database. Wait for it to finish.`,
        { lockPath: path, holder },
      );
    }
    if (holder.atMs > now + LOCK_CLOCK_SKEW_MS) {
      throw new MigrationError(
        'migration_lock_unverifiable',
        `The migration lock at ${path} records a timestamp in the future, so its state cannot be trusted. Follow the manual recovery procedure.`,
        { lockPath: path, holder },
      );
    }

    reclaimVerifiedDeadLock(path, inspected, log);
  }

  throw new MigrationError(
    'migration_in_progress',
    `The migration lock at ${path} could not be acquired after several attempts. Another process is likely starting; retry once it is idle.`,
    { lockPath: path },
  );
}

/** Remove the lock only when it is still the exact one this process wrote. */
function releaseLock(path, payload, log) {
  let current;
  try {
    current = readFileSync(path, 'utf8');
  } catch (error) {
    // Already gone is the normal path; anything else leaves the lock for a human.
    if (error.code === 'ENOENT') return;
    log.warn?.(`[db] the migration lock at ${path} could not be read while releasing it; leaving it in place`);
    return;
  }
  if (current !== payload) {
    log.warn?.(`[db] not releasing the migration lock at ${path}: it is owned by another process`);
    return;
  }
  try { unlinkSync(path); } catch (error) { if (error.code !== 'ENOENT') throw error; }
}

/* ---------------------------- schema validation --------------------------- */

export function validateSchema(db, expectedVersion, {
  deep = true,
  requiredTables = REQUIRED_TABLES,
  requiredColumns = REQUIRED_COLUMNS,
  requiredIndexes = REQUIRED_INDEXES,
  requiredTriggers = REQUIRED_TRIGGERS,
} = {}) {
  const objects = db.prepare("SELECT type, name FROM sqlite_master").all();
  const tables = new Set(objects.filter((row) => row.type === 'table').map((row) => row.name));
  const missing = requiredTables.filter((name) => !tables.has(name));
  if (missing.length) {
    throw new MigrationError('schema_invalid', `The database is missing required tables: ${missing.join(', ')}.`, { missing, stage: 'tables' });
  }

  for (const [table, columns] of Object.entries(requiredColumns)) {
    if (!tables.has(table)) continue;
    const actual = new Set(db.prepare(`PRAGMA table_info(${table})`).all().map((column) => column.name));
    const absent = columns.filter((column) => !actual.has(column));
    if (absent.length) {
      throw new MigrationError('schema_invalid', `Table ${table} is missing required columns: ${absent.join(', ')}.`, { table, missing: absent, stage: 'columns' });
    }
  }

  const indexes = new Set(objects.filter((row) => row.type === 'index').map((row) => row.name));
  const missingIndexes = requiredIndexes.filter((name) => !indexes.has(name));
  if (missingIndexes.length) {
    throw new MigrationError('schema_invalid', `The database is missing required indexes: ${missingIndexes.join(', ')}.`, { missing: missingIndexes, stage: 'indexes' });
  }

  const triggers = new Set(objects.filter((row) => row.type === 'trigger').map((row) => row.name));
  const missingTriggers = requiredTriggers.filter((name) => !triggers.has(name));
  if (missingTriggers.length) {
    throw new MigrationError('schema_invalid', `The database is missing required triggers: ${missingTriggers.join(', ')}.`, { missing: missingTriggers, stage: 'triggers' });
  }

  const foreignKeys = Number(Object.values(db.prepare('PRAGMA foreign_keys').get() ?? {})[0]);
  if (foreignKeys !== 1) {
    throw new MigrationError('schema_invalid', 'Foreign keys are not enabled on this connection.', { stage: 'foreign_keys' });
  }

  const version = readUserVersion(db);
  if (expectedVersion !== undefined && version !== expectedVersion) {
    throw new MigrationError('schema_version_mismatch', `Expected schema version ${expectedVersion}, found ${version}.`, { expectedVersion, version });
  }
  if (!deep) return { version, tables: tables.size, indexes: indexes.size };

  const quick = Object.values(db.prepare('PRAGMA quick_check').get() ?? {})[0];
  if (quick !== 'ok') throw new MigrationError('schema_integrity_failed', `quick_check returned ${quick}.`, { detail: quick });

  const foreignKeyProblems = db.prepare('PRAGMA foreign_key_check').all();
  if (foreignKeyProblems.length) {
    throw new MigrationError(
      'schema_foreign_key_violation',
      `foreign_key_check found ${foreignKeyProblems.length} orphaned row(s).`,
      { sample: foreignKeyProblems.slice(0, 5) },
    );
  }
  return { version, tables: tables.size, indexes: indexes.size, integrity: quick };
}

/* --------------------------------- history -------------------------------- */

const HISTORY_TABLE = `CREATE TABLE IF NOT EXISTS schema_migrations (
  version     INTEGER PRIMARY KEY,
  name        TEXT NOT NULL,
  checksum    TEXT NOT NULL,
  applied_at  TEXT NOT NULL,
  duration_ms INTEGER NOT NULL,
  origin      TEXT NOT NULL DEFAULT 'applied'
)`;

/**
 * Create or upgrade the history table. A table created by an earlier build has no
 * origin column; every row in it came from legacy adoption, so that is the value the
 * upgrade records.
 */
function ensureHistoryTable(db) {
  db.exec(HISTORY_TABLE);
  const columns = db.prepare('PRAGMA table_info(schema_migrations)').all().map((column) => column.name);
  if (!columns.includes('origin')) {
    db.exec("ALTER TABLE schema_migrations ADD COLUMN origin TEXT NOT NULL DEFAULT 'adopted-legacy'");
  }
}

function historyRows(db) {
  const exists = db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'schema_migrations'").get();
  if (!exists) return [];
  return db.prepare('SELECT version, name, checksum FROM schema_migrations ORDER BY version').all();
}

/**
 * Compare the recorded history with the files. Two cases are legal:
 *  - no history but user_version > 0: a database migrated before this runner, adopt
 *    it by recording the known files;
 *  - history matching the files exactly.
 * Anything else is drift and stops the startup.
 */
export function reconcileHistory(db, migrations, current, { log = console } = {}) {
  // Older databases have a history table without the provenance column.
  ensureHistoryTable(db);
  const rows = historyRows(db);
  if (current === 0 && rows.length === 0) return { adopted: 0 };

  if (rows.length === 0) {
    const table = migrations.filter((migration) => migration.version <= current);
    const recordedVersions = new Set(table.map((migration) => migration.version));
    for (let version = 1; version <= current; version += 1) {
      if (!recordedVersions.has(version)) {
        throw new MigrationError('migration_file_missing', `Migration ${version} was applied but its file is missing, so the history cannot be adopted.`, { version });
      }
    }
    ensureHistoryTable(db);
    const insert = db.prepare("INSERT INTO schema_migrations (version, name, checksum, applied_at, duration_ms, origin) VALUES (?, ?, ?, ?, 0, 'adopted-legacy')");
    const stamp = new Date().toISOString();
    db.exec('BEGIN IMMEDIATE');
    try {
      for (const migration of table) insert.run(migration.version, migration.name, migration.checksum, stamp);
      db.exec('COMMIT');
    } catch (error) {
      db.exec('ROLLBACK');
      throw error;
    }
    log.log?.(`[db] adopted migration history for versions 1..${current}`);
    return { adopted: table.length };
  }

  if (rows.length !== current) {
    throw new MigrationError(
      'migration_history_mismatch',
      `The schema is at version ${current} but ${rows.length} migration(s) are recorded. Refusing to guess.`,
      { current, recorded: rows.length },
    );
  }
  for (const row of rows) {
    const migration = migrations.find((item) => item.version === row.version);
    if (!migration) {
      throw new MigrationError('migration_file_missing', `Migration ${row.version} (${row.name}) is recorded but its file is missing.`, { version: row.version });
    }
    if (migration.checksum !== row.checksum) {
      throw new MigrationError(
        'migration_checksum_mismatch',
        `Migration ${row.version} (${migration.fileName}) changed after it was applied. Applied migrations are immutable; add a new migration instead.`,
        { version: row.version, fileName: migration.fileName },
      );
    }
  }
  return { adopted: 0 };
}

/* ------------------------------- backups ---------------------------------- */

/**
 * Default pre-migration backup: run the Phase 2.1 CLI as a child process so the
 * migration path stays synchronous and a failure is unambiguous. It requires the
 * configured keyring; a missing or invalid key aborts the upgrade rather than
 * writing an unencrypted copy.
 */
export function createCliBackupRunner() {
  return ({ dbPath, label, env }) => {
    const outDir = env.BACKUP_DIR || join(process.cwd(), 'backups');
    const args = [join(here, '..', '..', '..', 'scripts', 'backup.mjs'), '--source', dbPath, '--out-dir', outDir, '--label', label, '--keep', String(env.BACKUP_KEEP ?? 7)];
    const result = spawnSync(process.execPath, args, { encoding: 'utf8', env: { ...process.env, ...env }, timeout: 120_000 });
    if (result.status !== 0) {
      const line = String(result.stderr ?? '').trim().split(/\r?\n/).filter(Boolean).pop() ?? 'backup command failed';
      throw new MigrationError('migration_backup_failed', `The pre-migration backup failed: ${line.slice(0, 200)}`, { status: result.status });
    }
    let parsed = null;
    try { parsed = JSON.parse(result.stdout.slice(result.stdout.indexOf('{'))); } catch { parsed = null; }
    if (!parsed?.path || !parsed?.sha256) {
      throw new MigrationError('migration_backup_failed', 'The backup command did not report a verified artifact.');
    }
    // Verify the artifact independently before trusting it.
    const verify = spawnSync(process.execPath, [join(here, '..', '..', '..', 'scripts', 'backup.mjs'), '--verify', '--backup', parsed.path], { encoding: 'utf8', env: { ...process.env, ...env }, timeout: 120_000 });
    if (verify.status !== 0 || !/"ok":\s*true/.test(verify.stdout)) {
      throw new MigrationError('migration_backup_unverified', 'The pre-migration backup did not pass verification.');
    }
    return { path: parsed.path, sha256: parsed.sha256, keyId: parsed.keyId ?? null };
  };
}

/* --------------------------------- runner --------------------------------- */

/**
 * Apply every pending migration. Synchronous on purpose: the application calls it
 * before it starts accepting traffic, and no partial state can escape a throw.
 */
export function applyMigrations({
  db,
  dbPath,
  dir = DEFAULT_MIGRATIONS_DIR,
  env = process.env,
  log = console,
  createBackup = createCliBackupRunner(),
  requiredTables = REQUIRED_TABLES,
  requiredColumns = REQUIRED_COLUMNS,
  requiredIndexes = REQUIRED_INDEXES,
  requiredTriggers = REQUIRED_TRIGGERS,
  now = () => new Date(),
} = {}) {
  const migrations = discoverMigrations({ dir });
  const current = readUserVersion(db);
  const latest = migrations[migrations.length - 1].version;
  let adopted = 0;
  if (current > 0) {
    if (historyRows(db).length > 0) {
      // Recorded history wins: a file that disappeared after being applied is
      // reported as missing, and its version may legitimately exceed the files this
      // build ships with.
      adopted = reconcileHistory(db, migrations, current, { log }).adopted;
      if (current > latest) {
        const recordedNewer = historyRows(db).find((row) => row.version > latest);
        throw new MigrationError(
          'migration_file_missing',
          `Migration ${recordedNewer?.version ?? current} is recorded as applied but its file is missing from this build.`,
          { version: recordedNewer?.version ?? current },
        );
      }
    } else {
      // No history: a database from a newer build cannot be adopted, and a legacy
      // database at or below this build's latest version can.
      if (current > latest) {
        throw new MigrationError(
          'schema_version_unknown',
          `The database is at schema version ${current} but this build knows only up to ${latest}. Refusing to run against a newer schema; deploy the matching application version.`,
          { current, latest },
        );
      }
      adopted = reconcileHistory(db, migrations, current, { log }).adopted;
    }
  }
  const pending = planMigrations(migrations, current);

  if (pending.length === 0) {
    reconcileHistory(db, migrations, current, { log });
    validateSchema(db, current, { deep: false, requiredTables, requiredColumns, requiredIndexes, requiredTriggers });
    return { applied: [], from: current, to: current, backup: null, adopted };
  }

  const release = acquireMigrationLock(dbPath, { log });
  try {
    // Re-read under the lock: another process may have finished while we waited.
    const lockedCurrent = readUserVersion(db);
    const lockedPending = planMigrations(migrations, lockedCurrent);
    if (lockedPending.length === 0) {
      adopted += reconcileHistory(db, migrations, lockedCurrent, { log }).adopted;
      validateSchema(db, lockedCurrent, { deep: false, requiredTables, requiredColumns, requiredIndexes, requiredTriggers });
      return { applied: [], from: lockedCurrent, to: lockedCurrent, backup: null, adopted };
    }

    let backup = null;
    const skipBackup = String(env.SF_MIGRATION_BACKUP ?? '').toLowerCase() === 'off' && env.NODE_ENV !== 'production';
    if (lockedCurrent > 0) {
      if (skipBackup) {
        log.warn?.('[db] SF_MIGRATION_BACKUP=off: upgrading without a pre-migration backup. Refused in production.');
      } else {
        backup = createBackup({ dbPath, label: 'pre-migration', env });
        log.log?.(`[db] pre-migration backup verified: ${backup.path}`);
      }
    }

    adopted += reconcileHistory(db, migrations, lockedCurrent, { log }).adopted;
    ensureHistoryTable(db);
    ensureHistoryTable(db);
    const record = db.prepare("INSERT INTO schema_migrations (version, name, checksum, applied_at, duration_ms, origin) VALUES (?, ?, ?, ?, ?, 'applied')");
    const applied = [];
    for (const migration of lockedPending) {
      const started = Date.now();
      const sql = readFileSync(migration.path, 'utf8');
      db.exec('BEGIN IMMEDIATE');
      try {
        db.exec(sql);
        record.run(migration.version, migration.name, migration.checksum, now().toISOString(), Date.now() - started);
        db.exec(`PRAGMA user_version = ${migration.version}`);
        db.exec('COMMIT');
      } catch (error) {
        try { db.exec('ROLLBACK'); } catch { /* the transaction may already be gone */ }
        throw new MigrationError(
          'migration_failed',
          `Migration ${migration.version} (${migration.fileName}) failed and was rolled back: ${String(error.message ?? error).slice(0, 200)}. The database stays at version ${readUserVersion(db)}.`,
          { version: migration.version, fileName: migration.fileName, cause: String(error.message ?? error).slice(0, 300) },
        );
      }
      applied.push({ version: migration.version, name: migration.name, durationMs: Date.now() - started });
    }

    const validation = validateSchema(db, lockedPending[lockedPending.length - 1].version, { deep: true, requiredTables, requiredColumns, requiredIndexes, requiredTriggers });
    return {
      applied,
      from: lockedCurrent,
      to: validation.version,
      backup,
      adopted,
      tables: validation.tables,
      integrity: validation.integrity,
    };
  } finally {
    release();
  }
}

/** Small helper for tests and scripts that only need the pending plan. */
export function migrationStatus(db, { dir = DEFAULT_MIGRATIONS_DIR } = {}) {
  const migrations = discoverMigrations({ dir });
  const current = readUserVersion(db);
  return {
    current,
    latest: migrations[migrations.length - 1].version,
    pending: planMigrations(migrations, current).map((migration) => migration.version),
  };
}

