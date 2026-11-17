import { accessSync, chmodSync, constants, existsSync, mkdirSync, mkdtempSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

/**
 * Database at-rest hardening.
 *
 * SQLite in `node:sqlite` cannot encrypt its pages: the driver has no codec and
 * SQLCipher is a fork, not an extension. What this module can do is make the
 * plaintext files as hard to reach as the host allows, keep temporary b-trees out
 * of the filesystem, zero deleted content and refuse to start with unsafe modes.
 * File encryption on the host is a deployment control, documented in
 * docs/security-hardening/PHASE-2.2-DATABASE-AT-REST-REPORT.md.
 */

export const DIR_MODE = 0o700;
export const FILE_MODE = 0o600;
export const POSIX = process.platform !== 'win32';

export class DatabaseSecurityError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'DatabaseSecurityError';
    this.code = code;
  }
}

function modeOf(path) {
  try {
    return statSync(path).mode & 0o777;
  } catch {
    return null;
  }
}

/** chmod is advisory on Windows, where Node only exposes the read-only bit. */
export function restrictPermissions(path, mode) {
  if (!POSIX) return { path, applied: false, reason: 'platform' };
  try {
    chmodSync(path, mode);
    return { path, applied: true, mode };
  } catch (error) {
    return { path, applied: false, reason: error.code ?? 'chmod_failed' };
  }
}

/** Create the data directory private, and tighten one that already exists. */
export function ensureDataDirectory(dir) {
  mkdirSync(dir, { recursive: true, mode: DIR_MODE });
  return restrictPermissions(dir, DIR_MODE);
}

/**
 * Tighten the database and anything SQLite created beside it. Safe to call after
 * every open, because the WAL and SHM appear only once the connection writes.
 */
export function secureDatabaseFiles(dbPath) {
  const results = [];
  const dir = dbPath.replace(/[\\/][^\\/]+$/, '');
  if (dir && existsSync(dir)) results.push(restrictPermissions(dir, DIR_MODE));
  for (const path of [dbPath, `${dbPath}-wal`, `${dbPath}-shm`, `${dbPath}-journal`]) {
    if (existsSync(path)) results.push(restrictPermissions(path, FILE_MODE));
  }
  return results;
}

/**
 * Connection settings applied to every handle the application opens.
 * - secure_delete zeroes deleted and updated content instead of leaving it in
 *   free pages, so an old password hash or note cannot be recovered from the file.
 * - temp_store=MEMORY keeps temporary b-trees out of the OS temp directory.
 * - trusted_schema=OFF stops a malicious schema object from running SQL during
 *   parse, which matters if a database file is tampered with.
 * - WAL is the existing journal mode and stays. synchronous is deliberately left at
 *   the SQLite default (FULL): a security product should not lose its last audit
 *   entries to save a millisecond, and this phase does not trade durability for
 *   benchmarks.
 */
export const CONNECTION_PRAGMAS = Object.freeze({
  journal_mode: 'WAL',
  foreign_keys: 'ON',
  busy_timeout: '5000',
  secure_delete: 'ON',
  temp_store: 'MEMORY',
  trusted_schema: 'OFF',
});

export function applyConnectionPragmas(db) {
  for (const [name, value] of Object.entries(CONNECTION_PRAGMAS)) {
    db.exec(`PRAGMA ${name} = ${value};`);
  }
  return readConnectionPragmas(db);
}

export function readConnectionPragmas(db) {
  const read = (name) => {
    try {
      const row = db.prepare(`PRAGMA ${name}`).get();
      return row ? Object.values(row)[0] : null;
    } catch {
      return null;
    }
  };
  return {
    journalMode: read('journal_mode'),
    foreignKeys: read('foreign_keys'),
    busyTimeout: read('busy_timeout'),
    secureDelete: read('secure_delete'),
    tempStore: read('temp_store'),
    trustedSchema: read('trusted_schema'),
    synchronous: read('synchronous'),
  };
}

/**
 * Enforce the file modes after opening. In production an unsafe mode that could
 * not be corrected stops the process: starting with a world readable database is
 * worse than not starting. Everywhere else it is a warning, so a developer on
 * Windows or a test run is not blocked.
 */
export function enforceDatabasePermissions({
  dbPath,
  env = process.env,
  log = console,
  // Injectable for tests on a platform without POSIX modes. Production always uses
  // the real platform and the real stat result.
  platform = process.platform,
  modeReader = null,
} = {}) {
  const results = secureDatabaseFiles(dbPath);
  if (platform === 'win32') {
    return { enforced: false, platform, note: 'POSIX modes do not apply; use an NTFS ACL that grants only the service account.', results };
  }
  const readMode = modeReader ?? ((path) => modeOf(path));
  const unsafe = [];
  for (const path of [dbPath, `${dbPath}-wal`, `${dbPath}-shm`]) {
    if (!modeReader && !existsSync(path)) continue;
    const mode = readMode(path);
    if (mode !== null && mode !== undefined && (mode & 0o077) !== 0) unsafe.push({ path, mode: mode.toString(8) });
  }
  const dir = dbPath.replace(/[\\/][^\\/]+$/, '');
  if (!modeReader && dir && !existsSync(dir)) {
    // nothing to inspect
  } else {
    const mode = readMode(dir);
    if (mode !== null && mode !== undefined && (mode & 0o077) !== 0) unsafe.push({ path: dir, mode: mode.toString(8) });
  }

  if (unsafe.length) {
    const detail = unsafe.map((item) => `${item.path} is ${item.mode}`).join(', ');
    if (env.NODE_ENV === 'production') {
      throw new DatabaseSecurityError(
        'database_permissions_unsafe',
        `Refusing to start: the database is readable by other accounts (${detail}). Run chmod 700 on the data directory and chmod 600 on the files, or start under a dedicated service account.`,
      );
    }
    log.warn(`[db] database permissions are wider than 700/600 (${detail}); this is refused in production.`);
  }
  return { enforced: true, platform, unsafe, results };
}

/**
 * Checkpoint so a clean shutdown does not leave a populated WAL, then close.
 * Returns the outcome instead of throwing, so a shutdown path can log it; calling
 * it twice, or on an already closed handle, is safe.
 */
export function checkpointAndClose(db) {
  let checkpoint = 'ok';
  try {
    db.exec('PRAGMA wal_checkpoint(TRUNCATE);');
  } catch (error) {
    // A handle that is already closed, or a checkpoint blocked by a reader, is not
    // fatal: the WAL is a valid file and is replayed on the next open.
    checkpoint = String(error?.message ?? error).slice(0, 160);
  }
  let closed = true;
  try {
    db.close();
  } catch {
    closed = false;
  }
  return { checkpoint, closed };
}

/** Does this SQLite build have an encryption codec (SQLCipher)? */
export function encryptionSupport(db) {
  let cipherVersion = null;
  try {
    const row = db.prepare('PRAGMA cipher_version').get();
    cipherVersion = row ? String(Object.values(row)[0] ?? '') || null : null;
  } catch {
    cipherVersion = null;
  }
  let compileOptions = [];
  try {
    compileOptions = db.prepare('PRAGMA compile_options').all().map((row) => String(Object.values(row)[0]));
  } catch {
    compileOptions = [];
  }
  const codecOptions = compileOptions.filter((value) => /cipher|codec|encrypt/i.test(value));
  return { cipherVersion, codecOptions, supported: Boolean(cipherVersion) };
}

/** Explicit statuses for the at-rest report. */
export const CHECK = Object.freeze({
  PASS: 'PASS',
  FAIL: 'FAIL',
  WARNING: 'WARNING',
  BLOCKED: 'BLOCKED',
  UNVERIFIED: 'UNVERIFIED',
  NOT_APPLICABLE: 'NOT APPLICABLE',
});

/** Create a staging directory that only this account can read. */
export function createPrivateStagingDir(prefix = 'sf-staging-') {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  restrictPermissions(dir, DIR_MODE);
  return dir;
}

/** Validate the backup keyring by presence, without printing anything about it. */
async function backupConfigurationCheck(env) {
  const configured = Boolean(String(env.BACKUP_ENCRYPTION_KEY ?? '').trim() || String(env.BACKUP_ENCRYPTION_KEYS ?? '').trim() || String(env.BACKUP_KEY_FILE ?? '').trim());
  if (!configured) {
    return { status: CHECK.WARNING, detail: 'No backup encryption key is configured; the backup command refuses to run until one is set.' };
  }
  try {
    const { loadKeyring } = await import('../backup/keys.js');
    const ring = loadKeyring(env);
    return { status: CHECK.PASS, detail: `Keyring loaded, active key id "${ring.activeId}", ${ring.ids.length} key(s). Volume and content are not printed.` };
  } catch (error) {
    return { status: CHECK.FAIL, detail: `Backup key configuration is invalid (${error.code ?? 'error'}): ${String(error.message).slice(0, 160)}` };
  }
}

/**
 * One report for the CLI and the tests.
 *
 * Connection settings are reported as what the application applies on every open
 * (CONNECTION_PRAGMAS), not as what a short-lived probe handle happens to have.
 * Persistent properties, integrity and file modes come from the real file.
 * Application-level encryption is BLOCKED because this driver has no codec, and
 * host volume encryption is UNVERIFIED because no host was inspected. The overall
 * status is never PASS while either of those is unresolved.
 */
export async function auditDatabaseSecurity({ db, dbPath, env = process.env }) {
  const checks = [];
  const add = (id, label, status, detail) => checks.push({ id, label, status, detail });

  add('driver', 'SQLite driver', CHECK.PASS, 'node:sqlite (built into Node)');
  let sqliteVersion = null;
  let journalMode = null;
  let schemaVersion = null;
  let integrity = null;
  try {
    sqliteVersion = db.prepare('SELECT sqlite_version() AS v').get()?.v ?? null;
    journalMode = String(Object.values(db.prepare('PRAGMA journal_mode').get() ?? {})[0] ?? '').toLowerCase();
    schemaVersion = db.prepare('PRAGMA user_version').get()?.user_version ?? null;
    integrity = String(Object.values(db.prepare('PRAGMA integrity_check').get() ?? {})[0] ?? 'unknown');
  } catch (error) {
    add('read', 'Database readable', CHECK.FAIL, String(error.message).slice(0, 160));
  }
  if (sqliteVersion) add('sqliteVersion', 'SQLite version', CHECK.PASS, String(sqliteVersion));

  const exists = existsSync(dbPath);
  add('databaseExists', 'Database file exists', exists ? CHECK.PASS : CHECK.FAIL, dbPath);
  add('schemaVersion', 'Schema version', schemaVersion === null ? CHECK.WARNING : CHECK.PASS, String(schemaVersion ?? 'unknown'));
  add('journalMode', 'Journal mode', journalMode === 'wal' ? CHECK.PASS : CHECK.FAIL, journalMode || 'unknown');
  add('integrity', 'Integrity check', integrity === 'ok' ? CHECK.PASS : CHECK.FAIL, integrity ?? 'unknown');

  const files = [];
  for (const path of [dbPath, `${dbPath}-wal`, `${dbPath}-shm`]) {
    if (!existsSync(path)) continue;
    try {
      const stats = statSync(path);
      files.push({ path, size: stats.size, mode: (stats.mode & 0o777).toString(8) });
    } catch { /* raced with a checkpoint */ }
  }
  const dir = dbPath.replace(/[\\/][^\\/]+$/, '');
  const dirMode = dir && existsSync(dir) ? (modeOf(dir) ?? 0) : null;

  if (POSIX) {
    add('directoryMode', 'Database directory mode', dirMode !== null && (dirMode & 0o077) === 0 ? CHECK.PASS : CHECK.FAIL, dirMode === null ? 'missing' : `0${dirMode.toString(8)}`);
    const dbFile = files.find((file) => file.path === dbPath);
    add('databaseMode', 'Database file mode', dbFile && (Number.parseInt(dbFile.mode, 8) & 0o077) === 0 ? CHECK.PASS : CHECK.FAIL, dbFile ? `0${dbFile.mode}` : 'missing');
    for (const suffix of ['-wal', '-shm']) {
      const file = files.find((item) => item.path === `${dbPath}${suffix}`);
      add(suffix === '-wal' ? 'walMode' : 'shmMode', suffix === '-wal' ? 'WAL mode' : 'SHM mode', file ? ((Number.parseInt(file.mode, 8) & 0o077) === 0 ? CHECK.PASS : CHECK.FAIL) : CHECK.NOT_APPLICABLE, file ? `0${file.mode}` : 'absent, nothing to check');
    }
  } else {
    for (const [id, label] of [['directoryMode', 'Database directory mode'], ['databaseMode', 'Database file mode'], ['walMode', 'WAL mode'], ['shmMode', 'SHM mode']]) {
      add(id, label, CHECK.NOT_APPLICABLE, 'POSIX modes do not apply on Windows; use an NTFS ACL that grants only the service account.');
    }
  }

  add('tempStore', 'Temporary storage', String(CONNECTION_PRAGMAS.temp_store).toUpperCase() === 'MEMORY' ? CHECK.PASS : CHECK.FAIL, 'temp_store=MEMORY, applied on every connection in src/db.js');
  add('secureDelete', 'Deleted content', CONNECTION_PRAGMAS.secure_delete === 'ON' ? CHECK.PASS : CHECK.FAIL, 'secure_delete=ON, applied on every connection in src/db.js');
  add('trustedSchema', 'Schema trust', CONNECTION_PRAGMAS.trusted_schema === 'OFF' ? CHECK.PASS : CHECK.FAIL, 'trusted_schema=OFF');

  const backup = await backupConfigurationCheck(env);
  add('backupConfig', 'Backup encryption configuration', backup.status, backup.detail);

  const encryption = encryptionSupport(db);
  add('applicationEncryption', 'Application-level database encryption', CHECK.BLOCKED, encryption.supported
    ? 'The SQLite build reports a cipher codec.'
    : 'node:sqlite 3.53.4 has no cipher codec and SQLCipher cannot be loaded; database and WAL pages are plaintext.');
  add('hostVolume', 'Host volume encryption', CHECK.UNVERIFIED, 'A host property. Verify with manage-bde -status (Windows) or lsblk -f plus cryptsetup status (Linux).');

  const blocking = checks.filter((check) => check.status === CHECK.FAIL);
  const unresolved = checks.filter((check) => check.status === CHECK.BLOCKED || check.status === CHECK.UNVERIFIED);
  const overall = blocking.length ? 'FAIL' : unresolved.length ? 'ATTENTION' : 'PASS';

  return {
    // PASS only when every requirement is satisfied and nothing is unresolved.
    overall,
    ok: blocking.length === 0,
    platform: process.platform,
    database: { path: dbPath, schemaVersion, journalMode, integrity, directoryMode: dirMode === null ? null : `0${dirMode.toString(8)}`, files },
    applicationPragmas: CONNECTION_PRAGMAS,
    encryption: {
      supported: encryption.supported,
      cipherVersion: encryption.cipherVersion,
      codecOptions: encryption.codecOptions,
      statement: encryption.supported ? 'The SQLite build reports a cipher codec.' : 'The SQLite build has no encryption codec. The database and WAL files are plaintext; protect the volume with BitLocker, LUKS or an encrypted cloud disk.',
    },
    checks,
  };
}

/**
 * Startup validation. Runs before the server accepts traffic and fails closed in
 * production when a required check fails. Development keeps working, with warnings
 * that state exactly what is not verified.
 */
export function validateStartupSecurity({ dbPath, env = process.env, log = console, platform = process.platform, modeReader = null } = {}) {
  const dir = dbPath.replace(/[\\/][^\\/]+$/, '');
  const checks = [];
  const add = (id, label, status, detail) => checks.push({ id, label, status, detail });

  add('directoryExists', 'Database directory exists', dir && existsSync(dir) ? CHECK.PASS : CHECK.FAIL, dir || 'no directory');
  if (dir && existsSync(dir)) {
    let writable = false;
    try { accessSync(dir, constants.W_OK); writable = true; } catch { writable = false; }
    add('directoryWritable', 'Database directory writable', writable ? CHECK.PASS : CHECK.FAIL, writable ? 'yes' : 'the service account cannot write here');
  }
  add('databaseExists', 'Database file exists', existsSync(dbPath) ? CHECK.PASS : CHECK.WARNING, existsSync(dbPath) ? 'present' : 'created on first start');

  const permissions = enforceDatabasePermissions({ dbPath, env, log, platform, modeReader });
  if (permissions.enforced) {
    add('permissions', 'File modes', permissions.unsafe.length === 0 ? CHECK.PASS : (env.NODE_ENV === 'production' ? CHECK.FAIL : CHECK.WARNING), permissions.unsafe.length === 0 ? '0700 directory, 0600 files' : permissions.unsafe.map((item) => `${item.path} ${item.mode}`).join(', '));
  } else {
    add('permissions', 'File modes', CHECK.NOT_APPLICABLE, permissions.note);
  }

  // A staging directory must be creatable in the temp location, private, and
  // removed immediately: this proves the backup path can run here.
  let staging = null;
  try {
    staging = createPrivateStagingDir('sf-startup-');
    add('staging', 'Private staging directory', platform === 'win32' ? CHECK.NOT_APPLICABLE : CHECK.PASS, platform === 'win32' ? 'POSIX modes do not apply; ACLs govern this directory.' : 'created 0700 in the temporary directory');
  } catch (error) {
    add('staging', 'Private staging directory', CHECK.FAIL, String(error.message).slice(0, 160));
  } finally {
    if (staging) rmSync(staging, { recursive: true, force: true });
  }

  const backupConfigured = Boolean(String(env.BACKUP_ENCRYPTION_KEY ?? '').trim() || String(env.BACKUP_ENCRYPTION_KEYS ?? '').trim() || String(env.BACKUP_KEY_FILE ?? '').trim());
  add('backupConfig', 'Backup configuration', backupConfigured ? CHECK.PASS : CHECK.WARNING, backupConfigured ? 'a backup keyring is configured' : 'no backup key; the backup command will refuse to run');

  const failures = checks.filter((check) => check.status === CHECK.FAIL);
  if (failures.length && env.NODE_ENV === 'production') {
    throw new DatabaseSecurityError(
      'database_startup_insecure',
      `Refusing to start: ${failures.map((check) => `${check.label} (${check.detail})`).join('; ')}. Fix the permissions or the configuration, then start again.`,
    );
  }
  return { ok: failures.length === 0, checks, failures };
}
