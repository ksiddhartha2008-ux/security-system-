import { chmodSync, existsSync, mkdirSync, statSync } from 'node:fs';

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

/** Best effort checkpoint so a clean shutdown does not leave a populated WAL. */
export function checkpointAndClose(db) {
  try {
    db.exec('PRAGMA wal_checkpoint(TRUNCATE);');
  } catch { /* a read-only or already closed handle is fine */ }
  try {
    db.close();
  } catch { /* already closed */ }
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

/**
 * One report for the CLI and the tests.
 *
 * Connection settings are reported as what the application applies on every open
 * (CONNECTION_PRAGMAS), not as what a short-lived probe handle happens to have:
 * a read-only probe would always look unsafe. Persistent properties and file
 * modes come from the real file.
 */
export function auditDatabaseSecurity({ db, dbPath }) {
  let journalMode = null;
  let schemaVersion = null;
  try {
    const row = db.prepare('PRAGMA journal_mode').get();
    journalMode = row ? String(Object.values(row)[0]).toLowerCase() : null;
    schemaVersion = db.prepare('PRAGMA user_version').get()?.user_version ?? null;
  } catch { /* unreadable database is reported by the CLI */ }

  const encryption = encryptionSupport(db);
  const files = [];
  for (const path of [dbPath, `${dbPath}-wal`, `${dbPath}-shm`]) {
    if (!existsSync(path)) continue;
    let size = null;
    let mode = null;
    try {
      const stats = statSync(path);
      size = stats.size;
      mode = (stats.mode & 0o777).toString(8);
    } catch { /* raced with a checkpoint */ }
    files.push({ path, size, mode });
  }
  const dir = dbPath.replace(/[\\/][^\\/]+$/, '');
  const dirMode = dir && existsSync(dir) ? (modeOf(dir) ?? 0).toString(8) : null;

  const findings = [];
  if (!encryption.supported) findings.push('database_encryption_unavailable');
  if (POSIX && dirMode && (Number.parseInt(dirMode, 8) & 0o077) !== 0) findings.push('directory_mode_too_open');
  if (POSIX && files.some((file) => file.mode && (Number.parseInt(file.mode, 8) & 0o077) !== 0)) findings.push('file_mode_too_open');
  if (journalMode !== 'wal') findings.push('wal_not_enabled');

  return {
    // Encryption of the file is not available in this runtime; that is a documented
    // limitation, not a check failure. Everything else must pass.
    ok: findings.filter((item) => item !== 'database_encryption_unavailable').length === 0,
    platform: process.platform,
    database: {
      path: dbPath,
      schemaVersion,
      journalMode,
      directoryMode: dirMode,
      files,
    },
    applicationPragmas: CONNECTION_PRAGMAS,
    encryption: {
      supported: encryption.supported,
      cipherVersion: encryption.cipherVersion,
      codecOptions: encryption.codecOptions,
      statement: encryption.supported
        ? 'The SQLite build reports a cipher codec.'
        : 'The SQLite build has no encryption codec. The database and WAL files are plaintext; protect the volume with BitLocker, LUKS or an encrypted cloud disk.',
    },
    hostVolume: {
      status: 'UNVERIFIED',
      note: 'Volume encryption is a host property. Verify with manage-bde -status (Windows) or lsblk -f plus cryptsetup status (Linux).',
    },
    findings,
  };
}
