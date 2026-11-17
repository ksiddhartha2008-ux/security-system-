import test from 'node:test';
import assert from 'node:assert/strict';
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { randomBytes } from 'node:crypto';
import {
  CHECK, CONNECTION_PRAGMAS, DatabaseSecurityError, applyConnectionPragmas, auditDatabaseSecurity,
  checkpointAndClose, createPrivateStagingDir, encryptionSupport, enforceDatabasePermissions,
  ensureDataDirectory, readConnectionPragmas, secureDatabaseFiles, validateStartupSecurity,
} from '../src/services/database/hardening.js';
import { createBackup, restoreBackup, verifyBackup } from '../scripts/backup.mjs';
import { createKeyring } from '../src/services/backup/keys.js';

const POSIX = process.platform !== 'win32';
const scratch = () => mkdtempSync(join(tmpdir(), 'sf-hardening-'));

function openHardened(path) {
  const db = new DatabaseSync(path);
  applyConnectionPragmas(db);
  return db;
}

test('every connection applies the hardened pragmas', () => {
  const dir = scratch();
  try {
    const db = openHardened(join(dir, 'a.db'));
    try {
      const pragmas = readConnectionPragmas(db);
      assert.equal(pragmas.secureDelete, 1, 'deleted content is zeroed');
      assert.equal(Number(pragmas.tempStore), 2, 'temporary b-trees stay in memory');
      assert.equal(Number(pragmas.trustedSchema), 0, 'schema objects cannot run SQL during parse');
      assert.equal(String(pragmas.journalMode).toLowerCase(), 'wal');
      assert.equal(Number(pragmas.foreignKeys), 1);
      assert.equal(Number(pragmas.busyTimeout), 5000);
      assert.equal(Number(pragmas.synchronous), 2, 'FULL is the SQLite default and is not lowered');
    } finally { db.close(); }
    assert.equal(CONNECTION_PRAGMAS.secure_delete, 'ON');
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('secure_delete removes a deleted row from the file, and the default does not', () => {
  const dir = scratch();
  const secret = 'DELETED-MARKER-0123456789';
  try {
    const hardened = join(dir, 'hardened.db');
    const db = openHardened(hardened);
    db.exec('CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)');
    for (let index = 0; index < 50; index += 1) db.prepare('INSERT INTO t (v) VALUES (?)').run(`${secret}-${index}`);
    db.exec('PRAGMA wal_checkpoint(TRUNCATE);');
    db.prepare('DELETE FROM t').run();
    checkpointAndClose(db);
    assert.equal(readFileSync(hardened).includes(Buffer.from(secret)), false, 'no deleted row survives in the hardened file');

    const plain = join(dir, 'plain.db');
    const control = new DatabaseSync(plain);
    control.exec('PRAGMA journal_mode = WAL;');
    control.exec('CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)');
    for (let index = 0; index < 50; index += 1) control.prepare('INSERT INTO t (v) VALUES (?)').run(`${secret}-${index}`);
    control.exec('PRAGMA wal_checkpoint(TRUNCATE);');
    control.prepare('DELETE FROM t').run();
    checkpointAndClose(control);
    assert.equal(readFileSync(plain).includes(Buffer.from(secret)), true, 'the control proves the pragma is what removes it');
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('secure_delete also removes the previous value of an updated row', () => {
  const dir = scratch();
  const before = 'OLD-VALUE-MARKER-ABCDEF';
  try {
    const path = join(dir, 'update.db');
    const db = openHardened(path);
    db.exec('CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)');
    db.prepare('INSERT INTO t (v) VALUES (?)').run(before.repeat(4));
    db.exec('PRAGMA wal_checkpoint(TRUNCATE);');
    db.prepare('UPDATE t SET v = ? WHERE id = 1').run('new value');
    checkpointAndClose(db);
    assert.equal(readFileSync(path).includes(Buffer.from(before)), false);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('temporary storage is in memory, so a big sort does not spill a file', () => {
  const dir = scratch();
  try {
    const db = openHardened(join(dir, 'sort.db'));
    db.exec('CREATE TABLE t (v TEXT)');
    for (let index = 0; index < 500; index += 1) db.prepare('INSERT INTO t (v) VALUES (?)').run(`${index}`.padStart(6, '0'));
    const rows = db.prepare('SELECT v FROM t ORDER BY v DESC').all();
    assert.equal(rows.length, 500);
    assert.equal(Number(readConnectionPragmas(db).tempStore), 2);
    db.close();
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('the data directory and every database file are mode 700 and 600 on POSIX', { skip: !POSIX }, () => {
  const dir = scratch();
  try {
    const dataDir = join(dir, 'data');
    ensureDataDirectory(dataDir);
    assert.equal(statSync(dataDir).mode & 0o777, 0o700);
    const path = join(dataDir, 'db.sqlite');
    const db = openHardened(path);
    db.exec('CREATE TABLE t (v TEXT)');
    db.prepare('INSERT INTO t (v) VALUES (?)').run('x');
    db.exec('PRAGMA wal_checkpoint(TRUNCATE);');
    secureDatabaseFiles(path);
    assert.equal(statSync(path).mode & 0o777, 0o600);
    for (const suffix of ['-wal', '-shm']) {
      if (existsSync(`${path}${suffix}`)) assert.equal(statSync(`${path}${suffix}`).mode & 0o777, 0o600, suffix);
    }
    db.close();
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('production refuses to start when the modes stay readable by others', () => {
  const dir = scratch();
  try {
    const path = join(dir, 'modes.db');
    // POSIX branch exercised with an injected mode reader so the decision logic is
    // covered on every platform; the real chmod is covered by the POSIX test below.
    const open = (mode) => () => mode;
    const warnings = [];
    const testMode = enforceDatabasePermissions({
      dbPath: path, env: { NODE_ENV: 'test' }, platform: 'linux', modeReader: open(0o644), log: { warn: (message) => warnings.push(message) },
    });
    assert.ok(testMode.unsafe.length > 0);
    assert.match(warnings[0], /700\/600/);
    assert.throws(
      () => enforceDatabasePermissions({ dbPath: path, env: { NODE_ENV: 'production' }, platform: 'linux', modeReader: open(0o644), log: { warn: () => {} } }),
      (error) => error instanceof DatabaseSecurityError && error.code === 'database_permissions_unsafe',
    );
    const safe = enforceDatabasePermissions({
      dbPath: path, env: { NODE_ENV: 'production' }, platform: 'linux', modeReader: open(0o600), log: { warn: () => {} },
    });
    assert.deepEqual(safe.unsafe, []);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('a real chmod fixes wide modes before production checks them', { skip: !POSIX }, () => {
  const dir = scratch();
  try {
    const dataDir = join(dir, 'fix');
    ensureDataDirectory(dataDir);
    chmodSync(dataDir, 0o755);
    const path = join(dataDir, 'db.sqlite');
    const db = openHardened(path);
    db.exec('CREATE TABLE t (v TEXT)');
    chmodSync(path, 0o644);
    const fixed = enforceDatabasePermissions({ dbPath: path, env: { NODE_ENV: 'production' }, log: { warn: () => {} } });
    assert.deepEqual(fixed.unsafe, []);
    assert.equal(statSync(dataDir).mode & 0o777, 0o700);
    assert.equal(statSync(path).mode & 0o777, 0o600);
    db.close();
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('on Windows the module reports that POSIX modes do not apply instead of pretending', { skip: POSIX }, () => {
  const dir = scratch();
  try {
    const path = join(dir, 'win.db');
    const db = openHardened(path);
    const result = enforceDatabasePermissions({ dbPath: path, env: { NODE_ENV: 'production' } });
    assert.equal(result.enforced, false);
    assert.match(result.note, /ACL/);
    db.close();
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('the status report uses explicit statuses and never claims PASS while encryption is unresolved', async () => {
  const dir = scratch();
  try {
    const path = join(dir, 'report.db');
    const db = openHardened(path);
    db.exec('CREATE TABLE users (id TEXT PRIMARY KEY)');
    const support = encryptionSupport(db);
    assert.equal(support.supported, false, 'node:sqlite has no cipher codec');
    assert.equal(support.cipherVersion, null);

    const report = await auditDatabaseSecurity({ db, dbPath: path, env: { BACKUP_ENCRYPTION_KEY: randomBytes(32).toString('base64') } });
    const byId = Object.fromEntries(report.checks.map((check) => [check.id, check.status]));
    assert.equal(report.overall, 'ATTENTION', 'blocked and unverified checks keep it below PASS');
    assert.equal(report.ok, true, 'no FAIL means the command exits zero');
    assert.equal(byId.driver, CHECK.PASS);
    assert.equal(byId.journalMode, CHECK.PASS);
    assert.equal(byId.integrity, CHECK.PASS);
    assert.equal(byId.tempStore, CHECK.PASS);
    assert.equal(byId.secureDelete, CHECK.PASS);
    assert.equal(byId.trustedSchema, CHECK.PASS);
    assert.equal(byId.applicationEncryption, CHECK.BLOCKED);
    assert.equal(byId.hostVolume, CHECK.UNVERIFIED);
    assert.equal(byId.backupConfig, CHECK.PASS);
    assert.match(report.encryption.statement, /plaintext/);
    db.close();

    const bareDb = new DatabaseSync(path, { readOnly: true });
    try {
      const bare = await auditDatabaseSecurity({ db: bareDb, dbPath: path, env: {} });
      assert.equal(bare.checks.find((check) => check.id === 'backupConfig').status, CHECK.WARNING);
      assert.equal(bare.overall, 'ATTENTION');
    } finally { bareDb.close(); }

    const brokenDb = new DatabaseSync(path, { readOnly: true });
    try {
      const broken = await auditDatabaseSecurity({ db: brokenDb, dbPath: path, env: { BACKUP_ENCRYPTION_KEY: 'not-a-key' } });
      assert.equal(broken.checks.find((check) => check.id === 'backupConfig').status, CHECK.FAIL);
      assert.equal(broken.overall, 'FAIL');
      assert.equal(broken.ok, false);
    } finally { brokenDb.close(); }
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('the Windows report marks POSIX mode checks as not applicable', { skip: POSIX }, async () => {
  const dir = scratch();
  try {
    const path = join(dir, 'win-report.db');
    const db = openHardened(path);
    const report = await auditDatabaseSecurity({ db, dbPath: path, env: {} });
    for (const id of ['directoryMode', 'databaseMode', 'walMode', 'shmMode']) {
      assert.equal(report.checks.find((check) => check.id === id).status, CHECK.NOT_APPLICABLE, id);
    }
    db.close();
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('startup validation accepts a safe database and reports each check', () => {
  const dir = scratch();
  try {
    const path = join(dir, 'startup.db');
    const db = openHardened(path);
    db.exec('CREATE TABLE t (v TEXT)');
    const result = validateStartupSecurity({ dbPath: path, env: { NODE_ENV: 'test', BACKUP_ENCRYPTION_KEY: randomBytes(32).toString('base64') }, log: { warn: () => {} } });
    const byId = Object.fromEntries(result.checks.map((check) => [check.id, check.status]));
    assert.equal(result.ok, true);
    assert.equal(byId.directoryExists, CHECK.PASS);
    assert.equal(byId.directoryWritable, CHECK.PASS);
    assert.equal(byId.backupConfig, CHECK.PASS);
    db.close();
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('production startup refuses a malformed backup keyring while development only reports it', () => {
  const dir = scratch();
  try {
    const path = join(dir, 'keyring.db');
    const db = openHardened(path);
    db.exec('CREATE TABLE t (v TEXT)');
    const dev = validateStartupSecurity({ dbPath: path, env: { NODE_ENV: 'test', BACKUP_ENCRYPTION_KEY: 'not-a-key' }, log: { warn: () => {} } });
    assert.equal(dev.ok, false);
    assert.equal(dev.checks.find((check) => check.id === 'backupConfig').status, CHECK.FAIL);
    assert.throws(
      () => validateStartupSecurity({ dbPath: path, env: { NODE_ENV: 'production', BACKUP_ENCRYPTION_KEY: 'not-a-key' }, log: { warn: () => {} } }),
      (error) => error.code === 'database_startup_insecure',
    );
    const ok = validateStartupSecurity({ dbPath: path, env: { NODE_ENV: 'production', BACKUP_ENCRYPTION_KEY: randomBytes(32).toString('base64') }, log: { warn: () => {} } });
    assert.equal(ok.ok, true);
    db.close();
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('production startup fails on a missing directory and development only reports it', () => {
  const dir = scratch();
  try {
    const blocker = join(dir, 'file.txt');
    writeFileSync(blocker, 'not a directory', 'utf8');
    const path = join(blocker, 'nested', 'db.sqlite');
    const dev = validateStartupSecurity({ dbPath: path, env: { NODE_ENV: 'test' }, log: { warn: () => {} } });
    assert.equal(dev.ok, false);
    assert.equal(dev.checks.find((check) => check.id === 'directoryExists').status, CHECK.FAIL);
    assert.throws(
      () => validateStartupSecurity({ dbPath: path, env: { NODE_ENV: 'production' }, log: { warn: () => {} } }),
      (error) => error.code === 'database_startup_insecure',
    );
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('the staging directory is created private and is never shared', () => {
  const first = createPrivateStagingDir('sf-test-staging-');
  try {
    assert.equal(existsSync(first), true);
    if (POSIX) assert.equal(statSync(first).mode & 0o777, 0o700);
    const second = createPrivateStagingDir('sf-test-staging-');
    try {
      assert.notEqual(first, second);
      if (POSIX) assert.equal(statSync(second).mode & 0o777, 0o700);
    } finally { rmSync(second, { recursive: true, force: true }); }
  } finally { rmSync(first, { recursive: true, force: true }); }
});

test('a clean close checkpoints a large WAL and tolerates a repeated close', () => {
  const dir = scratch();
  try {
    const path = join(dir, 'large-wal.db');
    const db = openHardened(path);
    db.exec('CREATE TABLE t (v TEXT)');
    db.exec('BEGIN IMMEDIATE');
    for (let index = 0; index < 2000; index += 1) db.prepare('INSERT INTO t (v) VALUES (?)').run(`payload-${index}-${'x'.repeat(200)}`);
    db.exec('COMMIT');
    const walBefore = existsSync(`${path}-wal`) ? statSync(`${path}-wal`).size : 0;
    assert.ok(walBefore > 0, 'the WAL has content before the checkpoint');
    const first = checkpointAndClose(db);
    assert.equal(first.checkpoint, 'ok');
    assert.equal(first.closed, true);
    assert.ok(!existsSync(`${path}-wal`) || statSync(`${path}-wal`).size === 0, 'the WAL is truncated');
    const second = checkpointAndClose(db);
    assert.equal(second.closed, false, 'a second close is reported, not thrown');
    const reopened = new DatabaseSync(path, { readOnly: true });
    try {
      assert.equal(reopened.prepare('SELECT COUNT(*) AS c FROM t').get().c, 2000);
    } finally { reopened.close(); }
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('a clean close checkpoints the WAL and keeps the data', () => {
  const dir = scratch();
  try {
    const path = join(dir, 'close.db');
    const db = openHardened(path);
    db.exec('CREATE TABLE t (v TEXT)');
    for (let index = 0; index < 100; index += 1) db.prepare('INSERT INTO t (v) VALUES (?)').run(`row-${index}`);
    checkpointAndClose(db);
    const wal = `${path}-wal`;
    assert.ok(!existsSync(wal) || statSync(wal).size === 0, 'the WAL is truncated on close');
    const reopened = new DatabaseSync(path, { readOnly: true });
    try {
      assert.equal(reopened.prepare('SELECT COUNT(*) AS c FROM t').get().c, 100);
      assert.equal(Object.values(reopened.prepare('PRAGMA integrity_check').get())[0], 'ok');
    } finally { reopened.close(); }
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('Phase 2.1 backups and restores still work against a hardened database', async () => {
  const dir = scratch();
  try {
    const source = join(dir, 'app.db');
    const db = openHardened(source);
    db.exec(`CREATE TABLE organizations (id TEXT PRIMARY KEY, name TEXT NOT NULL);
             CREATE TABLE users (id TEXT PRIMARY KEY, org_id TEXT NOT NULL REFERENCES organizations(id), email TEXT NOT NULL);
             PRAGMA user_version = 9;`);
    db.prepare('INSERT INTO organizations VALUES (?, ?)').run('org_a', 'Alpha');
    db.prepare('INSERT INTO users VALUES (?, ?, ?)').run('usr_a', 'org_a', 'a@example.test');
    checkpointAndClose(db);

    const keys = createKeyring({ keys: { v1: randomBytes(32).toString('base64') }, activeId: 'v1' });
    const backup = await createBackup({ source, outDir: join(dir, 'backups'), label: 'hardened', keep: 2, keyring: keys, audit: false });
    const verified = await verifyBackup({ path: backup.path, keyring: keys, audit: false });
    assert.equal(verified.ok, true);
    assert.equal(verified.schemaVersion, 9);

    const target = join(dir, 'restored.db');
    await restoreBackup({ backup: backup.path, target, keyring: keys, audit: false });
    const restored = new DatabaseSync(target, { readOnly: true });
    try {
      assert.equal(restored.prepare('SELECT COUNT(*) AS c FROM users').get().c, 1);
      assert.equal(Object.values(restored.prepare('PRAGMA integrity_check').get())[0], 'ok');
    } finally { restored.close(); }

    // Documented consequence: the restored live database is plaintext even though
    // the artifact was encrypted.
    assert.equal(readFileSync(target).subarray(0, 15).toString('latin1'), 'SQLite format 3');
  } finally { rmSync(dir, { recursive: true, force: true }); }
});
