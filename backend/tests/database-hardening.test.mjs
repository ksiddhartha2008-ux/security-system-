import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, chmodSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { randomBytes } from 'node:crypto';
import {
  CONNECTION_PRAGMAS, DatabaseSecurityError, applyConnectionPragmas, auditDatabaseSecurity,
  checkpointAndClose, encryptionSupport, enforceDatabasePermissions, ensureDataDirectory,
  readConnectionPragmas, secureDatabaseFiles,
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

test('temporary storage is in memory, so no temp file is created for a big sort', () => {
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

test('the status report states that this SQLite build cannot encrypt the file', () => {
  const dir = scratch();
  try {
    const path = join(dir, 'report.db');
    const db = openHardened(path);
    const support = encryptionSupport(db);
    assert.equal(support.supported, false, 'node:sqlite has no cipher codec');
    assert.equal(support.cipherVersion, null);

    const report = auditDatabaseSecurity({ db, dbPath: path });
    assert.equal(report.ok, true);
    assert.equal(report.encryption.supported, false);
    assert.match(report.encryption.statement, /plaintext/);
    assert.equal(report.database.journalMode, 'wal');
    assert.equal(report.applicationPragmas.secure_delete, 'ON');
    assert.deepEqual(report.findings, ['database_encryption_unavailable']);
    assert.equal(report.hostVolume.status, 'UNVERIFIED');
    db.close();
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
