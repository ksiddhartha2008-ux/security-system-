import test from 'node:test';
import assert from 'node:assert/strict';
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { hostname, tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {
  DEFAULT_MIGRATIONS_DIR, MigrationError, applyMigrations, createCliBackupRunner, discoverMigrations,
  migrationStatus, planMigrations, readUserVersion, validateSchema,
} from '../src/services/database/migrations.js';
import { applyConnectionPragmas } from '../src/services/database/hardening.js';

const scratch = () => mkdtempSync(join(tmpdir(), 'sf-migrations-'));
const quiet = { log: () => {}, warn: () => {} };

// Every handle is tracked so cleanup can close it before removing the directory,
// even when an assertion throws before the test closes it itself.
const openHandles = new Set();

function openDb(path) {
  const db = new DatabaseSync(path);
  applyConnectionPragmas(db);
  openHandles.add(db);
  return db;
}

function closeAll() {
  for (const handle of openHandles) { try { handle.close(); } catch { /* already closed */ } }
  openHandles.clear();
}

function writeMigrations(dir, files) {
  mkdirSync(dir, { recursive: true });
  for (const [name, sql] of Object.entries(files)) writeFileSync(join(dir, name), sql, 'utf8');
  return dir;
}

const fakeBackup = (calls = []) => (input) => {
  calls.push(input);
  return { path: join(tmpdir(), `fake-${calls.length}.sfbk`), sha256: 'a'.repeat(64), keyId: 'test' };
};

/**
 * Close every handle and remove the directory. Windows keeps a file locked for a
 * moment after close, and a cleanup error must never hide the assertion that failed,
 * so this retries and then reports instead of throwing.
 */
function cleanup(dir) {
  closeAll();
  for (let attempt = 0; attempt < 20; attempt += 1) {
    try {
      rmSync(dir, { recursive: true, force: true });
      return;
    } catch {
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 50);
    }
  }
  console.error('[test] could not remove ' + dir);
}

function run(db, path, dir, extra = {}) {
  return applyMigrations({ db, dbPath: path, dir, env: { NODE_ENV: 'test' }, log: quiet, createBackup: fakeBackup(), ...extra });
}

/** Minimal migration sets used by the edge-case tests: no application schema to check. */
const loose = (db, path, dir, extra = {}) => run(db, path, dir, { requiredTables: [], requiredColumns: {}, requiredIndexes: [], requiredTriggers: [], ...extra });

test('a fresh database applies every migration and records its history', () => {
  const dir = scratch();
  try {
    const path = join(dir, 'fresh.db');
    const db = openDb(path);
    const result = run(db, path, DEFAULT_MIGRATIONS_DIR);
    assert.equal(result.from, 0);
    assert.equal(result.to, 9);
    assert.equal(result.applied.length, 9);
    assert.equal(readUserVersion(db), 9);
    const rows = db.prepare('SELECT version, name, checksum FROM schema_migrations ORDER BY version').all();
    assert.equal(rows.length, 9);
    assert.equal(rows[0].name, 'init');
    assert.equal(rows[8].name, 'password_reset');
    assert.equal(rows.every((row) => row.checksum.length === 64), true);
    const validation = validateSchema(db, 9, { deep: true });
    assert.equal(validation.integrity, 'ok');
    assert.equal(existsSync(join(dir, 'migrate.lock')), false, 'the lock is released');
    db.close();
  } finally {
    cleanup(dir);
  }
});

test('a second run applies nothing and does not duplicate history', () => {
  const dir = scratch();
  try {
    const path = join(dir, 'twice.db');
    const db = openDb(path);
    run(db, path, DEFAULT_MIGRATIONS_DIR);
    const second = run(db, path, DEFAULT_MIGRATIONS_DIR);
    assert.deepEqual(second.applied, []);
    assert.equal(second.from, 9);
    assert.equal(second.to, 9);
    assert.equal(db.prepare('SELECT COUNT(*) AS c FROM schema_migrations').get().c, 9);
    db.close();
  } finally {
    cleanup(dir);
  }
});

test('malformed migration directories are rejected before anything runs', () => {
  const dir = scratch();
  try {
    const duplicate = writeMigrations(join(dir, 'dup'), {
      '001_one.sql': 'CREATE TABLE a (id INTEGER);',
      '002_two.sql': 'CREATE TABLE b (id INTEGER);',
      '002_again.sql': 'CREATE TABLE c (id INTEGER);',
    });
    assert.throws(() => discoverMigrations({ dir: duplicate }), (error) => error.code === 'migration_duplicate_version');

    const gap = writeMigrations(join(dir, 'gap'), {
      '001_one.sql': 'CREATE TABLE a (id INTEGER);',
      '003_three.sql': 'CREATE TABLE c (id INTEGER);',
    });
    assert.throws(() => discoverMigrations({ dir: gap }), (error) => error.code === 'migration_sequence_gap');

    const badName = writeMigrations(join(dir, 'name'), { '001_bad-name.SQL': 'CREATE TABLE a (id INTEGER);' });
    assert.throws(() => discoverMigrations({ dir: badName }), (error) => error.code === 'migration_directory_empty');
    writeMigrations(join(dir, 'name2'), { '001_bad-name.sql': 'CREATE TABLE a (id INTEGER);' });
    assert.throws(() => discoverMigrations({ dir: join(dir, 'name2') }), (error) => error.code === 'migration_name_invalid');

    const empty = mkdtempSync(join(dir, 'empty-'));
    assert.throws(() => discoverMigrations({ dir: empty }), (error) => error.code === 'migration_directory_empty');
    assert.throws(() => discoverMigrations({ dir: join(dir, 'nope') }), (error) => error.code === 'migration_directory_missing');
  } finally {
    cleanup(dir);
  }
});

test('a database from a newer build is refused instead of half used', () => {
  const dir = scratch();
  try {
    const path = join(dir, 'future.db');
    const db = openDb(path);
    db.exec('PRAGMA user_version = 99');
    assert.throws(() => run(db, path, DEFAULT_MIGRATIONS_DIR), (error) => error.code === 'schema_version_unknown');
    assert.equal(readUserVersion(db), 99, 'nothing is changed');
    db.close();
  } finally {
    cleanup(dir);
  }
});

test('a failing migration rolls its own statements back and keeps the previous version', () => {
  const dir = scratch();
  try {
    const migrations = writeMigrations(join(dir, 'm'), {
      '001_one.sql': 'CREATE TABLE a (id INTEGER PRIMARY KEY);',
      '002_two.sql': 'ALTER TABLE a ADD COLUMN x TEXT; ALTER TABLE a ADD COLUMN x TEXT;',
    });
    const path = join(dir, 'fail.db');
    const db = openDb(path);
    assert.throws(() => loose(db, path, migrations), (error) => error.code === 'migration_failed' && error.version === 2);
    assert.equal(readUserVersion(db), 1);
    const columns = db.prepare('PRAGMA table_info(a)').all().map((column) => column.name);
    assert.deepEqual(columns, ['id'], 'the first ALTER of the failed migration is rolled back too');
    assert.equal(db.prepare('SELECT COUNT(*) AS c FROM schema_migrations').get().c, 1);
    assert.equal(existsSync(join(dir, 'migrate.lock')), false);
    db.close();
  } finally {
    cleanup(dir);
  }
});

test('an edited applied migration is detected by its checksum', () => {
  const dir = scratch();
  try {
    const migrations = writeMigrations(join(dir, 'm'), { '001_one.sql': 'CREATE TABLE a (id INTEGER);' });
    const path = join(dir, 'drift.db');
    const db = openDb(path);
    loose(db, path, migrations);
    writeFileSync(join(migrations, '001_one.sql'), 'CREATE TABLE a (id INTEGER); -- edited after applying', 'utf8');
    assert.throws(() => loose(db, path, migrations), (error) => error.code === 'migration_checksum_mismatch');
    db.close();
  } finally {
    cleanup(dir);
  }
});

test('a migration file removed after it was applied is reported, not skipped', () => {
  const dir = scratch();
  try {
    const migrations = writeMigrations(join(dir, 'm'), {
      '001_one.sql': 'CREATE TABLE a (id INTEGER);',
      '002_two.sql': 'CREATE TABLE b (id INTEGER);',
    });
    const path = join(dir, 'missing.db');
    const db = openDb(path);
    loose(db, path, migrations);
    rmSync(join(migrations, '002_two.sql'));
    assert.throws(() => loose(db, path, migrations), (error) => error.code === 'migration_file_missing' && error.version === 2);
    db.close();
  } finally {
    cleanup(dir);
  }
});

test('a database migrated before this runner adopts its history once', () => {
  const dir = scratch();
  try {
    const migrations = writeMigrations(join(dir, 'm'), { '001_one.sql': 'CREATE TABLE a (id INTEGER);' });
    const path = join(dir, 'legacy.db');
    const db = openDb(path);
    db.exec('CREATE TABLE a (id INTEGER); PRAGMA user_version = 1');
    const first = loose(db, path, migrations);
    assert.equal(first.adopted, 1);
    assert.equal(db.prepare('SELECT COUNT(*) AS c FROM schema_migrations').get().c, 1);
    const second = loose(db, path, migrations);
    assert.equal(second.adopted, 0, 'adoption happens once');
    db.close();
  } finally {
    cleanup(dir);
  }
});

test('the lock stops a second migration and reclaims only a dead owner', () => {
  const dir = scratch();
  try {
    const migrations = writeMigrations(join(dir, 'm'), { '001_one.sql': 'CREATE TABLE a (id INTEGER);' });
    const path = join(dir, 'locked.db');
    const db = openDb(path);
    const lock = join(dir, 'migrate.lock');
    writeFileSync(lock, JSON.stringify({ pid: process.pid, host: hostname(), at: new Date().toISOString() }), 'utf8');
    assert.throws(() => loose(db, path, migrations), (error) => error.code === 'migration_in_progress');
    assert.equal(readUserVersion(db), 0);

    // A lock from another host can never be proven dead here, so it is never reclaimed.
    writeFileSync(lock, JSON.stringify({ pid: 424242, host: 'another-host', at: new Date(Date.now() - 6 * 60 * 60 * 1000).toISOString() }), 'utf8');
    assert.throws(() => loose(db, path, migrations), (error) => error.code === 'migration_lock_foreign_host');

    // The same host with a dead pid is reclaimed.
    writeFileSync(lock, JSON.stringify({ pid: 999999, host: hostname(), at: new Date().toISOString() }), 'utf8');
    const applied = loose(db, path, migrations);
    assert.equal(applied.to, 1);
    assert.equal(existsSync(lock), false);
    db.close();
  } finally {
    cleanup(dir);
  }
});

test('an upgrade of a database with data takes a backup first and refuses to continue without one', () => {
  const dir = scratch();
  try {
    const migrations = writeMigrations(join(dir, 'm'), {
      '001_one.sql': 'CREATE TABLE orgs (id TEXT PRIMARY KEY, name TEXT);',
    });
    const path = join(dir, 'backed.db');
    const db = openDb(path);
    loose(db, path, migrations);
    db.prepare('INSERT INTO orgs VALUES (?, ?)').run('org_a', 'Alpha');
    // The next release ships migration 2; upgrading a database that now holds data
    // must take a verified backup first.
    writeFileSync(join(migrations, '002_two.sql'), 'CREATE TABLE notes (id TEXT PRIMARY KEY, body TEXT);', 'utf8');

    const calls = [];
    const result = loose(db, path, migrations, { createBackup: fakeBackup(calls) });
    assert.equal(calls.length, 1, 'one backup before the upgrade');
    assert.equal(calls[0].label, 'pre-migration');
    assert.ok(result.backup?.path);
    assert.equal(result.to, 2);
    assert.equal(db.prepare('SELECT COUNT(*) AS c FROM orgs').get().c, 1);

    // A failing backup aborts the upgrade and leaves the schema where it was.
    const migrations3 = writeMigrations(join(dir, 'm3'), {
      '001_one.sql': 'CREATE TABLE orgs (id TEXT PRIMARY KEY, name TEXT);',
      '002_two.sql': 'CREATE TABLE notes (id TEXT PRIMARY KEY, body TEXT);',
      '003_three.sql': 'CREATE TABLE more (id TEXT PRIMARY KEY);',
    });
    assert.throws(
      () => loose(db, path, migrations3, { createBackup: () => { throw new MigrationError('migration_backup_failed', 'no key'); } }),
      (error) => error.code === 'migration_backup_failed',
    );
    assert.equal(readUserVersion(db), 2);
    const tables = db.prepare("SELECT name FROM sqlite_master WHERE type='table'").all().map((row) => row.name);
    assert.equal(tables.includes('more'), false);
    db.close();
  } finally {
    cleanup(dir);
  }
});

test('the development skip switch is ignored in production', () => {
  const dir = scratch();
  try {
    const migrations = writeMigrations(join(dir, 'm'), {
      '001_one.sql': 'CREATE TABLE a (id INTEGER);',
    });
    const path = join(dir, 'skip.db');
    const db = openDb(path);
    loose(db, path, migrations);
    writeFileSync(join(migrations, '002_two.sql'), 'CREATE TABLE b (id INTEGER);', 'utf8');

    const calls = [];
    const dev = loose(db, path, migrations, { env: { NODE_ENV: 'test', SF_MIGRATION_BACKUP: 'off' }, createBackup: fakeBackup(calls) });
    assert.equal(calls.length, 0, 'development may skip with the switch');
    assert.equal(dev.to, 2);

    // A third migration is pending now; production must not skip its backup.
    writeFileSync(join(migrations, '003_three.sql'), 'CREATE TABLE c (id INTEGER);', 'utf8');
    assert.throws(
      () => loose(db, path, migrations, { env: { NODE_ENV: 'production', SF_MIGRATION_BACKUP: 'off' }, createBackup: () => { throw new MigrationError('migration_backup_failed', 'refused'); } }),
      (error) => error.code === 'migration_backup_failed',
      'production still requires the backup',
    );
    db.close();
  } finally {
    cleanup(dir);
  }
});

test('every prior schema version upgrades cleanly to the current one', () => {
  const dir = scratch();
  try {
    const all = readdirSync(DEFAULT_MIGRATIONS_DIR).filter((name) => name.endsWith('.sql')).sort();
    for (let version = 0; version <= all.length - 1; version += 1) {
      const partial = join(dir, `v${version}`);
      mkdirSync(partial, { recursive: true });
      for (const name of all.slice(0, version)) copyFileSync(join(DEFAULT_MIGRATIONS_DIR, name), join(partial, name));
      const path = join(dir, `from-${version}.db`);
      const db = openDb(path);
      if (version > 0) {
        loose(db, path, partial);
        const stamp = new Date().toISOString();
        db.prepare("INSERT INTO organizations (id, name, slug, plan, settings, created_at, updated_at) VALUES ('org_up', 'Upgrade', 'upgrade', 'team', '{}', ?, ?)").run(stamp, stamp);
        db.prepare("INSERT INTO users (id, org_id, email, name, password_hash, role, status, created_at, updated_at) VALUES ('usr_up', 'org_up', 'up@example.test', 'Up', 'scrypt$x$y', 'viewer', 'active', ?, ?)").run(stamp, stamp);
      }
      const result = run(db, path, DEFAULT_MIGRATIONS_DIR);
      assert.equal(result.to, 9, `from version ${version}`);
      assert.equal(readUserVersion(db), 9);
      if (version > 0) {
        assert.equal(db.prepare("SELECT COUNT(*) AS c FROM users WHERE org_id = 'org_up'").get().c, 1, `data survives from version ${version}`);
      }
      assert.equal(db.prepare('PRAGMA foreign_key_check').all().length, 0, `foreign keys hold from version ${version}`);
      db.close();
    }
  } finally {
    cleanup(dir);
  }
});

test('an upgrade preserves records, tenant ownership and the audit trail', () => {
  const dir = scratch();
  try {
    const path = join(dir, 'upgrade.db');
    const db = openDb(path);
    run(db, path, DEFAULT_MIGRATIONS_DIR);
    const stamp = new Date().toISOString();
    db.prepare("INSERT INTO organizations (id, name, slug, plan, settings, created_at, updated_at) VALUES ('org_a', 'Alpha', 'alpha', 'team', '{}', ?, ?)").run(stamp, stamp);
    db.prepare("INSERT INTO organizations (id, name, slug, plan, settings, created_at, updated_at) VALUES ('org_b', 'Beta', 'beta', 'team', '{}', ?, ?)").run(stamp, stamp);
    for (const [id, org] of [['usr_1', 'org_a'], ['usr_2', 'org_a'], ['usr_3', 'org_b']]) {
      db.prepare("INSERT INTO users (id, org_id, email, name, password_hash, role, status, created_at, updated_at) VALUES (?, ?, ?, ?, 'scrypt$x$y', 'viewer', 'active', ?, ?)")
        .run(id, org, `${id}@example.test`, id, stamp, stamp);
    }
    db.prepare("INSERT INTO incidents (id, org_id, ref, title, severity, status, detected_at, created_at, updated_at) VALUES ('inc_a', 'org_a', 'INC-A-1', 'A', 'high', 'open', ?, ?, ?)").run(stamp, stamp, stamp);
    db.prepare("INSERT INTO incidents (id, org_id, ref, title, severity, status, detected_at, created_at, updated_at) VALUES ('inc_b', 'org_b', 'INC-B-1', 'B', 'low', 'open', ?, ?, ?)").run(stamp, stamp, stamp);
    db.prepare("INSERT INTO audit_logs (id, org_id, actor_id, actor_email, action, resource_type, resource_id, ip, metadata, created_at, prev_hash, hash, result, request_id) VALUES ('aud_1', 'org_a', 'usr_1', 'usr_1@example.test', 'test.event', 'incident', 'inc_a', NULL, '{}', ?, '', 'hash1', 'success', NULL)").run(stamp);

    // A copied migration set plus one additive version, so the upgrade path is real.
    const dir2 = join(dir, 'next');
    mkdirSync(dir2, { recursive: true });
    for (const name of readdirSync(DEFAULT_MIGRATIONS_DIR).filter((item) => item.endsWith('.sql'))) {
      copyFileSync(join(DEFAULT_MIGRATIONS_DIR, name), join(dir2, name));
    }
    writeFileSync(join(dir2, '010_upgrade_probe.sql'), 'ALTER TABLE incidents ADD COLUMN probe_note TEXT;\n', 'utf8');

    const calls = [];
    const result = run(db, path, dir2, { createBackup: fakeBackup(calls) });
    assert.equal(result.from, 9);
    assert.equal(result.to, 10);
    assert.equal(calls.length, 1);
    assert.equal(readUserVersion(db), 10);
    assert.equal(db.prepare('SELECT COUNT(*) AS c FROM users').get().c, 3);
    assert.equal(db.prepare("SELECT COUNT(*) AS c FROM users WHERE org_id = 'org_a'").get().c, 2);
    assert.equal(db.prepare("SELECT COUNT(*) AS c FROM users WHERE org_id = 'org_b'").get().c, 1);
    assert.equal(db.prepare('SELECT COUNT(*) AS c FROM incidents').get().c, 2);
    assert.equal(db.prepare('SELECT COUNT(*) AS c FROM audit_logs').get().c, 1);
    assert.equal(db.prepare("SELECT COUNT(*) AS c FROM audit_logs WHERE org_id = 'org_b'").get().c, 0, 'tenant isolation holds');
    assert.equal(db.prepare('PRAGMA foreign_key_check').all().length, 0);
    assert.equal(Object.values(db.prepare('PRAGMA quick_check').get())[0], 'ok');
    db.close();
  } finally {
    cleanup(dir);
  }
});

test('a migration that leaves the schema invalid fails validation', () => {
  const dir = scratch();
  try {
    // Creates a table but not the required core schema.
    const migrations = writeMigrations(join(dir, 'm'), { '001_one.sql': 'CREATE TABLE only_this (id INTEGER);' });
    const path = join(dir, 'invalid.db');
    const db = openDb(path);
    assert.throws(() => run(db, path, migrations), (error) => error.code === 'schema_invalid');
    db.close();
  } finally {
    cleanup(dir);
  }
});

test('the status helper reports the current version and pending files', () => {
  const dir = scratch();
  try {
    const migrations = writeMigrations(join(dir, 'm'), {
      '001_one.sql': 'CREATE TABLE a (id INTEGER);',
      '002_two.sql': 'CREATE TABLE b (id INTEGER);',
    });
    const path = join(dir, 'status.db');
    const db = openDb(path);
    assert.deepEqual(migrationStatus(db, { dir: migrations }), { current: 0, latest: 2, pending: [1, 2] });
    loose(db, path, migrations);
    assert.deepEqual(migrationStatus(db, { dir: migrations }), { current: 2, latest: 2, pending: [] });
    db.close();
  } finally {
    cleanup(dir);
  }
});

test('planMigrations refuses to invent an order', () => {
  const migrations = discoverMigrations();
  assert.deepEqual(planMigrations(migrations, 0).map((m) => m.version), [1, 2, 3, 4, 5, 6, 7, 8, 9]);
  assert.deepEqual(planMigrations(migrations, 8).map((m) => m.version), [9]);
  assert.deepEqual(planMigrations(migrations, 9), []);
  assert.throws(() => planMigrations(migrations, 10), (error) => error.code === 'schema_version_unknown');
  assert.equal(readFileSync(join(DEFAULT_MIGRATIONS_DIR, '001_init.sql'), 'utf8').includes('CREATE TABLE IF NOT EXISTS users'), true);
});

test('legacy adoption records provenance and a baseline timestamp', () => {
  const dir = scratch();
  try {
    const migrations = writeMigrations(join(dir, 'm'), {
      '001_one.sql': 'CREATE TABLE a (id INTEGER);',
      '002_two.sql': 'CREATE TABLE b (id INTEGER);',
    });
    const path = join(dir, 'provenance.db');
    const db = openDb(path);
    db.exec('CREATE TABLE a (id INTEGER); CREATE TABLE b (id INTEGER); PRAGMA user_version = 2');
    const result = loose(db, path, migrations);
    assert.equal(result.adopted, 2);
    const rows = db.prepare('SELECT version, origin, applied_at, duration_ms FROM schema_migrations ORDER BY version').all();
    assert.deepEqual(rows.map((row) => row.origin), ['adopted-legacy', 'adopted-legacy']);
    assert.equal(rows.every((row) => Number.isNaN(Date.parse(row.applied_at)) === false), true, 'the adoption time is recorded');
    assert.equal(rows.every((row) => row.duration_ms === 0), true);

    // A migration applied after adoption is marked as applied, not adopted.
    writeFileSync(join(migrations, '003_three.sql'), 'CREATE TABLE c (id INTEGER);', 'utf8');
    loose(db, path, migrations);
    assert.equal(db.prepare("SELECT origin FROM schema_migrations WHERE version = 3").get().origin, 'applied');
  } finally {
    cleanup(dir);
  }
});

test('the destructive session cleanup in migration 003 behaves as documented', () => {
  const dir = scratch();
  try {
    const migrations = join(dir, 'm');
    mkdirSync(migrations, { recursive: true });
    const names = readdirSync(DEFAULT_MIGRATIONS_DIR).filter((name) => name.endsWith('.sql')).sort();
    for (const name of names.slice(0, 2)) copyFileSync(join(DEFAULT_MIGRATIONS_DIR, name), join(migrations, name));
    const path = join(dir, 'sessions.db');
    const db = openDb(path);
    loose(db, path, migrations);
    const stamp = new Date().toISOString();
    db.prepare("INSERT INTO organizations (id, name, slug, plan, settings, created_at, updated_at) VALUES ('org_s', 'Sessions', 'sessions', 'team', '{}', ?, ?)").run(stamp, stamp);
    db.prepare("INSERT INTO users (id, org_id, email, name, password_hash, role, status, created_at, updated_at) VALUES ('usr_s', 'org_s', 's@example.test', 'S', 'scrypt$x$y', 'admin', 'active', ?, ?)").run(stamp, stamp);
    db.prepare("INSERT INTO sessions (id, user_id, org_id, expires_at, ip, user_agent, created_at) VALUES ('sess_old', 'usr_s', 'org_s', ?, NULL, NULL, ?)")
      .run(new Date(Date.now() + 86_400_000).toISOString(), stamp);
    assert.equal(db.prepare('SELECT COUNT(*) AS c FROM sessions').get().c, 1);

    // The full upgrade includes migration 003, which invalidates sessions.
    for (const name of names) copyFileSync(join(DEFAULT_MIGRATIONS_DIR, name), join(migrations, name));
    const result = loose(db, path, migrations);
    assert.equal(result.to, 9);
    assert.equal(db.prepare('SELECT COUNT(*) AS c FROM sessions').get().c, 0, 'migration 003 clears sessions');
    assert.equal(db.prepare('SELECT COUNT(*) AS c FROM users').get().c, 1, 'users are untouched');
    assert.equal(db.prepare('SELECT COUNT(*) AS c FROM organizations').get().c, 1);
  } finally {
    cleanup(dir);
  }
});

test('history that disagrees with the recorded version is refused', () => {
  const dir = scratch();
  try {
    const migrations = writeMigrations(join(dir, 'm'), {
      '001_one.sql': 'CREATE TABLE a (id INTEGER);',
      '002_two.sql': 'CREATE TABLE b (id INTEGER);',
    });
    const path = join(dir, 'history.db');
    const db = openDb(path);
    loose(db, path, migrations);
    db.prepare('DELETE FROM schema_migrations WHERE version = 1').run();
    assert.throws(() => loose(db, path, migrations), (error) => error.code === 'migration_history_mismatch');
  } finally {
    cleanup(dir);
  }
});

test('a missing required index fails validation and blocks startup', () => {
  const dir = scratch();
  try {
    const path = join(dir, 'index.db');
    const db = openDb(path);
    run(db, path, DEFAULT_MIGRATIONS_DIR);
    db.exec('DROP INDEX idx_users_org');
    assert.throws(
      () => run(db, path, DEFAULT_MIGRATIONS_DIR),
      (error) => error.code === 'schema_invalid' && error.stage === 'indexes',
    );
  } finally {
    cleanup(dir);
  }
});

test('a fresh database takes no backup, and the real backup runner fails closed without a key', () => {
  const dir = scratch();
  try {
    const migrations = writeMigrations(join(dir, 'm'), { '001_one.sql': 'CREATE TABLE a (id INTEGER);' });
    const path = join(dir, 'fresh.db');
    const db = openDb(path);
    const calls = [];
    loose(db, path, migrations, { createBackup: fakeBackup(calls) });
    assert.equal(calls.length, 0, 'a fresh database has nothing to lose');

    // The real runner invokes the Phase 2.1 CLI. With no key configured it must fail
    // rather than write an unencrypted snapshot.
    assert.throws(
      () => createCliBackupRunner()({ dbPath: path, label: 'pre-migration', env: { NODE_ENV: 'test', BACKUP_DIR: join(dir, 'backups') } }),
      (error) => error.code === 'migration_backup_failed' || error.code === 'migration_backup_unverified',
    );
  } finally {
    cleanup(dir);
  }
});
