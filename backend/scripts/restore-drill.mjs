/**
 * Restore drill for Phase 2.1.
 *
 * Creates a throwaway database with representative records, backs it up with a
 * throwaway key, verifies the artifact, restores it into a second location, then
 * checks integrity, schema version, record counts and tenant isolation. It never
 * touches the application database or the real backup directory.
 *
 * Run: node backend/scripts/restore-drill.mjs
 */
import { randomBytes, randomUUID } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { createKeyring } from '../src/services/backup/keys.js';
import { createBackup, restoreBackup, verifyBackup } from '../src/services/backup/service.js';

const dir = mkdtempSync(join(tmpdir(), 'sf-drill-'));
const source = join(dir, 'drill-source.db');
const outDir = join(dir, 'backups');
const restored = join(dir, 'restored.db');

const checks = [];
const check = (ok, label, detail = '') => {
  checks.push({ ok, label, detail });
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${label}${detail ? ` (${detail})` : ''}`);
};

/** Minimal schema, shaped like the application tables the drill cares about. */
function createDatabase(path) {
  const db = new DatabaseSync(path);
  try {
    db.exec(`
      PRAGMA journal_mode = WAL;
      CREATE TABLE organizations (id TEXT PRIMARY KEY, name TEXT NOT NULL, created_at TEXT NOT NULL);
      CREATE TABLE users (id TEXT PRIMARY KEY, org_id TEXT NOT NULL REFERENCES organizations(id), email TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL, role TEXT NOT NULL, created_at TEXT NOT NULL);
      CREATE TABLE incidents (id TEXT PRIMARY KEY, org_id TEXT NOT NULL REFERENCES organizations(id), title TEXT NOT NULL, severity TEXT NOT NULL, created_at TEXT NOT NULL);
      CREATE TABLE audit_logs (id TEXT PRIMARY KEY, org_id TEXT NOT NULL, action TEXT NOT NULL, created_at TEXT NOT NULL);
      CREATE INDEX idx_users_org ON users(org_id);
      PRAGMA user_version = 9;
    `);
    const ts = new Date().toISOString();
    const orgs = [['org_alpha', 'Alpha Security'], ['org_beta', 'Beta Labs']];
    for (const [id, name] of orgs) db.prepare('INSERT INTO organizations VALUES (?, ?, ?)').run(id, name, ts);
    for (let index = 0; index < 40; index += 1) {
      const org = index % 2 === 0 ? 'org_alpha' : 'org_beta';
      db.prepare('INSERT INTO users VALUES (?, ?, ?, ?, ?, ?)')
        .run(`usr_${index}`, org, `user${index}@example.test`, `scrypt$salt$${'a'.repeat(64)}`, index === 0 ? 'admin' : 'viewer', ts);
      db.prepare('INSERT INTO incidents VALUES (?, ?, ?, ?, ?)')
        .run(`inc_${index}`, org, `Drill incident ${index}`, index % 3 === 0 ? 'critical' : 'low', ts);
      db.prepare('INSERT INTO audit_logs VALUES (?, ?, ?, ?)')
        .run(`aud_${index}`, org, 'drill.event', ts);
    }
  } finally {
    db.close();
  }
}

function counts(path) {
  const db = new DatabaseSync(path, { readOnly: true });
  try {
    return {
      organizations: db.prepare('SELECT COUNT(*) AS c FROM organizations').get().c,
      users: db.prepare('SELECT COUNT(*) AS c FROM users').get().c,
      incidents: db.prepare('SELECT COUNT(*) AS c FROM incidents').get().c,
      audit: db.prepare('SELECT COUNT(*) AS c FROM audit_logs').get().c,
      alphaUsers: db.prepare("SELECT COUNT(*) AS c FROM users WHERE org_id = 'org_alpha'").get().c,
      betaUsers: db.prepare("SELECT COUNT(*) AS c FROM users WHERE org_id = 'org_beta'").get().c,
      schema: db.prepare('PRAGMA user_version').get().user_version,
      integrity: Object.values(db.prepare('PRAGMA integrity_check').get())[0],
    };
  } finally {
    db.close();
  }
}

const keyring = createKeyring({ keys: { drill: randomBytes(32).toString('base64') }, activeId: 'drill' });
const audit = async () => {}; // The drill has its own reporting and no application database.

try {
  createDatabase(source);
  const before = counts(source);
  check(before.users === 40 && before.incidents === 40, 'source database has 40 users and 40 incidents', JSON.stringify(before));
  check(before.alphaUsers === 20 && before.betaUsers === 20, 'source keeps tenant split');

  const backup = await createBackup({ source, outDir, label: 'drill', keep: 3, keyring, audit });
  check(backup.size > 0, 'encrypted artifact written', `${backup.size} bytes`);
  check(backup.keyId === 'drill', 'artifact records its key id');

  const verified = await verifyBackup({ path: backup.path, keyring, audit });
  check(verified.ok === true, 'artifact verifies with the correct key', verified.reason ?? '');
  check(verified.schemaVersion === before.schema, 'verified schema version matches', String(verified.schemaVersion));

  const wrongKeyring = createKeyring({ keys: { drill: randomBytes(32).toString('base64') }, activeId: 'drill' });
  const wrong = await verifyBackup({ path: backup.path, keyring: wrongKeyring, audit });
  check(wrong.ok === false && wrong.reason === 'authentication_failed', 'a wrong key is rejected', wrong.reason);

  const emptyKeyring = createKeyring({ keys: {}, activeId: null });
  const missing = await verifyBackup({ path: backup.path, keyring: emptyKeyring, audit });
  check(missing.ok === false && missing.reason === 'key_unavailable', 'a missing key is reported, not guessed', missing.reason);

  const restoredResult = await restoreBackup({ backup: backup.path, target: restored, keyring, audit });
  check(restoredResult.ok === true, 'restore publishes the database');
  check(restoredResult.schemaVersion === before.schema, 'restored schema version matches');

  const after = counts(restored);
  check(after.integrity === 'ok', 'restored database passes integrity_check');
  check(after.users === before.users && after.incidents === before.incidents && after.audit === before.audit,
    'no data loss across users, incidents and audit rows', JSON.stringify(after));
  check(after.schema === before.schema, 'schema version preserved');
  check(after.alphaUsers === 20 && after.betaUsers === 20, 'tenant isolation preserved');

  const sourceStillThere = counts(source);
  check(sourceStillThere.users === before.users, 'the source database is untouched by the drill');
} catch (error) {
  check(false, 'drill completed without an exception', String(error?.message ?? error).slice(0, 200));
} finally {
  rmSync(dir, { recursive: true, force: true });
}

const failed = checks.filter((item) => !item.ok);
console.log(`\n${checks.length - failed.length}/${checks.length} checks passed${failed.length ? `, ${failed.length} failed` : ''}`);
process.exit(failed.length ? 1 : 0);
