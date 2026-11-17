import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { randomBytes } from 'node:crypto';
import { createBackup, restoreBackup, verifyBackup } from '../scripts/backup.mjs';
import { integrityCheck } from '../src/services/backup/service.js';
import { createKeyring } from '../src/services/backup/keys.js';

const demo = resolve(process.cwd(), '..', 'demo', 'secureflow-demo.db');
const scratch = () => mkdtempSync(join(tmpdir(), 'sf-backup-'));
const keyring = () => createKeyring({ keys: { v1: randomBytes(32).toString('base64') }, activeId: 'v1' });

const counts = (path) => {
  const db = new DatabaseSync(path, { readOnly: true });
  try {
    return {
      organizations: db.prepare('SELECT COUNT(*) AS c FROM organizations').get().c,
      users: db.prepare('SELECT COUNT(*) AS c FROM users').get().c,
      incidents: db.prepare('SELECT COUNT(*) AS c FROM incidents').get().c,
      schema: db.prepare('PRAGMA user_version').get().user_version,
    };
  } finally { db.close(); }
};

const artifacts = (dir) => readdirSync(dir).filter((name) => name.endsWith('.sfbk'));

test('an encrypted backup is written with its sidecar and metadata', async () => {
  const dir = scratch();
  try {
    const keys = keyring();
    const result = await createBackup({ source: demo, outDir: dir, label: 'test', keep: 3, keyring: keys, audit: false });
    assert.ok(result.size > 0);
    assert.equal(result.keyId, 'v1');
    assert.equal(result.integrity, 'ok');
    assert.equal(result.sha256.length, 64);
    assert.ok(result.path.endsWith('.sfbk'));
    assert.equal(existsSync(`${result.path}.sha256`), true);
    assert.equal(existsSync(`${result.path}.meta.json`), true);
    const meta = JSON.parse(readFileSync(`${result.path}.meta.json`, 'utf8'));
    assert.equal(meta.keyId, 'v1');
    assert.equal(meta.sha256, result.sha256);
    assert.equal(meta.plaintextBytes, result.plaintextBytes);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('a restored backup reproduces the same schema version and record counts', async () => {
  const dir = scratch();
  try {
    const keys = keyring();
    const backup = await createBackup({ source: demo, outDir: dir, label: 'restore', keep: 3, keyring: keys, audit: false });
    const target = join(dir, 'restored.db');
    const result = await restoreBackup({ backup: backup.path, target, keyring: keys, audit: false });
    assert.equal(result.ok, true);
    assert.deepEqual(counts(target), counts(demo));
    assert.equal(integrityCheck(target).ok, true);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('an existing database is not replaced without force, and force keeps a pre-restore copy', async () => {
  const dir = scratch();
  try {
    const keys = keyring();
    const backup = await createBackup({ source: demo, outDir: dir, label: 'guard', keep: 3, keyring: keys, audit: false });
    const target = join(dir, 'live.db');
    writeFileSync(target, 'not a database', 'utf8');
    await assert.rejects(
      restoreBackup({ backup: backup.path, target, keyring: keys, audit: false }),
      (error) => error.code === 'target_exists',
    );
    const forced = await restoreBackup({ backup: backup.path, target, force: true, keyring: keys, audit: false });
    assert.ok(forced.previous);
    assert.equal(existsSync(forced.previous), true);
    assert.deepEqual(counts(target), counts(demo));
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('restore removes a stale write ahead log beside the target', async () => {
  const dir = scratch();
  try {
    const keys = keyring();
    const backup = await createBackup({ source: demo, outDir: dir, label: 'wal', keep: 3, keyring: keys, audit: false });
    const target = join(dir, 'wal-target.db');
    writeFileSync(target, 'placeholder', 'utf8');
    writeFileSync(`${target}-wal`, 'stale pages', 'utf8');
    writeFileSync(`${target}-shm`, 'stale shared memory', 'utf8');

    // A non empty WAL means the file may be in use, so the restore refuses unless
    // the operator says so explicitly.
    await assert.rejects(
      restoreBackup({ backup: backup.path, target, force: true, keyring: keys, audit: false }),
      (error) => error.code === 'target_in_use',
    );

    await restoreBackup({ backup: backup.path, target, force: true, keyring: keys, audit: false, allowLive: true });
    assert.equal(existsSync(`${target}-wal`), false);
    assert.equal(existsSync(`${target}-shm`), false);
    assert.deepEqual(counts(target), counts(demo));
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('retention keeps the requested number of complete artifacts', async () => {
  const dir = scratch();
  try {
    const keys = keyring();
    const created = [];
    for (let index = 0; index < 4; index += 1) {
      created.push(await createBackup({ source: demo, outDir: dir, label: `rotation-${index}`, keep: 2, keyring: keys, audit: false }));
    }
    const left = artifacts(dir);
    assert.equal(left.length, 2);
    assert.ok(left.includes(created[3].name), 'the newest artifact survives');
    assert.equal(existsSync(`${created[0].path}.meta.json`), false);
    assert.equal(existsSync(`${created[0].path}.sha256`), false);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('retention ignores temporary files and files it does not own', async () => {
  const dir = scratch();
  try {
    const keys = keyring();
    await createBackup({ source: demo, outDir: dir, label: 'keep', keep: 1, keyring: keys, audit: false });
    writeFileSync(join(dir, '.half-written.sfbk.part-abcd'), 'partial', 'utf8');
    writeFileSync(join(dir, 'notes.txt'), 'operator notes', 'utf8');
    writeFileSync(join(dir, 'secureflow-old-manual.db'), 'legacy plaintext', 'utf8');
    await createBackup({ source: demo, outDir: dir, label: 'keep', keep: 1, keyring: keys, audit: false });
    assert.equal(existsSync(join(dir, '.half-written.sfbk.part-abcd')), true);
    assert.equal(existsSync(join(dir, 'notes.txt')), true);
    assert.equal(existsSync(join(dir, 'secureflow-old-manual.db')), true);
    assert.equal(artifacts(dir).length, 1);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('a missing source fails without publishing anything', async () => {
  const dir = scratch();
  try {
    const keys = keyring();
    await assert.rejects(
      createBackup({ source: join(dir, 'nope.db'), outDir: dir, label: 'missing', keep: 3, keyring: keys, audit: false }),
      (error) => error.code === 'source_missing',
    );
    assert.deepEqual(artifacts(dir), []);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('a database path that cannot be snapshotted fails cleanly', async () => {
  const dir = scratch();
  try {
    const keys = keyring();
    const notADatabase = join(dir, 'not-a-database.db');
    writeFileSync(notADatabase, 'plain text pretending to be sqlite', 'utf8');
    await assert.rejects(createBackup({ source: notADatabase, outDir: join(dir, 'out'), label: 'bad', keep: 2, keyring: keys, audit: false }));
    assert.equal(existsSync(join(dir, 'out')), true);
    assert.deepEqual(artifacts(join(dir, 'out')), []);
    assert.equal(statSync(notADatabase).size > 0, true);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});
