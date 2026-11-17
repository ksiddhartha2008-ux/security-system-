/**
 * Database at-rest benchmark for Phase 2.2.
 *
 * Measures the cost of secure_delete and in-memory temp storage on the same
 * workload the application performs: inserts, updates, deletes, a sorted read, a
 * WAL checkpoint, then a Phase 2.1 encrypted backup and restore.
 *
 * Run: node backend/scripts/db-bench.mjs [rows]
 */
import { mkdtempSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { randomBytes } from 'node:crypto';
import { applyConnectionPragmas, checkpointAndClose } from '../src/services/database/hardening.js';
import { createBackup, restoreBackup } from '../src/services/backup/service.js';
import { createKeyring } from '../src/services/backup/keys.js';

const rows = Number(process.argv[2] ?? 5000);
const dir = mkdtempSync(join(tmpdir(), 'sf-bench-'));

function run(label, hardened) {
  const path = join(dir, `${hardened ? 'hardened' : 'baseline'}-${randomBytes(3).toString('hex')}.db`);
  const openStart = performance.now();
  const db = new DatabaseSync(path);
  if (hardened) applyConnectionPragmas(db);
  else db.exec('PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;');
  const openMs = performance.now() - openStart;
  db.exec(`CREATE TABLE organizations (id TEXT PRIMARY KEY, name TEXT NOT NULL);
           CREATE TABLE users (id TEXT PRIMARY KEY, org_id TEXT NOT NULL REFERENCES organizations(id), email TEXT NOT NULL);
           CREATE TABLE events (id INTEGER PRIMARY KEY, org TEXT NOT NULL, note TEXT NOT NULL, payload TEXT NOT NULL);
           INSERT INTO organizations VALUES ('org_a', 'Alpha'), ('org_b', 'Beta');
           INSERT INTO users VALUES ('usr_a', 'org_a', 'a@example.test');`);

  const insert = db.prepare('INSERT INTO events (org, note, payload) VALUES (?, ?, ?)');
  const payload = 'x'.repeat(400);
  const started = performance.now();
  db.exec('BEGIN IMMEDIATE');
  for (let index = 0; index < rows; index += 1) insert.run(index % 7 === 0 ? 'org_a' : 'org_b', `note-${index}`, payload);
  db.exec('COMMIT');
  const insertMs = performance.now() - started;

  const update = db.prepare('UPDATE events SET note = ? WHERE id = ?');
  const updateStart = performance.now();
  db.exec('BEGIN IMMEDIATE');
  for (let index = 1; index <= rows; index += 1) update.run(`updated-${index}`, index);
  db.exec('COMMIT');
  const updateMs = performance.now() - updateStart;

  const deleteStart = performance.now();
  db.prepare('DELETE FROM events WHERE id % 5 = 0').run();
  const deleteMs = performance.now() - deleteStart;

  const readStart = performance.now();
  const total = db.prepare('SELECT COUNT(*) AS c FROM events').get().c;
  db.prepare('SELECT * FROM events ORDER BY note DESC LIMIT 200').all();
  const readMs = performance.now() - readStart;

  const checkpointStart = performance.now();
  db.exec('PRAGMA wal_checkpoint(TRUNCATE);');
  const checkpointMs = performance.now() - checkpointStart;
  checkpointAndClose(db);
  const size = statSync(path).size;
  return { label, path, openMs, rows, insertMs, updateMs, deleteMs, readMs, checkpointMs, total, size };
}

function median(values) {
  const sorted = [...values].sort((a, b) => a - b);
  const middle = Math.floor(sorted.length / 2);
  return sorted.length % 2 ? sorted[middle] : (sorted[middle - 1] + sorted[middle]) / 2;
}

// Three rounds, alternating order, so the first run's warm up does not decide the
// result. Each round uses its own files, removed with the directory afterwards.
const baselineRuns = [];
const hardenedRuns = [];
for (let round = 0; round < 3; round += 1) {
  if (round % 2 === 0) {
    baselineRuns.push(run('baseline', false));
    hardenedRuns.push(run('hardened', true));
  } else {
    hardenedRuns.push(run('hardened', true));
    baselineRuns.push(run('baseline', false));
  }
}
const summarise = (runs, label) => ({
  label,
  rows,
  openMs: median(runs.map((item) => item.openMs)),
  insertMs: median(runs.map((item) => item.insertMs)),
  updateMs: median(runs.map((item) => item.updateMs)),
  deleteMs: median(runs.map((item) => item.deleteMs)),
  readMs: median(runs.map((item) => item.readMs)),
  checkpointMs: median(runs.map((item) => item.checkpointMs)),
  total: runs[0].total,
  size: runs[0].size,
});
const baseline = summarise(baselineRuns, 'baseline (default pragmas)');
const hardened = summarise(hardenedRuns, 'hardened (secure_delete, temp_store=MEMORY)');

const keys = createKeyring({ keys: { bench: randomBytes(32).toString('base64') }, activeId: 'bench' });
const outDir = join(dir, 'backups');
const createStart = performance.now();
const backup = await createBackup({ source: hardenedRuns[0].path, outDir, label: 'bench', keep: 1, keyring: keys, audit: false });
const createMs = performance.now() - createStart;
const restoreStart = performance.now();
await restoreBackup({ backup: backup.path, target: join(dir, 'restored.db'), keyring: keys, audit: false });
const restoreMs = performance.now() - restoreStart;

const percent = (base, value) => (base === 0 ? null : Number((((value - base) / base) * 100).toFixed(1)));
console.log(JSON.stringify({
  rows,
  results: [baseline, hardened],
  overhead: {
    openOverheadMs: Number((hardened.openMs - baseline.openMs).toFixed(3)),
    insertPercent: percent(baseline.insertMs, hardened.insertMs),
    updatePercent: percent(baseline.updateMs, hardened.updateMs),
    deletePercent: percent(baseline.deleteMs, hardened.deleteMs),
    checkpointPercent: percent(baseline.checkpointMs, hardened.checkpointMs),
    fileSizePercent: percent(baseline.size, hardened.size),
  },
  backup: { createMs, restoreMs, fileBytes: backup.size, plaintextBytes: backup.plaintextBytes },
}, null, 2));
rmSync(dir, { recursive: true, force: true });
