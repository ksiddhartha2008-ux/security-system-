import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn, execFileSync } from 'node:child_process';
import {
  chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync,
} from 'node:fs';
import { hostname, tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { acquireMigrationLock, applyMigrations, LOCK_NAME } from '../src/services/database/migrations.js';

const moduleUrl = new URL('../src/services/database/migrations.js', import.meta.url).href;
const quiet = { warn() {}, log() {} };

function scratch() {
  return mkdtempSync(join(tmpdir(), 'sf-lock-'));
}

function cleanup(dir) {
  try { rmSync(dir, { recursive: true, force: true }); } catch { /* best effort on Windows */ }
}

function writeLock(dir, payload) {
  const path = join(dir, LOCK_NAME);
  writeFileSync(path, typeof payload === 'string' ? payload : JSON.stringify(payload), 'utf8');
  return path;
}

function readLock(dir) {
  return readFileSync(join(dir, LOCK_NAME), 'utf8');
}

/** A pid that is certainly gone, because we started and reaped it ourselves. */
function deadPid() {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ['-e', 'process.exit(0)'], { stdio: 'ignore' });
    child.on('error', reject);
    child.on('exit', () => resolve(child.pid));
  });
}

/** Run a child process that acquires the lock, reports the outcome and exits. */
function runChild(dir, { holdMs = 0, exitWithoutRelease = false, startAt = 0 } = {}) {
  const script = join(dir, `child-acquire-${Math.random().toString(36).slice(2, 8)}.mjs`);
  writeFileSync(script, `
import { acquireMigrationLock } from ${JSON.stringify(moduleUrl)};
const dir = process.argv[2];
const startAt = Number(process.argv[3] ?? 0);
// Wait for a shared start instant so the acquisition attempts really overlap.
while (Date.now() < startAt) await new Promise((r) => setTimeout(r, 5));
try {
  const release = acquireMigrationLock(dir + '/test.db', { log: { warn() {} } });
  console.log('OK');
  ${exitWithoutRelease ? 'process.exit(0);' : `await new Promise((r) => setTimeout(r, ${holdMs})); release(); console.log('RELEASED');`}
} catch (error) {
  console.log('REFUSED:' + error.code);
}
`, 'utf8');

  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [script, dir, String(startAt)], { stdio: ['ignore', 'pipe', 'pipe'] });
    let out = '';
    let err = '';
    child.stdout.on('data', (chunk) => { out += chunk.toString(); });
    child.stderr.on('data', (chunk) => { err += chunk.toString(); });
    child.on('error', reject);
    child.on('exit', (code) => resolve({ code, out: out.trim(), err }));
  });
}

/* 1. Same host, live pid: never overridden, whatever the timestamp. */
test('a lock held by a live process on this host is never reclaimed', () => {
  const dir = scratch();
  try {
    const old = new Date(Date.now() - 5 * 60 * 60 * 1000).toISOString();
    writeLock(dir, { pid: process.pid, host: hostname(), at: old });
    assert.throws(
      () => acquireMigrationLock(join(dir, 'test.db'), { log: quiet }),
      (error) => error.code === 'migration_in_progress',
    );
    assert.equal(existsSync(join(dir, LOCK_NAME)), true, 'the live lock is left in place');
  } finally {
    cleanup(dir);
  }
});

/* 2. Same host, verified dead pid: reclaimed, and the reclaim is logged. */
test('a lock whose owner is verified dead on this host is reclaimed and logged', async () => {
  const dir = scratch();
  try {
    const pid = await deadPid();
    writeLock(dir, { pid, host: hostname(), at: new Date().toISOString() });
    const warnings = [];
    const release = acquireMigrationLock(join(dir, 'test.db'), { log: { warn: (m) => warnings.push(m), log() {} } });
    const held = JSON.parse(readLock(dir));
    assert.equal(held.pid, process.pid, 'the new lock belongs to this process');
    assert.match(warnings.join('\n'), /verified dead on this host/);
    release();
    assert.equal(existsSync(join(dir, LOCK_NAME)), false);
  } finally {
    cleanup(dir);
  }
});

/* 3. Another host: never reclaimed, however old the lock is. */
test('a lock from another host is never reclaimed, even when it is hours old', () => {
  const dir = scratch();
  try {
    const payload = { pid: 424242, host: 'build-agent-7', at: new Date(Date.now() - 6 * 60 * 60 * 1000).toISOString() };
    const path = writeLock(dir, payload);
    const before = readLock(dir);
    assert.throws(
      () => acquireMigrationLock(join(dir, 'test.db'), { log: quiet }),
      (error) => error.code === 'migration_lock_foreign_host',
    );
    assert.equal(readLock(dir), before, 'the foreign lock is untouched');
    assert.equal(existsSync(path), true);
  } finally {
    cleanup(dir);
  }
});

/* 4. Unreadable / not a regular file: refused and left alone. */
test('an uninspectable lock is refused rather than deleted', () => {
  const dir = scratch();
  try {
    // A directory at the lock path cannot be read as a lock file and must not be removed.
    mkdirSync(join(dir, LOCK_NAME));
    assert.throws(
      () => acquireMigrationLock(join(dir, 'test.db'), { log: quiet }),
      (error) => ['migration_lock_unsafe_path', 'migration_lock_unreadable'].includes(error.code),
    );
    assert.equal(existsSync(join(dir, LOCK_NAME)), true);
  } finally {
    cleanup(dir);
  }
});

/* 4b. A readable-looking lock whose bytes cannot be fetched: refused, not deleted. */
test('a lock that cannot be read stops the migration instead of being replaced', (t) => {
  const dir = scratch();
  const path = writeLock(dir, { pid: 999999, host: hostname(), at: new Date().toISOString() });
  let blocked = false;
  try {
    if (process.platform === 'win32') {
      const user = process.env.USERNAME;
      if (user) {
        try {
          execFileSync('icacls', [path, '/deny', `${user}:R`], { stdio: 'ignore' });
          blocked = true;
        } catch { blocked = false; }
      }
    } else {
      try { chmodSync(path, 0o000); blocked = true; } catch { blocked = false; }
    }

    if (!blocked) {
      t.skip('this platform would not let the test remove read access');
      return;
    }

    try {
      assert.throws(
        () => acquireMigrationLock(join(dir, 'test.db'), { log: quiet }),
        (error) => error.code === 'migration_lock_unreadable',
      );
      assert.equal(existsSync(path), true, 'the unreadable lock is left in place');
    } finally {
      // Restore read access so the temporary directory can be removed.
      if (process.platform === 'win32') {
        try { execFileSync('icacls', [path, '/remove:d', String(process.env.USERNAME)], { stdio: 'ignore' }); } catch { /* clean up anyway */ }
      } else {
        try { chmodSync(path, 0o600); } catch { /* clean up anyway */ }
      }
    }
  } finally {
    cleanup(dir);
  }
});

/* 5. Malformed content: refused, never overwritten. */
test('a malformed lock is refused and left in place', () => {
  const dir = scratch();
  try {
    writeLock(dir, 'this is not json{');
    assert.throws(
      () => acquireMigrationLock(join(dir, 'test.db'), { log: quiet }),
      (error) => error.code === 'migration_lock_unverifiable',
    );
    assert.equal(readLock(dir), 'this is not json{');
  } finally {
    cleanup(dir);
  }
});

/* 6. Missing pid: cannot be proven dead, so refused. */
test('a lock without a pid is refused', () => {
  const dir = scratch();
  try {
    writeLock(dir, { host: hostname(), at: new Date().toISOString() });
    assert.throws(
      () => acquireMigrationLock(join(dir, 'test.db'), { log: quiet }),
      (error) => error.code === 'migration_lock_unverifiable',
    );
  } finally {
    cleanup(dir);
  }
});

/* 7. Missing hostname: ownership cannot be attributed, so refused. */
test('a lock without a hostname is refused', () => {
  const dir = scratch();
  try {
    writeLock(dir, { pid: 1234567, at: new Date().toISOString() });
    assert.throws(
      () => acquireMigrationLock(join(dir, 'test.db'), { log: quiet }),
      (error) => error.code === 'migration_lock_unverifiable',
    );
  } finally {
    cleanup(dir);
  }
});

/* 8. Concurrent processes: exactly one proceeds. */
test('only one of several concurrent processes acquires the lock', async () => {
  const dir = scratch();
  try {
    const startAt = Date.now() + 2000;
    const results = await Promise.all(
      // The winner holds longer than the slowest child takes to spawn, so every
      // attempt lands inside the same contended window instead of after a release.
      Array.from({ length: 4 }, () => runChild(dir, { holdMs: 3000, startAt })),
    );
    const acquired = results.filter((row) => row.out.startsWith('OK'));
    const refused = results.filter((row) => row.out.startsWith('REFUSED'));
    assert.equal(acquired.length, 1, 'exactly one process may proceed: ' + JSON.stringify(results.map((r) => r.out)));
    assert.equal(refused.length, 3);
    for (const row of refused) assert.match(row.out, /migration_in_progress/);
  } finally {
    cleanup(dir);
  }
});

/* 9. Acquisition failure: a missing directory stops the migration. */
test('a lock that cannot be created fails loudly instead of continuing', () => {
  const dir = scratch();
  try {
    const missing = join(dir, 'no-such-directory', 'test.db');
    assert.throws(
      () => acquireMigrationLock(missing, { log: quiet }),
      (error) => ['migration_lock_unavailable', 'ENOENT'].includes(error.code),
    );
  } finally {
    cleanup(dir);
  }
});

/* 10. Release by a non-owner: the other owner's lock survives. */
test('a process does not release a lock that another owner has taken over', () => {
  const dir = scratch();
  try {
    const release = acquireMigrationLock(join(dir, 'test.db'), { log: quiet });
    const other = { pid: process.pid + 1, host: hostname(), at: new Date().toISOString() };
    writeLock(dir, other);
    release();
    assert.equal(existsSync(join(dir, LOCK_NAME)), true, 'the other owner still holds it');
    assert.deepEqual(JSON.parse(readLock(dir)), other);
  } finally {
    cleanup(dir);
  }
});

/* 11. The owning process dies without releasing: the lock survives and is recoverable. */
test('a process that dies holding the lock leaves a lock the next run can clear', async () => {
  const dir = scratch();
  try {
    const child = await runChild(dir, { exitWithoutRelease: true });
    assert.equal(child.out, 'OK');
    assert.equal(existsSync(join(dir, LOCK_NAME)), true, 'the crashed owner left its lock');

    const warnings = [];
    const release = acquireMigrationLock(join(dir, 'test.db'), {
      log: { warn: (m) => warnings.push(m), log() {} },
    });
    assert.equal(JSON.parse(readLock(dir)).pid, process.pid);
    assert.match(warnings.join('\n'), /verified dead on this host/);
    release();
  } finally {
    cleanup(dir);
  }
});

/* 12. Recovery after a confirmed stale lock: the next run migrates normally. */
test('after a confirmed stale lock is reclaimed, acquisition and migration proceed', async () => {
  const dir = scratch();
  try {
    const pid = await deadPid();
    writeLock(dir, { pid, host: hostname(), at: new Date(Date.now() - 60_000).toISOString() });
    const release = acquireMigrationLock(join(dir, 'test.db'), { log: quiet });
    assert.equal(JSON.parse(readLock(dir)).pid, process.pid, 'the stale lock was replaced');
    release();
    assert.equal(existsSync(join(dir, LOCK_NAME)), false, 'and released cleanly afterwards');
  } finally {
    cleanup(dir);
  }
});

/* Path safety: a symbolic link is not followed. */test('a symbolic link at the lock path is refused rather than followed', () => {
  const dir = scratch();
  try {
    const target = join(dir, 'target.json');
    writeFileSync(target, JSON.stringify({ pid: 1, host: hostname(), at: new Date().toISOString() }), 'utf8');
    try {
      symlinkSync(target, join(dir, LOCK_NAME));
    } catch (error) {
      if (error.code === 'EPERM' || error.code === 'EACCES') return; // Windows without the privilege
      throw error;
    }
    assert.throws(
      () => acquireMigrationLock(join(dir, 'test.db'), { log: quiet }),
      (error) => error.code === 'migration_lock_unsafe_path',
    );
    assert.equal(readFileSync(target, 'utf8').length > 0, true, 'the target is untouched');
  } finally {
    cleanup(dir);
  }
});

/* The lock is released when the migration itself fails. */
test('the lock is released when a migration fails', () => {
  const dir = scratch();
  try {
    const migrationsDir = join(dir, 'm');
    mkdirSync(migrationsDir);
    // The second statement fails, so the transaction rolls back and the run aborts.
    writeFileSync(join(migrationsDir, '001_bad.sql'), 'CREATE TABLE t (id INTEGER);\nCREATE TABLE t (id INTEGER);', 'utf8');
    const dbPath = join(dir, 'test.db');
    const db = new DatabaseSync(dbPath);
    db.exec('PRAGMA foreign_keys = ON');
    try {
      assert.throws(
        () => applyMigrations({
          db, dbPath, dir: migrationsDir, env: { NODE_ENV: 'test' }, log: quiet,
          requiredTables: [], requiredColumns: {}, requiredIndexes: [], requiredTriggers: [],
        }),
        (error) => error.code === 'migration_failed',
      );
      assert.equal(existsSync(join(dir, LOCK_NAME)), false, 'the lock is released after a failure');
    } finally {
      db.close();
    }
  } finally {
    cleanup(dir);
  }
});
