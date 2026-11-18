import { DatabaseSync } from 'node:sqlite';
import { readFileSync, mkdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomBytes } from 'node:crypto';
import {
  applyConnectionPragmas, checkpointAndClose, ensureDataDirectory, secureDatabaseFiles, validateStartupSecurity,
} from './services/database/hardening.js';
import { applyMigrations, createCliBackupRunner } from './services/database/migrations.js';

const here = dirname(fileURLToPath(import.meta.url));
export const rootDir = join(here, '..');
export const dataDir = process.env.SF_DATA_DIR || join(rootDir, 'data');

ensureDataDirectory(dataDir);

export const dbPath = process.env.SF_DB_PATH || join(dataDir, 'secureflow.db');

export const db = new DatabaseSync(dbPath);

applyConnectionPragmas(db);
secureDatabaseFiles(dbPath);
// Fails closed in production when the directory, its modes or the staging path are
// unsafe; warns with the exact limitation everywhere else.
validateStartupSecurity({ dbPath });

export function closeDatabase() {
  secureDatabaseFiles(dbPath);
  const result = checkpointAndClose(db);
  secureDatabaseFiles(dbPath);
  if (result.checkpoint !== 'ok') console.warn(`[db] WAL checkpoint on shutdown failed: ${result.checkpoint}. The WAL stays on disk and is replayed on the next start.`);
  return result;
}

/**
 * Apply pending migrations.
 *
 * The runner validates the file sequence, refuses a database from a newer build,
 * detects an edited applied migration, holds a lock so two processes cannot migrate
 * at once, takes a verified encrypted backup before upgrading a database that
 * already holds data, and applies each migration in one transaction with its
 * version bump and history row.
 */
export function migrate() {
  const result = applyMigrations({
    db,
    dbPath,
    env: process.env,
    createBackup: createCliBackupRunner(),
  });
  for (const item of result.applied) {
    console.log(`[db] schema v${item.version} applied (${item.name})`);
  }
  if (result.applied.length === 0 && result.from > 0) {
    console.log(`[db] schema v${result.from} is current`);
  }
  return result;
}

export const all = (sql, ...params) => db.prepare(sql).all(...params);
export const get = (sql, ...params) => db.prepare(sql).get(...params);
export const run = (sql, ...params) => db.prepare(sql).run(...params);

export function transaction(fn) {
  db.exec('BEGIN IMMEDIATE');
  try {
    const result = fn();
    db.exec('COMMIT');
    return result;
  } catch (err) {
    try { db.exec('ROLLBACK'); } catch { /* already rolled back */ }
    throw err;
  }
}

const ALPHABET = '0123456789abcdefghijklmnopqrstuvwxyz';
export function newId(prefix = 'id', size = 12) {
  const bytes = randomBytes(size);
  let out = '';
  for (let i = 0; i < size; i += 1) out += ALPHABET[bytes[i] % ALPHABET.length];
  return `${prefix}_${out}`;
}

export const iso = (date = new Date()) => new Date(date).toISOString();
export const nowIso = () => new Date().toISOString();

export function parseJson(value, fallback) {
  if (value === null || value === undefined || value === '') return fallback;
  if (typeof value === 'object') return value;
  try { return JSON.parse(value); } catch { return fallback; }
}

export const toBool = (v) => v === 1 || v === true;

