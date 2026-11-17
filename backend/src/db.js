import { DatabaseSync } from 'node:sqlite';
import { readFileSync, mkdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomBytes } from 'node:crypto';
import {
  applyConnectionPragmas, checkpointAndClose, ensureDataDirectory, secureDatabaseFiles, validateStartupSecurity,
} from './services/database/hardening.js';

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

/** Apply SQL migrations once, tracked with PRAGMA user_version. */
export function migrate() {
  let current = db.prepare('PRAGMA user_version').get().user_version ?? 0;
  if (current < 1) {
    const sql = readFileSync(join(here, 'migrations', '001_init.sql'), 'utf8');
    db.exec(sql);
    db.exec('PRAGMA user_version = 1');
    current = 1;
    console.log('[db] schema v1 applied');
  }
  if (current < 2) {
    const sql = readFileSync(join(here, 'migrations', '002_mfa.sql'), 'utf8');
    db.exec(sql);
    db.exec('PRAGMA user_version = 2');
    current = 2;
    console.log('[db] schema v2 applied (TOTP MFA)');
  }
  if (current < 3) {
    const sql = readFileSync(join(here, 'migrations', '003_security.sql'), 'utf8');
    db.exec(sql);
    db.exec('PRAGMA user_version = 3');
    current = 3;
    console.log('[db] schema v3 applied (CSRF, audit chain, evidence scanning, approvals)');
  }
  if (current < 4) {
    const sql = readFileSync(join(here, 'migrations', '004_demo_data.sql'), 'utf8');
    db.exec(sql);
    db.exec('PRAGMA user_version = 4');
    console.log('[db] schema v4 applied (data origin, demo batches, simulation mirroring)');
  }
  if (current < 5) {
    const sql = readFileSync(join(here, 'migrations', '005_website_protection.sql'), 'utf8');
    db.exec(sql);
    db.exec('PRAGMA user_version = 5');
    console.log('[db] schema v5 applied (website protection, scoped API keys, notifications)');
  }
  if (current < 6) {
    const sql = readFileSync(join(here, 'migrations', '006_trishield.sql'), 'utf8');
    db.exec(sql);
    db.exec('PRAGMA user_version = 6');
    current = 6;
    console.log('[db] schema v6 applied (TriShield infrastructure, firewall actions, IP vault)');
  }
  if (current < 7) {
    const sql = readFileSync(join(here, 'migrations', '007_trishield_health.sql'), 'utf8');
    db.exec(sql);
    db.exec('PRAGMA user_version = 7');
    current = 7;
    console.log('[db] schema v7 applied (TriShield integration health history)');
  }
  if (current < 8) {
    const sql = readFileSync(join(here, 'migrations', '008_email_verification.sql'), 'utf8');
    db.exec(sql);
    db.exec('PRAGMA user_version = 8');
    current = 8;
    console.log('[db] schema v8 applied (email ownership verification)');
  }
  if (current < 9) {
    // Password reset tokens. Wrapped in a transaction so a failing statement
    // cannot leave a half created table or a bumped version behind.
    const sql = readFileSync(join(here, 'migrations', '009_password_reset.sql'), 'utf8');
    db.exec('BEGIN IMMEDIATE');
    try {
      db.exec(sql);
      db.exec('PRAGMA user_version = 9');
      db.exec('COMMIT');
    } catch (error) {
      db.exec('ROLLBACK');
      throw error;
    }
    console.log('[db] schema v9 applied (password reset tokens)');
  }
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

