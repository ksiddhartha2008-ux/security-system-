/**
 * Database at-rest status.
 *
 *   node backend/scripts/db-security-check.mjs
 *   npm run db:check
 *
 * Reports what is actually true of this database: the SQLite build has no
 * encryption codec, so the file and WAL are plaintext and the protection is the
 * volume plus file modes. Exit code 1 means a check failed.
 */
import { existsSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import '../src/lib/loadEnv.js';
import { auditDatabaseSecurity, secureDatabaseFiles, validateStartupSecurity } from '../src/services/database/hardening.js';

const here = dirname(fileURLToPath(import.meta.url));
const dbPath = resolve(process.env.SF_DB_PATH ?? join(here, '..', 'data', 'secureflow.db'));

if (!existsSync(dbPath)) {
  console.error(JSON.stringify({ ok: false, error: 'database_missing', path: dbPath }, null, 2));
  process.exit(1);
}

// Importing db.js would run migrations and open the application handle; this check
// is read-only and only tightens file modes that are already too wide.
const { DatabaseSync } = await import('node:sqlite');
const db = new DatabaseSync(dbPath, { readOnly: true });
try {
  const report = await auditDatabaseSecurity({ db, dbPath });
  const applied = secureDatabaseFiles(dbPath).filter((item) => item.path).map((item) => ({ path: item.path, applied: item.applied, mode: item.mode ?? null, reason: item.reason ?? null }));
  const startup = validateStartupSecurity({ dbPath, env: { ...process.env, NODE_ENV: 'development' }, log: { warn: () => {} } });
  const output = {
    ...report,
    startup: startup.checks,
    modes: applied,
    note: 'applicationPragmas are applied on every connection in src/db.js; this probe is read-only. Checks marked BLOCKED or UNVERIFIED keep the overall status at ATTENTION.',
  };
  console.log(JSON.stringify(output, null, 2));
  process.exit(report.overall === 'FAIL' ? 1 : 0);
} finally {
  db.close();
}
