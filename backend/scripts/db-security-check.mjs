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
import { auditDatabaseSecurity, secureDatabaseFiles } from '../src/services/database/hardening.js';

const here = dirname(fileURLToPath(import.meta.url));
const dbPath = resolve(process.env.SF_DB_PATH ?? join(here, '..', 'data', 'secureflow.db'));

if (!existsSync(dbPath)) {
  console.error(JSON.stringify({ ok: false, error: 'database_missing', path: dbPath }, null, 2));
  process.exit(1);
}

// Importing db.js would run migrations and open the application handle; the check
// is deliberately read-only apart from tightening modes.
const { DatabaseSync } = await import('node:sqlite');
const db = new DatabaseSync(dbPath, { readOnly: true });
try {
  // The live connection sets these; a read-only probe reports the defaults, so the
  // report says what the application enforces and what this probe can observe.
  const report = auditDatabaseSecurity({ db, dbPath });
  const applied = secureDatabaseFiles(dbPath);
  const modes = applied.filter((item) => item.path).map((item) => ({ path: item.path, applied: item.applied, mode: item.mode ?? null, reason: item.reason ?? null }));
  const output = {
    ...report,
    ok: report.ok,
    note: 'applicationPragmas are applied on every connection in src/db.js; this probe is read-only, so it cannot observe another process. File modes and schema version are read from the real files.',
    modes,
  };
  console.log(JSON.stringify(output, null, 2));
  process.exit(output.ok ? 0 : 1);
} finally {
  db.close();
}
