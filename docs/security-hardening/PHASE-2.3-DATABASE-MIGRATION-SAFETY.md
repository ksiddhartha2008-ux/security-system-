# Phase 2.3: database migration safety (SF-DB-02)

Implemented: 18 November 2026
Finding: SF-DB-02, migrations applied without validation, locking or a recoverable
failure path
Final status: **PHASE 2.3 COMPLETE** for the single-host SQLite deployment this
application has. Verdict and evidence in
[PHASE-2.3-DATABASE-MIGRATION-REPORT.md](PHASE-2.3-DATABASE-MIGRATION-REPORT.md).
Audit: [PHASE-2.3-DATABASE-MIGRATION-AUDIT.md](PHASE-2.3-DATABASE-MIGRATION-AUDIT.md).

## 1. Migration architecture

One SQLite file, one connection, forward-only migrations in
`backend/src/migrations/NNN_name.sql`. The runner is
`backend/src/services/database/migrations.js`, called from `db.js` `migrate()`,
which `index.js` runs before `app.listen`.

`PRAGMA user_version` remains the authoritative schema pointer, because it is
atomic with the migration transaction and every existing database already uses it.
A `schema_migrations` table is added beside it for history and integrity:

| version | name | checksum | applied_at | duration_ms |
| --- | --- | --- | --- | --- |

So the answer to "what is the schema" stays one integer, and the answer to "what
ran, when, and did the file change since" is a query.

## 2. Version tracking

- Files must match `NNN_name.sql` with a three digit version.
- `discoverMigrations` sorts, then requires versions 1..N with no gap and no
  duplicate; a bad name, a duplicate or a gap stops startup before anything runs.
- `planMigrations` refuses a database whose `user_version` is above the newest file
  this build ships, unless the recorded history proves a file went missing, in
  which case it reports the missing version instead.
- An applied migration whose file changed is rejected by checksum, so environments
  cannot drift silently. Applied migrations are immutable; changes go in a new file.
- A database migrated before this runner is adopted once, with provenance: rows
  written by adoption carry `origin = 'adopted-legacy'`, `applied_at` set to the
  adoption time and `duration_ms = 0`; rows written by a real migration carry
  `origin = 'applied'`. A checksum computed at adoption time is a forward reference,
  not proof of what the file contained historically, and the schema says so. If any
  version up to the current one has no file, adoption refuses.
- An existing history table created before provenance existed is upgraded in place:
  its rows are, by definition, adopted rows, so the added column defaults to
  `adopted-legacy`.

## 3. Transaction behaviour

Each migration runs as one unit:

```
BEGIN IMMEDIATE
  <migration SQL>
  INSERT INTO schema_migrations (...)
  PRAGMA user_version = N
COMMIT
```

A failure rolls back the schema statements, the history row and the version
together, then reports the version and file name. Runtime probes on
`node:sqlite` 3.53.4 confirmed:

- DDL is transactional: a failed second `ALTER TABLE` rolled back the first one.
- `PRAGMA user_version = N` inside the transaction is committed or rolled back with
  it.
- `PRAGMA journal_mode = WAL` inside a transaction is a no-op success when the
  connection is already WAL; `PRAGMA foreign_keys = ON` is set on the connection
  before migrating, so the statement inside `001_init.sql` changes nothing.

No migration needs a non-transactional operation: there is no `VACUUM`, no
`ATTACH`, no `PRAGMA` that requires being outside a transaction. That is checked
and documented rather than assumed.

## 3a. Legacy baseline adoption

A version 9 database created before this phase has no `schema_migrations` table and
must not re-run migrations 1 to 9. On the first start with the new build:

1. `user_version` is read, and the migration files for 1..current are located.
2. If any of those files is missing, adoption refuses with `migration_file_missing`;
   nothing is written.
3. Otherwise the history table is created (or upgraded to include `origin`), and one
   row per version is inserted inside a transaction with the current file checksum,
   `origin = 'adopted-legacy'`, the adoption timestamp and zero duration.
4. The adoption is logged once, and the next start finds the history consistent and
   does nothing.

From that point the checksums are the reference: editing an applied file is caught
even for versions that were adopted. This was exercised on the development database
(version 9, 51 tables): nine rows adopted, a second start reported "schema v9 is
current" and wrote nothing.

## 4. Locking

`migrate.lock` in the database directory, mode 0600, holding pid, host and timestamp.
It is created by writing the payload to a private temporary file, flushing it, and hard
linking it into place, so a concurrent reader never observes a partial file and `EEXIST`
is the only way to lose the race.

A lock is never reclaimed because it is old. Age is not evidence that an owner is gone.

| Lock state | Behaviour |
| --- | --- |
| No lock | Created atomically |
| Same host, pid verified alive | Refused, `migration_in_progress` |
| Same host, pid verified dead | Reclaimed after validating the record, and logged |
| Another host | Refused, `migration_lock_foreign_host` |
| Malformed, or missing pid, host or timestamp | Refused, `migration_lock_unverifiable` |
| Unreadable | Refused, `migration_lock_unreadable` |
| Symbolic link or directory | Refused, `migration_lock_unsafe_path` |

Validation before a reclaim means: the path is a regular file, the content parses, pid
and host are present, the recorded time is not in the future beyond a five minute clock
skew, and the pid is confirmed gone. The reclaim is an atomic rename, and the moved
bytes are compared with what was inspected before they are discarded, so a lock that
changed underneath is restored and refused instead of being deleted.

The lock is released in `finally`, on success and on failure, and only while the file
still holds the exact payload this process wrote. A process never removes another
owner's lock.

The earlier behaviour, which reclaimed a foreign-host or unparseable lock after 30
minutes, is withdrawn: it could start a second writer on a database another host was
still migrating. Manual recovery for the refused states is documented in
[MIGRATION-LOCK-RECOVERY.md](./MIGRATION-LOCK-RECOVERY.md).

This is the right mechanism for the deployment this application has: one host, one
filesystem. A distributed lock is not introduced.

## 5. Backup before an upgrade

Any migration applied to a database that already holds data (`user_version > 0`)
takes a Phase 2.1 encrypted backup first, through the existing CLI as a child
process:

1. run `backup.mjs --source <db> --out-dir <BACKUP_DIR> --label pre-migration`;
2. require the reported artifact path and digest;
3. run `backup.mjs --verify` and require `"ok": true`;
4. only then run the migration.

A missing keyring, a failed backup or a failed verification aborts the upgrade and
leaves the schema untouched.

The runner calls the CLI rather than the service module directly because the
migration path is synchronous (it runs before `listen`), and the CLI is the public
interface of the same Phase 2.1 implementation: it performs the snapshot, the
encryption and its own verification, and returns a path and digest. The runner then
verifies the artifact a second time through the CLI before proceeding, which is the
"do not merely check that a filename exists" requirement.

`SF_MIGRATION_BACKUP=off` skips the backup for local development only, logs a
warning, and is ignored when `NODE_ENV=production`. It is documented in
`.env.example`.

A fresh database (`user_version = 0`) has nothing to lose and takes no backup.

## 6. Failure handling

| Situation | Behaviour |
| --- | --- |
| Invalid SQL | Transaction rolled back, `migration_failed` with the version, database stays at the previous version |
| Constraint violation | Same |
| Missing migration file | `migration_file_missing`, names the version |
| Duplicate or gapped versions | `migration_duplicate_version` / `migration_sequence_gap` before any execution |
| Edited applied migration | `migration_checksum_mismatch` |
| Database newer than the build | `schema_version_unknown` |
| Another process migrating | `migration_in_progress` with the holder's pid |
| Backup cannot be made or verified | `migration_backup_failed` / `migration_backup_unverified`, no migration |
| Schema validation fails afterwards | `schema_invalid`, `schema_integrity_failed`, `schema_foreign_key_violation`, `schema_version_mismatch` |
| Anything above | `index.js` prints the code, the failing file and refuses to start |

There are no down migrations. Reversing a migration cannot restore deleted or
transformed data, so recovery is: stop, restore the verified pre-migration backup
with the Phase 2.1 restore command, start again.

## 7. Recovery procedure

```bash
# 1. Stop the service. Do not start it repeatedly against a failed schema.
systemctl stop secureflow

# 2. Read the failure. It names the migration version and file.
journalctl -u secureflow -n 50

# 3. Inspect the database without writing.
sqlite3 /data/secureflow.db "PRAGMA user_version; PRAGMA quick_check;"
sqlite3 /data/secureflow.db "SELECT * FROM schema_migrations ORDER BY version;"

# 4. Restore the pre-migration artifact. It is the newest *.sfbk labelled
#    pre-migration in BACKUP_DIR.
node backend/scripts/backup.mjs --inspect --backup /data/backups/<file>.sfbk
node backend/scripts/backup.mjs --verify  --backup /data/backups/<file>.sfbk
node backend/scripts/backup.mjs --restore --backup /data/backups/<file>.sfbk \
  --target /data/secureflow.db --force

# 5. Start the previous application version, or fix the migration and redeploy.
```

Because each migration is transactional, a failed upgrade normally leaves the
database usable at the previous version, so a restore is only needed when the
failure happened outside a transaction (for example a full disk during commit) or
when the failure is discovered after the fact.

## 8. Schema validation

After applying migrations the runner checks, in this order:

- every required table exists (`organizations`, `users`, `sessions`, `audit_logs`,
  `assets`, `security_events`, `incidents`, `detections`, `investigations`,
  `forensic_evidence`, `workflow_executions`, `schema_migrations`);
- critical columns exist: `users.password_hash`, `users.mfa_secret`,
  `users.email_verified`, `sessions.csrf_hash`, `audit_logs.prev_hash`,
  `audit_logs.hash`, `schema_migrations.origin`, and the other columns listed in
  `REQUIRED_COLUMNS`;
- required indexes exist: `idx_users_org`, `idx_audit_org`, `idx_audit_org_created`,
  `idx_incidents_org`;
- required triggers exist: this schema defines none, so `REQUIRED_TRIGGERS` is an
  explicit empty list. A future trigger is added there on purpose;
- foreign keys are enabled on the connection (`PRAGMA foreign_keys = 1`);
- `user_version` equals the newest applied version;
- with `deep` (after an upgrade, or when asked): `PRAGMA quick_check` returns `ok`
  and `PRAGMA foreign_key_check` returns no rows.

The structural checks are cheap and run on every start; the integrity scans run after
an upgrade and in the tests, so a normal restart does not read the whole file.

## 9. Data integrity and tenant isolation

The tests build two organizations with users, incidents and audit rows, then apply
a real tenth migration to that database: counts, per-organization ownership, the
audit row and `foreign_key_check` are all unchanged. No migration rewrites tenant
columns, and the runner adds no cross-tenant queries.

## 10. Verification summary

Run on 18 November 2026 against commit `bff53f8`:

| Command | Result |
| --- | --- |
| `npm test` | 258 tests, 254 passed, 4 skipped, 0 failed |
| `node --test tests/migration-safety.test.mjs` | 21 tests, 21 passed |
| `node --test tests/migration-safety.test.mjs tests/backup.test.mjs tests/backup-encryption.test.mjs` | 45 tests, 45 passed |
| `node --test tests/isolation.test.mjs` | 3 tests, 3 passed |
| `node backend/scripts/restore-drill.mjs` | 15 of 15 checks passed |
| `npm run typecheck` | clean |
| `npm run build` | success |
| `npm run scan:secrets` | clean |
| `npm audit --omit=dev` (backend) | 0 vulnerabilities |
| `npx playwright test` | 92 passed (frontend untouched by this phase) |

The four skips are the pre-existing PostgreSQL and Redis cases plus two POSIX-only
file-mode tests from Phase 2.2.

### Lock ownership repair, 8 December 2026

A review found that a foreign-host, malformed or incomplete lock was reclaimed purely
because it was older than 30 minutes: a fail-open path that could start a second writer
while another host was still migrating. The reclaim rule is now ownership based and is
described in Section 4; the manual path is in
[MIGRATION-LOCK-RECOVERY.md](./MIGRATION-LOCK-RECOVERY.md).

| Command | Result |
| --- | --- |
| `node --test tests/migration-lock.test.mjs` | 15 tests, 15 passed |
| `node --test tests/migration-safety.test.mjs` | 21 tests, 21 passed |
| `npm test` | 273 tests, 269 passed, 4 skipped, 0 failed |
| `npm run typecheck` | clean |
| `npm run build` | success |
| `npm run scan:secrets` | clean |

## 11. Deployment instructions

- `npm test` covers the runner; `node --test backend/tests/migration-safety.test.mjs`
  runs the 21 migration cases alone, and
  `node --test backend/tests/migration-lock.test.mjs` runs the 15 lock-ownership cases.
- Deploy the new build and restart. Pending migrations run before the port opens.
- Set `BACKUP_DIR` (default `./backups`) and the backup keyring before upgrading a
  production database; otherwise the upgrade refuses to run.
- Keep the pre-migration artifacts until the new version has served traffic
  successfully.
- To see what would run, `migrationStatus(db)` reports current, latest and pending
  versions; the startup log also prints each applied version.

## 12. Remaining limitations

- The lock is file based. A second host mounting the same SQLite file over a network
  filesystem is not supported, which matches the application's single-host design.
- No down migrations. Recovery is restore, and a restore loses writes made after the
  backup.
- Checksums detect drift but do not prove the file was correct when it was first
  applied; an attacker who can rewrite both the migration file and the
  `schema_migrations` row is outside this control.
- A migration that leaves the schema logically wrong but structurally valid passes
  validation; the checks cover structure, integrity and foreign keys, not product
  semantics.
- The pre-migration backup is a full database copy made through `VACUUM INTO`; on a
  very large database the upgrade pause is proportional to its size.
- PostgreSQL migrations in `backend/src/migrations/postgres/` are not executed by
  this application and are not covered.
- SQLite cannot encrypt its pages (Phase 2.2), so the pre-migration snapshot is
  plaintext for the duration of its encryption, as documented there.
- Migration 003 deletes every session, by design, so all users sign in again after
  that upgrade. It runs only for a database below version 3, and only after the
  verified backup; the behaviour is covered by an isolated test.
