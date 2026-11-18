# Phase 2.3 report: database migration safety (SF-DB-02)

## A. Executive summary

| Field | Value |
| --- | --- |
| Phase | 2.3, database migration safety |
| Finding | SF-DB-02 (High) |
| Final status | **PHASE 2.3 COMPLETE** |
| Tests | 16 migration tests; full suite 253 tests, 249 passed, 4 skipped, 0 failed |
| Upgrade evidence | Real v9 to v10 upgrade of a copy of the development database with a verified encrypted pre-migration backup |

## B. Initial audit findings

[PHASE-2.3-DATABASE-MIGRATION-AUDIT.md](PHASE-2.3-DATABASE-MIGRATION-AUDIT.md),
written against `3f89007` before any change. Confirmed defects: versions 1 to 8 ran
without a transaction; no lock; no history or checksum; a newer database was
accepted by an older build; no pre-migration backup despite Phase 2.1; no schema
validation; no migration-specific tests. Version 9 was the only transactional
migration.

## C. Architecture and design decisions

- `PRAGMA user_version` stays the schema pointer. `schema_migrations` is added for
  history and checksums, not as a competing version source: both are written in the
  same transaction as the migration.
- Each migration runs inside `BEGIN IMMEDIATE` with its history row and version bump.
- One lock file, `O_EXCL`, pid + host + timestamp; live owners are never overridden.
- A database that already holds data takes a verified Phase 2.1 backup before an
  upgrade; production cannot skip it.
- Validation is two tiered: table and version checks on every start, integrity and
  foreign-key checks after an upgrade.
- The runner is synchronous, because the application calls it before opening the
  port. The backup step spawns the existing CLI, which keeps the timeout and failure
  handling explicit and avoids duplicating encryption in the migration path.

## D. Files created and modified

Created:

- `backend/src/services/database/migrations.js`
- `backend/tests/migration-safety.test.mjs`
- `docs/security-hardening/PHASE-2.3-DATABASE-MIGRATION-AUDIT.md`
- `docs/security-hardening/PHASE-2.3-DATABASE-MIGRATION-SAFETY.md`
- `docs/security-hardening/PHASE-2.3-DATABASE-MIGRATION-REPORT.md`

Modified:

- `backend/src/db.js` (migrate delegates to the runner; logs applied versions)
- `backend/src/index.js` (migration failure is reported by code and file, then the
  process exits before listening)
- `docs/security-hardening/{BASELINE-AUDIT,REMEDIATION-ROADMAP}.md`,
  `docs/PROJECT_STATUS.md`, `docs/DEPLOYMENT.md`, `README.md`

No migration file was changed, and no schema version was altered.

## E. Migration safety implementation

| Control | Implementation |
| --- | --- |
| Unique, ordered versions | `discoverMigrations` requires `NNN_name.sql`, versions 1..N, no duplicate, no gap |
| History | `schema_migrations` written in the migration transaction |
| Drift detection | SHA-256 per file, compared on every start |
| Legacy adoption | one-time backfill for databases migrated before this runner, refusing if a file is missing |
| Newer schema | `schema_version_unknown`, or `migration_file_missing` when history proves a file was removed |
| Atomicity | one transaction per migration covering SQL, history and `user_version` |
| Concurrency | `migrate.lock`, live owner wins, dead owner on this host reclaimed |
| Pre-upgrade backup | Phase 2.1 CLI create + independent verify, required when `user_version > 0` |
| Production guard | `SF_MIGRATION_BACKUP=off` ignored when `NODE_ENV=production` |
| Post-upgrade validation | required tables, `quick_check`, `foreign_key_check`, version |
| Startup failure | `index.js` logs code, message and failing file, then exits 1 before `listen` |

## F. Backup and recovery validation

- The runner calls the real CLI, not a stub, in production and in the live check
  below. The tests inject a fake runner to stay fast and to simulate failures.
- A backup failure (`migration_backup_failed`) and an unverified artifact
  (`migration_backup_unverified`) both abort before the first statement.
- A failing upgrade leaves the previous schema intact; recovery is the Phase 2.1
  restore, documented in
  [PHASE-2.3-DATABASE-MIGRATION-SAFETY.md](PHASE-2.3-DATABASE-MIGRATION-SAFETY.md)
  section 7.
- Live check on a copy of the development database (v9, 4 users, 43 incidents, 175
  audit rows):

```
from 9, to 10, duration 2873 ms (includes backup create + verify child processes)
backup: app-...-pre-migration-<id>.sfbk, 1,851,523 bytes, header "SFBK"
before: users 4, incidents 43, audit 175, version 9, foreign_key_check 0
after:  users 4, incidents 43, audit 175, version 10, foreign_key_check 0
dataPreserved: true, auditDelta: 0, new column present: true
```

## G. Data integrity results

- A failing second `ALTER TABLE` rolled back the first one; the table kept only its
  original column and the version stayed at the previous number.
- `PRAGMA user_version` changes are transactional with the migration.
- After a successful upgrade, `quick_check` is `ok` and `foreign_key_check` is empty.
- Record counts, organization ownership and audit rows survive the upgrade
  unchanged in the preservation test.

## H. Tenant isolation results

The preservation test seeds two organizations (2 users in `org_a`, 1 in `org_b`, one
incident each, one audit row in `org_a`) and applies a real tenth migration:
per-organization counts are unchanged, the audit row stays with `org_a`, and no row
appears under `org_b`. The runner adds no cross-organization query.

## I. Actual test counts

```
npm test                     253 tests, 249 passed, 4 skipped, 0 failed
  migration-safety.test.mjs   16 tests, 16 passed
backup + hardening suites     24 + 17 tests, all passing (unaffected)
npx playwright test           92 passed (frontend untouched)
npm run typecheck             clean
npm run build                 success
npm run scan:secrets          clean
npm audit --omit=dev          0 vulnerabilities
```

The four skips are the PostgreSQL and Redis cases plus two POSIX-only file-mode
tests, all pre-existing.

The 16 migration tests: fresh apply, no-op re-run, malformed directory (duplicate,
gap, bad name, empty, missing), newer schema refusal, rollback on failure, checksum
drift, missing file, legacy adoption, lock contention and stale reclaim, pre-upgrade
backup and backup failure, production vs development skip switch, data and tenant
preservation across an upgrade, upgrade from every prior version, invalid schema
rejection, status helper, and plan ordering.

## J. Performance measurements

| Operation | Measured |
| --- | --- |
| Fresh database, 9 migrations | 61.6 ms |
| Restart with nothing pending (discover, reconcile, validate) | 2.6 ms |
| Upgrade v9 to v10 with encrypted backup and verification | 2.87 s, dominated by the two backup child processes |

No durability setting was changed to obtain these numbers.

## K. Remaining risks

- The lock is filesystem based: correct for one host, unsupported over a network
  filesystem.
- No down migrations; recovery is a restore, which loses writes made after the
  backup.
- Checksums detect drift, not a determined attacker who can rewrite both the file
  and the history row.
- Structural validation does not prove product-level correctness of a migration.
- The pre-migration backup pauses the upgrade for roughly the duration of a full
  database copy plus encryption.
- PostgreSQL migrations in the repository are not executed and not covered.
- The pre-migration snapshot is plaintext during encryption, per Phase 2.1.

## L. Next phase

Phase 2.4: external audit-chain checkpoints. Not started.

## M. Final verdict

**PHASE 2.3 COMPLETE.**

Evidence: version discovery rejects duplicates, gaps and bad names before execution
(3 tests); each migration is atomic with its history row and version bump, proven by
a mid-file failure that rolled back the earlier statement (1 test); a checksum
mismatch and a deleted file are both refused (2 tests); a database from a newer
build is refused (1 test); a live lock blocks a second migrator and a dead one is
reclaimed (1 test); an upgrade of a database with data takes a verified backup and
aborts if it fails (1 test); production ignores the development skip switch (1
test); data, tenant ownership and audit rows survive a real upgrade (1 test); an
invalid resulting schema is rejected (1 test); the status helper and plan ordering
are covered (2 tests); the fresh apply and no-op paths are covered (2 tests). The
full suite and the frontend suite pass, and a real v9 to v10 upgrade on a copy of the
development database produced a verified SFBK artifact with all data intact.

Limitations that remain are inherent to a single-host SQLite deployment rather than
unfinished work: no distributed lock, no down migrations, and a full-copy pause for
the pre-migration backup.
