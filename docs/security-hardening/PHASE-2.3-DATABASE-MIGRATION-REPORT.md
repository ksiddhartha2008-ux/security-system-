# Phase 2.3 report: database migration safety (SF-DB-02)

## A. Executive summary

| Field | Value |
| --- | --- |
| Phase | 2.3, database migration safety |
| Finding | SF-DB-02 (High) |
| Final status | **PHASE 2.3 COMPLETE** |
| Tests | 21 migration tests; full suite 258 tests, 254 passed, 4 skipped, 0 failed |
| Live upgrade | v9 to v10 on a copy of the development database, verified encrypted backup, data intact |

## B. Initial audit findings

[PHASE-2.3-DATABASE-MIGRATION-AUDIT.md](PHASE-2.3-DATABASE-MIGRATION-AUDIT.md),
written against `3f89007`. Confirmed: versions 1 to 8 ran without a transaction; no
lock; no history or checksum; a newer database was silently accepted; no
pre-migration backup despite Phase 2.1; no schema validation; no migration tests.
Version 9 was the only transactional file. `003_security.sql` deletes every session
by design.

## C. Architecture decisions

- `PRAGMA user_version` stays the authoritative schema pointer, atomic with each
  migration transaction.
- `schema_migrations` adds history, checksum and provenance beside it, written in the
  same transaction, never a competing version source.
- One transaction per migration: SQL, history row and version bump commit together or
  not at all.
- A filesystem lock with pid, host and timestamp for the single-host deployment; no
  distributed lock is introduced.
- A verified Phase 2.1 backup before any upgrade of a database that already holds
  data, invoked through the backup CLI, which is the public interface of the same
  implementation, then verified again independently.
- Two-tier validation: structure on every start, integrity and foreign-key scans after
  an upgrade.
- No down migrations: recovery is a restore.

## D. Legacy baseline strategy

A database created before this runner has no history table. On first start the runner
verifies that files exist for every version up to `user_version`; if one is missing it
refuses and writes nothing. Otherwise it inserts one row per version with the current
file checksum, `origin = 'adopted-legacy'`, the adoption timestamp and zero duration,
inside a transaction. The checksum is explicitly a reference from the adoption moment
onward, not evidence about the historical file, and the documentation says so.

An existing history table from the earlier build is upgraded in place with an `origin`
column defaulting to `adopted-legacy`, because every row in it came from adoption.

Evidence: the development database (version 9, 51 tables) adopted nine rows once,
logged it, and the next start wrote nothing and reported `schema v9 is current`.

## E. Migration history and checksums

| version | name | checksum | applied_at | duration_ms | origin |
| --- | --- | --- | --- | --- | --- |

- Fresh migration: `origin = 'applied'`, real duration.
- Adopted legacy row: `origin = 'adopted-legacy'`, duration 0.
- Checksums are SHA-256 over the file bytes; an edited applied migration fails with
  `migration_checksum_mismatch`.
- History that disagrees with `user_version` fails with `migration_history_mismatch`.
- A recorded version whose file is gone fails with `migration_file_missing`.
- A schema from a newer build fails with `schema_version_unknown`.

## F. Transaction safety

```
BEGIN IMMEDIATE
  <migration SQL>
  INSERT INTO schema_migrations (...) VALUES (..., 'applied')
  PRAGMA user_version = N
COMMIT
```

Runtime probes on `node:sqlite` 3.53.4: DDL is transactional (a failed second
`ALTER TABLE` rolled back the first), `user_version` commits or rolls back with the
transaction, and `PRAGMA journal_mode = WAL` inside a transaction is a harmless no-op
when the connection is already WAL. `foreign_keys` is configured before the
transaction, so the statement inside `001_init.sql` is not relied on. No migration
contains `VACUUM`, `ATTACH` or a PRAGMA that must run outside a transaction.

## G. Lock implementation

`migrate.lock` in the database directory, mode 0600, containing pid, host and
timestamp, created atomically through a flushed temporary file and a hard link.

| Situation | Behaviour |
| --- | --- |
| Live pid on this host | Refuse with `migration_in_progress`, whatever the age |
| Dead pid on this host | Validate the record, reclaim atomically, log the reclaim |
| Another host | Refuse with `migration_lock_foreign_host`, never reclaim |
| Malformed, or missing pid, host or timestamp | Refuse with `migration_lock_unverifiable` |
| Unreadable, symbolic link or directory | Refuse, do not follow and do not delete |
| Current process finishes or fails | Release in `finally`, only the lock it created |

The 30 minute reclaim of foreign-host and unparseable locks described in the first
revision of this report is removed; it was a fail-open path. Manual recovery is in
[MIGRATION-LOCK-RECOVERY.md](./MIGRATION-LOCK-RECOVERY.md).

SQLite's own `BEGIN IMMEDIATE` is the second layer: even a lock bypassed by hand
cannot produce two concurrent writers.

## H. Backup verification

1. `backup.mjs --source <db> --out-dir <BACKUP_DIR> --label pre-migration`
2. Require a reported path and digest.
3. `backup.mjs --verify --backup <artifact>` and require `"ok": true`.
4. Only then apply migrations.

A missing keyring, a failed create or a failed verify aborts before the first
statement. `SF_MIGRATION_BACKUP=off` is a development-only switch, documented in
`.env.example`, ignored in production. A fresh database takes no backup.

## I. Schema validation

Tables, critical columns (`users.password_hash`, `users.mfa_secret`,
`users.email_verified`, `sessions.csrf_hash`, `audit_logs.prev_hash`, `audit_logs.hash`,
`schema_migrations.origin`, and the rest of `REQUIRED_COLUMNS`), required indexes
(`idx_users_org`, `idx_audit_org`, `idx_audit_org_created`, `idx_incidents_org`), the
explicitly empty trigger list (this schema defines none), `PRAGMA foreign_keys = 1`,
`user_version`, and after an upgrade `quick_check` plus `foreign_key_check`.

Dropping `idx_users_org` makes the next start fail with `schema_invalid` and
`stage: 'indexes'`, proven by test.

## J. Data integrity

Real upgrade of a copy of the development database with a real encrypted backup:

```
from 9 to 10, 2,873 ms including backup create and verify
artifact app-...-pre-migration-<id>.sfbk, 1,851,523 bytes, header "SFBK"
before: users 4, incidents 43, audit 175, foreign_key_check 0
after:  users 4, incidents 43, audit 175, foreign_key_check 0, new column present
```

Every prior schema version (0 to 8) upgrades cleanly to 9 with a seeded organization
and user surviving, and `foreign_key_check` empty each time.

## K. Tenant isolation

Two organizations seeded (2 users in `org_a`, 1 in `org_b`, an incident each, an audit
row in `org_a`), then a real tenth migration applied: counts and ownership unchanged,
the audit row stays in `org_a`, none appears under `org_b`.

Migration 003's `DELETE FROM sessions` is tested on an isolated database built to
version 2: the session row disappears, the user and organization remain.

## L. Files changed

Created:

- `backend/src/services/database/migrations.js`
- `backend/tests/migration-safety.test.mjs`
- `docs/security-hardening/PHASE-2.3-DATABASE-MIGRATION-AUDIT.md`
- `docs/security-hardening/PHASE-2.3-DATABASE-MIGRATION-SAFETY.md`
- `docs/security-hardening/PHASE-2.3-DATABASE-MIGRATION-REPORT.md`

Modified:

- `backend/src/db.js`, `backend/src/index.js`
- `.env.example` (SF_MIGRATION_BACKUP)
- `README.md`, `docs/DEPLOYMENT.md`, `docs/SECURITY.md`, `docs/PROJECT_STATUS.md`,
  `docs/security-hardening/{BASELINE-AUDIT,REMEDIATION-ROADMAP}.md`

No migration file was edited and no schema version was changed.

## M. Actual test results

```
npm test                     258 tests, 254 passed, 4 skipped, 0 failed
  migration-safety.test.mjs   21 tests, 21 passed
npx playwright test           92 passed (frontend untouched)
npm run typecheck             clean
npm run build                 success
npm run scan:secrets          clean
npm audit --omit=dev          0 vulnerabilities
```

The 21 migration tests: fresh apply; no-op re-run; malformed directory (duplicate,
gap, bad name, empty, missing); newer schema refusal; mid-file failure rollback;
checksum drift; missing file; legacy adoption; adoption provenance; history/version
mismatch; lock contention, foreign-host lock and dead-owner reclaim; pre-upgrade
backup and backup failure; development skip switch versus production; data and tenant
preservation; upgrade from every prior version; 003 session deletion; missing index
validation; invalid schema rejection; fresh database without a backup plus the real
backup runner failing closed with no key; status helper; plan ordering.

## N. Performance measurements

| Operation | Measured |
| --- | --- |
| Fresh database, 9 migrations | 61.6 ms |
| Restart, nothing pending | 2.6 ms |
| Upgrade with encrypted backup and verification | 2.87 s |
| Lock wait when free | not measurable; the lock is acquired once and released in `finally` |

Durability settings were not changed to obtain these numbers.

## O. Remaining risks

- The lock is filesystem based: correct for one host, unsupported over a network
  filesystem.
- No down migrations; recovery is a restore, which loses writes after the backup.
- Checksums detect drift, not an attacker who rewrites both the file and the history
  row.
- Structural validation proves shape, not product semantics.
- The pre-migration backup pauses the upgrade for a full copy plus encryption.
- PostgreSQL migrations in the repository are not executed and not covered.
- The pre-migration snapshot is plaintext during encryption, per Phase 2.1.
- Migration 003 signs every user out by design; that is intended behaviour, tested in
  isolation rather than against live data.

## P. Next phase

Phase 2.4: external audit-chain checkpoints. Not started.

## Final verdict

**PHASE 2.3 COMPLETE.** Every confirmed audit finding now has code and a test:
partial migrations (transaction rollback), concurrent execution (lock plus
`BEGIN IMMEDIATE`), missing history (table with checksum and provenance), missing
checksum validation (drift test), unknown future versions (refusal test), no verified
pre-migration backup (create plus verify, production cannot skip), missing schema
validation (tables, columns, indexes, triggers, foreign keys, integrity) and missing
migration tests (21 cases, including an upgrade from every prior version and the
destructive 003 behaviour on an isolated database).

The limits that remain are properties of a single-host SQLite deployment, not
unfinished work: no distributed lock, no down migrations, and a full-copy pause for
the backup.
