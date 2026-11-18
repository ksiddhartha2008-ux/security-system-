# Phase 2.3 audit: database migration safety (SF-DB-02)

Audit performed: 18 November 2026 against commit `3f89007`, before any change of
this phase. The code quoted here is the state that was audited.
Finding: SF-DB-02, schema migrations are applied without validation, locking or a
recoverable failure path.
Severity: High. A failed or interrupted migration can leave a schema that starts but
misbehaves, and two processes can migrate at the same time.

## 1. What was inspected

| File | Why |
| --- | --- |
| `backend/src/db.js` | The migration function and the only connection |
| `backend/src/migrations/001_init.sql` … `009_password_reset.sql` | Every migration, statement by statement |
| `backend/src/migrations/postgres/001_schema.sql` | A second, unused dialect; checked for accidental discovery |
| `backend/src/index.js` | Startup order, failure handling |
| `backend/src/seed.js` | Second caller of `migrate()` |
| `backend/src/services/database/hardening.js` | Pragmas and startup validation added in Phase 2.2 |
| `backend/src/services/backup/*` | Phase 2.1 create, verify and restore |
| `backend/tests/*.mjs` | Existing coverage, especially the suites that call `migrate()` |
| `scripts/trishield-firewall-check.mjs` | A script that migrates its own database |
| `docs/DEPLOYMENT.md`, `docs/remediation/BACKUP_RECOVERY_GUIDE.md` | Documented upgrade procedure |

Runtime: Node 24.20.0, `node:sqlite` 3.53.4.

## 2. Migration lifecycle as the code behaved

```
index.js: migrate()
  current = PRAGMA user_version
  if current < 1: db.exec(001_init.sql); PRAGMA user_version = 1
  if current < 2: db.exec(002_mfa.sql);  PRAGMA user_version = 2
  ...
  if current < 8: db.exec(008_email_verification.sql); PRAGMA user_version = 8
  if current < 9: BEGIN IMMEDIATE; db.exec(009...); PRAGMA user_version = 9; COMMIT
```

Observations, verified in the repository and with runtime probes:

- Versions 1 to 8 ran through `db.exec(sql)` with **no transaction**, then
  `PRAGMA user_version = N`. A statement that failed midway had already applied the
  earlier statements of that file, and the version was not bumped, so the next start
  re-ran the whole file and hit "duplicate column" errors.
- Version 9 was wrapped in `BEGIN IMMEDIATE` / `COMMIT` with a rollback, added in
  Phase 2.1. It was the only transactional migration.
- `PRAGMA journal_mode = WAL` and `PRAGMA foreign_keys = ON` live inside
  `001_init.sql`. Runtime probes show both are harmless inside a transaction when the
  connection already set them, but the `foreign_keys` assignment would be a silent
  no-op on a connection that had not.
- Migrations were discovered by editing `db.js` by hand: no directory scan, no
  duplicate detection, no gap detection, no checksum, no history beyond
  `user_version`.
- A database with `user_version` greater than the build's latest version was
  silently accepted: every `if (current < N)` was false and the application started
  against an unknown, newer schema.
- Two processes starting together both read the same `user_version` and both ran
  the same file. `busy_timeout` serialises individual statements, not the sequence.
- No pre-migration backup. Phase 2.1's encrypted backup existed but was never
  invoked from the startup path.
- No schema validation after migrating: no table check, no `foreign_key_check`, no
  `quick_check`.
- `migrate()` was called from `index.js` before `listen()`, so a throw did stop the
  server, but with a raw stack trace and no indication of which migration failed.
- `003_security.sql` contains `DELETE FROM sessions;` — a destructive statement with
  no backup in front of it.

## 3. Requirement classification

| Requirement | Status | Evidence |
| --- | --- | --- |
| Unique, deterministic migration versions | PARTIALLY IMPLEMENTED | File names are numbered, but nothing validates them; order comes from hand-written `if` blocks |
| Applied migrations never run twice | IMPLEMENTED BUT INSUFFICIENTLY TESTED | `user_version` gates each block; no test for a partly applied file |
| Current version verifiable | IMPLEMENTED | `PRAGMA user_version`, readable and tested indirectly |
| Migration history preserved | MISSING | Only the current number exists; no record of what ran, when, or with which checksum |
| Unknown future version rejected | MISSING | A newer database starts silently |
| Duplicate version detected | MISSING | No scan, no check |
| Missing migration file handled | MISSING | Files are read on demand; a missing file throws a raw ENOENT mid-startup |
| Transaction per migration | PARTIALLY IMPLEMENTED | Only v9 |
| Rollback on failure | PARTIALLY IMPLEMENTED | Only v9 |
| Non-transactional statements documented | MISSING | None identified or documented |
| Concurrent migration prevented | MISSING | No lock of any kind |
| Stale lock handling | NOT APPLICABLE | No lock exists |
| Backup before risky migration | MISSING | Phase 2.1 exists but is not wired in |
| Backup verified before migrating | MISSING | same |
| Failure reports the version | MISSING | Raw stack trace |
| Application refuses traffic on a bad schema | PARTIALLY IMPLEMENTED | `migrate()` runs before `listen()`, but nothing validates the schema |
| Schema validation after migration | MISSING | No checks |
| Data and tenant isolation preserved | IMPLEMENTED AND TESTED (by the migrations) | Existing suites cover isolation; no migration-specific test |
| Backup and restore remain compatible | IMPLEMENTED AND TESTED | Phase 2.1 suite and drill, unaffected so far |

## 4. Confirmed defects

1. **Partial migrations are possible for versions 1 to 8.** A failure leaves the
   file half applied and the version unchanged.
2. **No lock.** Two server processes, or a server and a script, can migrate at once.
3. **No history.** Once `user_version` is bumped, nothing records what was applied or
   whether the file changed afterwards.
4. **Edited migrations go unnoticed.** Changing an applied file has no effect on a
   migrated database, so environments drift silently.
5. **A newer database is accepted.** A rollback to an older build runs against a
   schema it does not understand.
6. **No pre-migration backup**, despite a working encrypted backup system.
7. **No post-migration validation.** A migration that "succeeds" but leaves an
   orphaned foreign key is only discovered by a later request.
8. **No migration-specific tests.** Nothing in the suite exercises failure, locking,
   version edges or data preservation across an upgrade.

## 5. Existing protections worth keeping

- `user_version` is simple, atomic with a transaction, and already understood by
  every existing database.
- Migration files are forward-only, additive in the main, and reviewed.
- Phase 2.1 provides verified encrypted backups with a stable CLI.
- Phase 2.2 hardened the connection and refuses to start on unsafe file modes.
- Startup already runs migrations before the server listens.
- Every migration is idempotent in its own file (`CREATE TABLE IF NOT EXISTS`,
  `ADD COLUMN` guarded by version), so a re-run of a *completed* version is not
  expected.

## 6. Design constraints for the repair

- Keep `user_version` as the authoritative pointer; add history and checksums
  beside it, not a competing system.
- One transaction per migration, covering the SQL, the version bump and the history
  row.
- A lock that never overrides a live process, and reclaims a dead one on the same
  host.
- A verified Phase 2.1 backup before touching a database that already holds data,
  with an explicit development escape hatch that production ignores.
- Validation after migration: required tables, `quick_check`, `foreign_key_check`,
  version match.
- A failure must name the migration and leave the database at the previous version.

## 7. What this audit did not cover

- PostgreSQL: `backend/src/migrations/postgres/` is not executed by this
  application and is out of scope.
- A true multi-host deployment: the lock is filesystem based, which is correct for
  the single-host SQLite topology this application has.
- Down migrations: none exist, and none are proposed; recovery is restore from a
  verified backup.

Implementation and results: [PHASE-2.3-DATABASE-MIGRATION-SAFETY.md](PHASE-2.3-DATABASE-MIGRATION-SAFETY.md)
and [PHASE-2.3-DATABASE-MIGRATION-REPORT.md](PHASE-2.3-DATABASE-MIGRATION-REPORT.md).
