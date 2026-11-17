# Phase 2.2 report: database at-rest hardening

## A. Executive summary

| Field | Value |
| --- | --- |
| Phase | 2.2, database at-rest hardening |
| Finding | SF-DB-01 |
| Severity | High (stolen volume or disk), Medium (trusted host) |
| Final status | **PHASE 2.2 PARTIALLY COMPLETE** |

Every application-level control this runtime supports is implemented and tested.
The database file itself is **not** encrypted by the application: `node:sqlite`
3.53.4 has no cipher codec and SQLCipher cannot be loaded as an extension. That part
of the finding is **BLOCKED** and delegated to host volume encryption, which is
**UNVERIFIED** here because no production host or elevated BitLocker/LUKS query is
available on this machine.

## B. Initial audit

The audit is [PHASE-2.2-DATABASE-AUDIT.md](PHASE-2.2-DATABASE-AUDIT.md), written
before any change. Confirmed weaknesses:

1. Plaintext database and WAL, openable by any SQLite client.
2. File and directory modes left to the umask; no chmod anywhere.
3. `temp_store` default, so sorts could spill plaintext to the OS temp directory.
4. `secure_delete` off, so old row images survived in free pages.
5. No checkpoint on shutdown; a populated WAL remained after a clean stop.
6. No verification command and no statement of the encryption state.
7. MFA TOTP secrets stored in plaintext (recorded, not changed here).

Existing protections kept: every credential already hashed (scrypt or SHA-256), IP
vault already AES-256-GCM with an external key, parameterized SQL, tenant scoping,
encrypted backups.

## C. Architecture decision

| Option | Finding | Decision |
| --- | --- | --- |
| SQLCipher in `node:sqlite` | No codec, no `cipher_version`, no compile option, `ATTACH ... KEY` leaves a plaintext file | **BLOCKED** |
| `better-sqlite3-multiple-ciphers` | Bundles SQLCipher, Node >= 22, but replaces the driver, every test helper and the backup validation path, and needs native binaries | Deferred to its own phase; not attempted |
| Host volume encryption (BitLocker, LUKS, encrypted cloud disk) | Covers database, WAL, SHM, temp files and evidence at once; no schema change | **Selected** for at-rest confidentiality, verification UNVERIFIED here |
| Application field encryption | Only where a value must be recovered; already used for the IP vault | Kept as is; MFA secret flagged as a follow-up |

The report and the CLI say "the file is plaintext, the volume must protect it".
Nothing claims database-level encryption.

## D. Database protection

- **Modes**: directory 0700, database, WAL, SHM and journal 0600, applied at open
  and at close. In production a POSIX host that stays wider than that refuses to
  start (`database_permissions_unsafe`). Windows: Node cannot set ACLs, so the
  module says so and documents `icacls`.
- **WAL and SHM**: same modes, checkpointed with `PRAGMA wal_checkpoint(TRUNCATE)`
  on SIGINT/SIGTERM through `closeDatabase()`; a clean stop leaves an empty or
  absent WAL.
- **Temporary files**: `PRAGMA temp_store = MEMORY`; the Phase 2.1 staging
  directory is 0700 and shredded; no temp path comes from request input.
- **Deleted content**: `PRAGMA secure_delete = ON`, verified by scanning the file
  for a deleted value (absent with the pragma, present in a control database).
- **Schema trust**: `PRAGMA trusted_schema = OFF`, so a tampered schema cannot run
  SQL during statement preparation.
- **Durability**: `synchronous` stays at the SQLite default FULL; it was not lowered
  for benchmarks.

## E. Key management

- No database key exists, because there is no database encryption. Inventing
  `DATABASE_ENCRYPTION_KEY` and a no-op cipher would be theatre.
- The two real keys stay separate and outside the database:
  `BACKUP_ENCRYPTION_KEY(S)`/`BACKUP_KEY_FILE` for artifacts, `SF_IP_VAULT_KEYS`
  for vault values.
- Volume keys are the platform's: BitLocker recovery key or LUKS header backup in
  the secret store. Rotation is the platform command, documented in
  `docs/DEPLOYMENT.md`.
- No new environment variable was added. `.env.example` is unchanged for this
  phase.

## F. Migration

- No schema migration: pragmas and modes only, `user_version` stays 9.
- Existing records, indexes, constraints, triggers and audit chain are untouched.
- Rollback is a code revert; the database stays readable because nothing about the
  file format changed.
- Recommended but not automatic for an existing deployment: one maintenance-window
  `VACUUM` so pages freed before this phase are rebuilt. Automatic vacuuming on
  startup would rewrite a production file without an operator decision.

## G. Backup compatibility

- `createBackup`, `verifyBackup` and `restoreBackup` were re-run against a hardened
  database: create 86.7 ms, verify `ok` with schema 9, restore 59.5 ms, counts and
  integrity match.
- Restore drill: 15/15.
- The restored live file is plaintext, as documented; only the artifact is
  encrypted.
- Artifact key and volume key are separate secrets, and the docs say which is
  needed where.

## H. File changes

Created:

- `backend/src/services/database/hardening.js`
- `backend/scripts/db-security-check.mjs`
- `backend/scripts/db-bench.mjs`
- `backend/tests/database-hardening.test.mjs`
- `docs/security-hardening/PHASE-2.2-DATABASE-AUDIT.md`
- `docs/security-hardening/PHASE-2.2-DATABASE-AT-REST.md`
- `docs/security-hardening/PHASE-2.2-DATABASE-AT-REST-REPORT.md`

Modified:

- `backend/src/db.js` (hardened pragmas, private data directory, mode enforcement,
  `closeDatabase`)
- `backend/src/index.js` (checkpointing shutdown)
- `package.json` (`db:check`)
- `docs/SECURITY.md`, `docs/DEPLOYMENT.md`, `docs/PRODUCTION_SECURITY_CHECKLIST.md`,
  `docs/PROJECT_STATUS.md`, `docs/data-protection/README.md`, `README.md`,
  `docs/security-hardening/{BASELINE-AUDIT,REMEDIATION-ROADMAP}.md`

Deleted: none.

## I. Test results

```
npm test              237 tests, 233 passed, 4 skipped, 0 failed
                      (skips: PostgreSQL, Redis, and two POSIX-only mode tests)
npm run typecheck     clean
npm run build         success (45 s)
npm run scan:secrets  clean
npm audit --omit=dev  0 vulnerabilities in backend and frontend
npm run security:db-check  overall ATTENTION, 0 FAIL, applicationEncryption BLOCKED, hostVolume UNVERIFIED
npm run backup:drill  15/15 checks
```

New tests: 17 in `backend/tests/database-hardening.test.mjs` — pragmas, deleted row
absent, updated value absent, in-memory temp store, real modes, real chmod fix,
production refusal with injected modes, Windows reporting, statused report with
BLOCKED/UNVERIFIED, Windows NOT APPLICABLE, startup validation, production startup
refusal, malformed backup keyring refusal, private staging directory, large WAL
with repeated close, clean close, and backup/restore compatibility.

## J. Performance

`node backend/scripts/db-bench.mjs 5000`, medians of three alternating rounds:

| Metric | Baseline | Hardened | Change |
| --- | --- | --- | --- |
| Open | 7.68 ms | 7.18 ms | noise |
| 5,000 inserts | 18.27 ms | 15.48 ms | noise |
| 5,000 updates | 31.56 ms | 33.95 ms | +7.6% |
| Delete 1,000 | 10.31 ms | 7.86 ms | noise |
| Sorted read 200 | 6.12 ms | 6.68 ms | noise |
| WAL checkpoint | 9.14 ms | 13.44 ms | +47% (about 4 ms) |
| File size | 2,310,144 B | 2,310,144 B | 0 |
| Backup / restore | — | 86.7 / 59.5 ms | 1.8 MB database |

The measurable cost is overwriting old pages on update and checkpoint. At this
application's scale it is milliseconds per thousand writes.

## K. Remaining risks

1. The database, WAL and SHM are plaintext at rest. A copied volume or a stolen
   disk yields the workspace unless the volume is encrypted.
2. Volume encryption status is UNVERIFIED here; an operator must confirm it.
3. Windows ACL enforcement is documentation, not code.
4. Pages freed before this phase may still hold old images until reused or
   vacuumed; a maintenance `VACUUM` is recommended.
5. MFA TOTP secrets are plaintext in the database.
6. Evidence files and any other data beside the database are outside this phase.
7. Deletion and overwrite cannot be guaranteed on SSDs, journaling filesystems or
   copy-on-write storage.
8. The Phase 2.1 staging snapshot is plaintext for the duration of encryption.
9. `temp_store=MEMORY` increases memory use for very large sorts; the application
   has no query that sorts the whole event table, but a future report might.
10. File encryption remains unavailable until the driver changes.

## L. Next phase

Phase 2.3: database migration safety. Not started; this phase added no migration
because none was needed.

## M. Final verdict

**PHASE 2.2 PARTIALLY COMPLETE.**

Evidence for the completed part: pragmas applied on every open and asserted by
test; deleted and updated values proven absent from the file by raw scans with a
control; private modes enforced, a private staging directory created, and a
production startup refusal exercised; checkpoint on shutdown verified over a large
WAL and made safe against a repeated close and a repeated signal; in-memory temp
storage asserted; backup, verify and restore re-run against a hardened database;
restore drill 15/15; full suite 232 passing; `security:db-check` reporting the true
encryption state with explicit statuses.

Evidence for the incomplete part: `PRAGMA cipher_version` is empty,
`compile_options` contains no codec, and a file attached with `KEY` still starts
with `SQLite format 3`. No host volume could be inspected, so host encryption is
UNVERIFIED. The honest statement is: plaintext database, hardened filesystem
behaviour, encrypted backups, and a volume requirement the operator must satisfy.
