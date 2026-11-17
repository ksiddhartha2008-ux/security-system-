# Phase 2.2: database at-rest hardening (SF-DB-01)

Implemented: 17 November 2026
Finding: SF-DB-01, plaintext SQLite database with no at-rest control
Severity: High for a stolen disk or volume, Medium on a trusted host
Final status: **PARTIALLY COMPLETE** — every control this runtime can provide is
implemented and tested; encryption of the database file itself is not possible with
`node:sqlite` and is delegated to host volume encryption, which cannot be verified
from this machine.

Related documents: [audit](PHASE-2.2-DATABASE-AUDIT.md),
[report](PHASE-2.2-DATABASE-AT-REST-REPORT.md).

## 1. Executive summary

| Item | Result |
| --- | --- |
| Database file encryption by the application | **BLOCKED**: `node:sqlite` 3.53.4 has no cipher codec and cannot load SQLCipher |
| Host volume encryption | **UNVERIFIED**: a host property; commands documented, no host to inspect |
| Restrictive file modes | IMPLEMENTED, enforced at open and close, startup validation refused in production when they stay wide |
| WAL and SHM protection | IMPLEMENTED: same modes, checkpoint on clean shutdown |
| Temporary database files | IMPLEMENTED: `temp_store=MEMORY`, private staging directories |
| Deleted and updated content | IMPLEMENTED: `secure_delete=ON`, proven by raw file scans |
| At-rest status command | IMPLEMENTED: `npm run security:db-check` (alias `db:check`), explicit PASS/FAIL/WARNING/BLOCKED/UNVERIFIED statuses |
| Regression | 236 backend tests, 232 pass, 4 skipped, 0 fail |

## 2. Initial audit findings

Full detail in [PHASE-2.2-DATABASE-AUDIT.md](PHASE-2.2-DATABASE-AUDIT.md). Confirmed:

1. The database and WAL are plaintext and open with any SQLite client.
2. File and directory modes were left to the process umask; no `chmod` existed.
3. `temp_store` was the default, so large sorts could spill plaintext to the OS
   temp directory.
4. `secure_delete` was off, so deleted or updated row images could remain in free
   pages.
5. Shutdown closed the handle without a checkpoint, leaving a populated WAL.
6. Nothing verified the modes or reported the encryption state.
7. MFA TOTP secrets are recoverable plaintext in `users.mfa_secret`; recorded as a
   separate follow-up, not silently re-encrypted in this phase.

## 3. Database architecture

One process, one synchronous `DatabaseSync` connection opened in
`backend/src/db.js`, WAL journal, `foreign_keys=ON`, `busy_timeout=5000`, schema
versions 1 to 9 applied on startup, audit chain per organization. Backups are
Phase 2.1 AES-256-GCM artifacts produced from a `VACUUM INTO` snapshot.

Data classification is in the audit: passwords, session tokens, CSRF tokens, reset
and verification tokens, API keys and recovery codes are already one-way hashes;
the IP vault is already AES-256-GCM with an external key; MFA secrets and ordinary
records are plaintext.

## 4. Chosen encryption approach

### Evaluated: SQLCipher (rejected for this runtime)

`node:sqlite` is the SQLite build compiled into Node. Probes:

```
SELECT sqlite_version()         -> 3.53.4
PRAGMA cipher_version           -> no row
PRAGMA compile_options          -> 50 options, none matching cipher/codec/encrypt
ATTACH ... AS enc KEY 'secret'  -> file still starts "SQLite format 3",
                                   inserted marker readable in the file
```

SQLCipher is a fork of SQLite, not a loadable extension, so there is no supported
way to encrypt pages with this driver. Claiming otherwise would be false.

### Evaluated: `better-sqlite3-multiple-ciphers` (deferred)

A maintained fork that bundles SQLCipher (13.2.0, `engines.node >= 22`). Adopting
it means replacing the connection layer, the sync statement API surface, every test
helper that opens the database directly, and the Phase 2.1 validation path, plus a
native build or prebuilt binary on every deployment target. That is a driver
migration with its own risk profile, not an at-rest hardening step, and it was not
attempted here.

### Selected: host volume encryption plus application-level hard limits

- Volume encryption (BitLocker, LUKS, encrypted cloud disk) covers the database,
  the WAL, the SHM file, SQLite temp files and the evidence directory at once, and
  needs no schema change. It is the deployable answer for this runtime.
- The application adds what it can prove: modes 0700/0600, in-memory temp storage,
  zeroed deleted content, checkpoint on shutdown, and a production refusal when the
  modes stay wide.
- The report never says "the database is encrypted". It says the file is plaintext
  and the volume must protect it.

## 5. Encryption configuration

There is no database encryption key, because there is no database encryption. Two
keys exist and stay separate:

| Secret | Purpose | Storage |
| --- | --- | --- |
| `BACKUP_ENCRYPTION_KEY(S)` | Phase 2.1 artifact encryption | environment or `BACKUP_KEY_FILE` |
| `SF_IP_VAULT_KEYS` | IP vault field encryption | environment |

Host volume keys are managed by the OS (BitLocker recovery key, LUKS header
backup). No new environment variable was introduced by this phase; the existing
`SF_DATA_DIR` and `SF_DB_PATH` keep their meaning.

## 6. Key management

Unchanged for application keys: 32 bytes, validated, never in the database, never
in Git, never logged. For the volume key the procedure is the platform's:
store the BitLocker recovery key in the secret store, keep a LUKS header backup
offline, and never leave an unlocked volume on a shared host.

Key rotation for backups is documented in the Phase 2.1 report. Volume key rotation
is a host operation (BitLocker `manage-bde -protectors -changepassword`, LUKS
`cryptsetup luksChangeKey`) and is out of application scope.

## 7. WAL and SHM protection

- Both are created by SQLite beside the database and are chmodded 0600 at open and
  again at shutdown (`secureDatabaseFiles`).
- `PRAGMA wal_checkpoint(TRUNCATE)` runs on SIGINT/SIGTERM through
  `closeDatabase()`, so a clean stop leaves an empty or absent WAL.
- A crash leaves a WAL; that is normal SQLite recovery and the file has the same
  mode as the database.
- WAL pages are plaintext. Only volume encryption protects them at rest; this is
  stated in the report rather than implied.

## 8. Temporary file security

- `PRAGMA temp_store = MEMORY` keeps temporary b-trees in RAM. The test performs a
  500-row sort and asserts the pragma value; SQLite no longer writes
  `etilqs_*` files for sorts and temp tables.
- The Phase 2.1 snapshot directory is `mkdtemp` with mode 0700, shredded and
  removed on both paths.
- Restore decryption stages into the same private directory.
- No temporary path is derived from request input.
- The limits of deletion on SSD, journaling and copy-on-write filesystems are
  documented and not overclaimed.

## 9. Filesystem permissions

Applied at every open:

| Path | POSIX mode | Windows |
| --- | --- | --- |
| data directory | 0700 | NTFS ACL, documented |
| `secureflow.db` | 0600 | NTFS ACL |
| `-wal`, `-shm`, `-journal` | 0600 | NTFS ACL |
| backup directory | 0700 | NTFS ACL |
| key file | 0600, warning if wider | NTFS ACL |

On POSIX the server refuses to start in production if the modes remain wider than
0700/0600 after the chmod, because a database readable by another local account is
worse than a failed start. On Windows Node can only toggle the read-only bit, so
the module reports that POSIX modes do not apply and the deployment uses:

```powershell
icacls "C:\path\to\backend\data" /inheritance:r /grant:r "$env:USERNAME:(OI)(CI)F"
```

Linux:

```bash
install -d -m 700 -o secureflow -g secureflow /var/lib/secureflow
chown secureflow:secureflow /var/lib/secureflow/secureflow.db
chmod 600 /var/lib/secureflow/secureflow.db
```

Add `UMask=0077` to the systemd unit so SQLite creates every companion file
private, plus `NoNewPrivileges=true`, `PrivateTmp=true`,
`ProtectSystem=strict`, `ReadWritePaths=/var/lib/secureflow`.

## 10. Sensitive-data protection

No field storage changed. Passwords stay scrypt, tokens stay SHA-256, the IP vault
stays AES-256-GCM with its own key. `secure_delete=ON` now removes the previous
image of an updated or deleted row from the file, which matters for rotated
password hashes, closed incidents and vault references. MFA secrets remain
plaintext by design today; encrypting them needs its own key and a login-path
change, and is listed as a follow-up rather than smuggled into this phase.

## 11. Migration procedure

No schema migration was needed: every change is a connection pragma or a file
mode, and `user_version` is untouched at 9. The existing database keeps its format,
so a rollback is a code revert with no data conversion. `secure_delete` changes how
freed pages are written from the next statement onward; it does not rewrite the
file, and an old page image that already existed stays until the page is reused or
the database is vacuumed. That is why the report also recommends a one-time
`VACUUM` during a maintenance window for an existing deployment; it is not run
automatically because it rewrites the whole file.

## 12. Backup compatibility

Phase 2.1 was re-run against a hardened database: create, verify (schema 9,
integrity `ok`), restore, reopen, counts match. The restore drill still passes
15/15. The backup key and any future volume key are separate secrets, and the
documentation says so. A restored live database is plaintext, exactly like the
original; the artifact is encrypted, the restored file is protected by the volume.

## 13. Restore procedure

Unchanged from Phase 2.1 (`docs/security-hardening/BACKUP-RESTORE-DRILL.md`): stop
the application, verify the artifact, restore with `--force`, validate, start. The
new shutdown path checkpoints the WAL before the process exits, which makes a
maintenance-window restore cleaner.

## 13a. Startup validation and status command

`validateStartupSecurity` runs from `db.js` before the server listens:

| Check | Action |
| --- | --- |
| Directory exists | FAIL + refusal in production |
| Directory writable by the service account | FAIL + refusal in production |
| File modes 0700/0600 (POSIX) | chmod first; FAIL + refusal if they stay wide |
| Private staging directory can be created and removed | FAIL + refusal if the temp location is unusable |
| Backup keyring configured and loadable | WARNING when absent, FAIL when malformed, refused in production |
| Database file exists | WARNING on first start |

Development gets the same list with warnings, so Windows keeps working and the
limitation is visible instead of silent.

`npm run security:db-check` (alias `npm run db:check`) prints one entry per
requirement with an explicit status and an overall verdict that is never PASS while
a BLOCKED or UNVERIFIED requirement remains:

| Check | Expected status here |
| --- | --- |
| driver, sqliteVersion, databaseExists, schemaVersion, journalMode | PASS |
| integrity (`PRAGMA integrity_check`) | PASS |
| directoryMode, databaseMode, walMode, shmMode | PASS on POSIX, NOT APPLICABLE on Windows (ACL instead) |
| tempStore, secureDelete, trustedSchema | PASS, from the settings the application applies |
| backupConfig | PASS with a keyring, WARNING without, FAIL when malformed |
| applicationEncryption | BLOCKED: no cipher codec |
| hostVolume | UNVERIFIED |

Observed on this host: `overall: ATTENTION`, no FAIL, exit code 0. The command opens
the database read-only, changes no record, deletes nothing and prints no secret.

## 13b. Shutdown behaviour

SIGINT and SIGTERM set a single "shutting down" flag, stop accepting connections,
let in-flight requests finish, then checkpoint and close. A repeated signal logs and
returns instead of starting a second close; a five second timeout closes the
database anyway and records that it was a timeout. `checkpointAndClose` returns
`{checkpoint, closed}`; a checkpoint blocked by a reader is logged as a warning and
the WAL is replayed on the next start, never deleted by hand.

## 14. Performance measurements

`node backend/scripts/db-bench.mjs 5000`, medians of three alternating rounds on
this Windows host:

| Metric | Baseline | Hardened | Difference |
| --- | --- | --- | --- |
| Open (including pragmas) | 7.68 ms | 7.18 ms | within noise |
| 5,000 inserts | 18.27 ms | 15.48 ms | within noise |
| 5,000 updates | 31.56 ms | 33.95 ms | +7.6% |
| Delete 1,000 rows | 10.31 ms | 7.86 ms | within noise |
| Sorted read of 200 | 6.12 ms | 6.68 ms | within noise |
| WAL checkpoint | 9.14 ms | 13.44 ms | +47%, about 4 ms |
| File size | 2,310,144 B | 2,310,144 B | 0 |
| Encrypted backup | — | 86.7 ms | 1.8 MB database |
| Restore | — | 59.5 ms | |

The update and checkpoint costs are the price of overwriting old pages. At the
scale this application runs, they are a few milliseconds per thousand writes.

## 15. Security tests

`backend/tests/database-hardening.test.mjs` (17 cases, 2 POSIX-only skipped here):

1. every connection applies the hardened pragmas;
2. a deleted row is absent from the file with `secure_delete=ON`, and the control
   without it proves the pragma is what removes it;
3. an updated row's previous value is absent;
4. a 500-row sort runs with `temp_store=MEMORY`;
5. real modes are 0700/0600 on POSIX (skipped on Windows);
6. a real chmod fixes wide modes before the production check (skipped on Windows);
7. the production refusal fires on wide modes and accepts 0600 (decision logic
   exercised with an injected mode reader on every platform);
8. Windows reports that POSIX modes do not apply instead of pretending;
9. the status report states the SQLite build cannot encrypt the file;
10. a clean close checkpoints the WAL, keeps the data and passes integrity;
11. the status report uses explicit statuses, reports BLOCKED and UNVERIFIED, and
    flips to FAIL on a malformed backup key;
12. Windows marks the POSIX mode checks NOT APPLICABLE;
13. startup validation accepts a safe database and reports each check;
14. production startup refuses a missing or unwritable directory while development
    only reports it;
15. a staging directory is created private and unique;
16. a large WAL is truncated on close, a second close is reported instead of
    thrown, and Phase 2.1 create/verify/restore still work with the restored file
    plaintext as documented.

## 16. Test results

```
npm test              237 tests, 233 pass, 4 skipped, 0 fail
npm run typecheck     clean
npm run build         success
npm run scan:secrets  clean
npm audit --omit=dev  0 vulnerabilities (backend, frontend)
npm run security:db-check  overall ATTENTION, 0 FAIL, applicationEncryption BLOCKED, hostVolume UNVERIFIED
npm run backup:drill  15/15
```

The four skips are the PostgreSQL and Redis cases plus the two POSIX mode tests,
which cannot run on this Windows host. The production-refusal logic is still
covered here through the injected mode reader.

## 17. Remaining limitations

- The database, WAL and SHM files are **not encrypted by the application**. Only
  volume encryption protects them at rest.
- Volume encryption could not be verified: `manage-bde` needs elevation and the
  host is not part of this repository. Status `UNVERIFIED`.
- Windows ACLs are documented, not enforced by code.
- A one-time `VACUUM` is recommended for existing deployments so old free pages are
  rebuilt; it is not automatic.
- MFA TOTP secrets remain plaintext in the database.
- Evidence files beside the database are covered by the volume, not by this phase.
- `secure_delete` does not reach into the filesystem journal or SSD wear levelling.
- A backup snapshot is plaintext for the duration of the encryption step, as
  documented in Phase 2.1.
- `better-sqlite3-multiple-ciphers` remains the only path to file-level encryption
  and needs its own migration phase.

## 18. Deployment requirements

1. Enable volume encryption before storing real data.
2. Run the service as its own account; set `UMask=0077` in the unit.
3. Point `SF_DATA_DIR` at a directory that account owns with mode 0700.
4. Run `npm run security:db-check` after the first start; every check must be PASS
   or NOT APPLICABLE except `applicationEncryption` (BLOCKED) and `hostVolume`
   (UNVERIFIED), which the operator closes by verifying volume encryption.
5. In production the process refuses to start with world readable database files.
6. Keep the backup key and the volume recovery key in the secret store, separately.

## 19. Rollback procedure

1. Stop the service.
2. Revert the application files to the previous commit (no schema change exists).
3. The database remains readable; pragmas are per connection.
4. If a one-time `VACUUM` was run, take a Phase 2.1 backup first; the vacuum cannot
   be undone, but it does not change logical content.
5. Restart and run `npm run db:check` plus the login flow.

## 20. Final completion status

**PHASE 2.2 PARTIALLY COMPLETE.**

Implemented and tested: modes, WAL/SHM handling, in-memory temp storage, zeroed
deleted content, checkpoint on shutdown, production refusal, status command,
backup compatibility, performance measurement. Not implemented, and reported as
such: application-level encryption of the database file (BLOCKED by the driver) and
verification of host volume encryption (UNVERIFIED, no host access).
