# Phase 2.1 audit: encrypted database backups (SF-BKP-01)

Audit performed: 17 November 2026, against commit `58f9bc3`.
No code was changed during this audit.
Finding: SF-BKP-01, database backups are not encrypted.
Severity: High if a backup leaves the host, Medium while it stays on it.

## 1. What was inspected

| File | Why |
| --- | --- |
| `backend/scripts/backup.mjs` | The only backup implementation: create, verify, restore, prune, CLI |
| `backend/tests/backup.test.mjs` | The only backup tests: five cases |
| `backend/src/db.js` | SQLite open mode, WAL, `PRAGMA busy_timeout`, singleton connection |
| `backend/src/migrations/001_init.sql`, `003_security.sql` | `audit_logs` shape and hash columns |
| `backend/src/lib/audit.js` | Hash chaining, system chain, failure behaviour |
| `backend/src/index.js` | Static mounts, `/api` middleware, whether backups are reachable over HTTP |
| `backend/src/lib/auth.js`, `backend/src/routes/settings.js` | Admin authorization surface, absence of backup routes |
| `.gitignore`, `backend/package.json`, root `package.json` | Whether backups are committed, which scripts exist |
| `docs/DEPLOYMENT.md`, `docs/remediation/BACKUP_RECOVERY_GUIDE.md`, `docs/data-protection/README.md` | Documented behaviour to compare against the code |
| `demo/secureflow-demo.db` | The fixture the tests use |

SQLite runtime: Node 24.20.0 with `node:sqlite` 3.53.4.

## 2. Existing lifecycle, as the code actually behaves

```
live DB (WAL)
  -> new DatabaseSync(source)            read-write handle
  -> PRAGMA wal_checkpoint(TRUNCATE)     flushes WAL into the main file
  -> VACUUM INTO '<outDir>/<name>.db'    consistent snapshot, plaintext, in the backup directory
  -> PRAGMA integrity_check              on the snapshot
  -> SHA-256 sidecar                     written after the snapshot
  -> retention                           mtime sorted, pattern ^<source>-.*\.db$, delete beyond keep
  -> restore                             sidecar + integrity check, stage, rename target, rename stage
```

Backups are published by `VACUUM INTO` directly into the destination directory. The
file is readable while it is being written, and it is a complete plaintext copy of
the database.

## 3. Requirement classification

| Requirement | Status | Evidence |
| --- | --- | --- |
| Safe SQLite snapshot | IMPLEMENTED AND TESTED | `VACUUM INTO` after a WAL checkpoint; `backup.test.mjs` restores and compares counts |
| Consistent under concurrent writes | PARTIALLY IMPLEMENTED | `VACUUM INTO` is transactional, but there is no test that writes during a backup, and no lock prevents two backups from running at once |
| WAL handling | PARTIALLY IMPLEMENTED | `wal_checkpoint(TRUNCATE)` before the snapshot; a restore leaves the target's `-wal` and `-shm` files in place, so stale WAL pages can be applied to the restored file |
| Authenticated encryption | MISSING | No cipher anywhere in the script |
| Encryption key management | MISSING | No key variable, no key file, no validation, no rotation |
| Key external to database and backups | MISSING | Not applicable yet: no key exists |
| Versioned backup format | MISSING | The artifact is a bare SQLite file with no header or metadata |
| Integrity verification | IMPLEMENTED BUT INSUFFICIENTLY TESTED | `PRAGMA integrity_check` plus a sidecar; only the happy path and a rewritten sidecar are tested |
| Tamper detection | PARTIALLY IMPLEMENTED | A modified file is caught only while the sidecar is untouched; an attacker who can write both files recomputes the hash |
| Atomic publication | MISSING | The plaintext file is visible in its final path before the checksum exists; a crash leaves a partial `.db` that the retention pattern treats as a backup |
| Temporary plaintext handling | MISSING | The plaintext snapshot is written to the backup directory itself, not to a restricted staging path |
| Backup download security | NOT APPLICABLE | No route serves `backups/`; `index.js` mounts only `frontend/dist`. Nothing to harden, but this must stay true |
| Restore authorization | PARTIALLY IMPLEMENTED | A CLI only, no HTTP path; `--force` replaces any existing file, including the live database, and the pre-restore copy keeps the old file readable and unencrypted |
| Restore safety (destination, WAL, permissions) | PARTIALLY IMPLEMENTED | Refuses an existing target without `--force`, stages and integrity checks; misses WAL/SHM removal, fsync, and permission preservation |
| Retention and pruning | IMPLEMENTED BUT INSUFFICIENTLY TESTED | Count based, mtime sorted, deletes the sidecar; can delete any file matching the broad pattern, has no notion of "valid backup", and runs without a lock |
| Audit logging | MISSING | No backup, restore, verify or prune event is recorded anywhere |
| Restore drill | PARTIALLY IMPLEMENTED | A rehearsal is described as done in `BACKUP_RECOVERY_GUIDE.md`, but no script or artifact in the repository reproduces it |
| Secret hygiene in logs | IMPLEMENTED | The CLI prints path, checksum and size only; no database content |
| Documentation of encryption and keys | MISSING | `BACKUP_RECOVERY_GUIDE.md` says "Encryption at rest: NOT IMPLEMENTED" |

## 4. Confirmed weaknesses

1. **Every backup is a plaintext copy of the whole database.** It contains password
   hashes, live session hashes, the audit chain, events, evidence metadata and the
   encrypted IP vault rows. A single copied file defeats the application's own
   access controls.
2. **The plaintext snapshot is created inside the destination directory.** It is
   world-readable according to the process umask, exists before any verification,
   and stays there if the process dies between `VACUUM INTO` and the sidecar.
3. **The sidecar is not authentication.** `verifyBackup` trusts `${path}.sha256`
   when it exists; anyone who can modify the backup can recompute the digest. There
   is no keyed MAC or signature.
4. **No key management exists.** There is no `BACKUP_ENCRYPTION_KEY`, no key
   version, no rotation story, and no way to tell which key a backup needs.
5. **No audit trail.** Creating, verifying, restoring and pruning a backup leave no
   record, so an operator cannot tell who restored production or when.
6. **Restore can roll forward stale WAL.** `restoreBackup` replaces `target` but
   leaves `target-wal` and `target-shm`. SQLite will replay that WAL into the
   restored file, which can silently reintroduce old rows or corrupt the result.
7. **Publication is not atomic.** There is no temp file plus rename, no fsync, and
   no protection against two concurrent backup runs pruning each other's output.
8. **Retention can delete the only good backup.** It sorts by mtime and keeps the
   newest `keep` files by name pattern, without checking that they are readable or
   complete, and without excluding a file that is still being written.
9. **The retention pattern is broad.** `^<source>-.*\.db$` matches any file a user
   or another tool leaves in that directory, and `rmSync` runs on whatever matches.
10. **Restore overwrites without a maintenance-mode check.** `--force` against a
    live database is a single flag away, and the pre-restore copy is another
    plaintext database in the same directory.

Existing protections worth keeping: `VACUUM INTO` gives a consistent snapshot;
`PRAGMA integrity_check` is a real check; the restore path verifies before it
touches the target; the target is staged and only then renamed; the CLI is the only
entry point, so no unauthenticated HTTP surface exists; backups are gitignored.

## 5. Design constraints derived from the audit

- AES-256-GCM with a header that is authenticated as additional data, so the key id,
  format version and creation time cannot be edited without breaking decryption.
- Keys only from the environment or a key file outside the database, the backup
  directory and Git, with a versioned keyring so old backups stay restorable.
- Plaintext snapshots only in a private staging directory, removed after use, with
  the deletion limits documented rather than overclaimed.
- One artifact per backup: `*.sfbk`, plus a `.sha256` sidecar for corruption
  detection and a small `.meta.json` with no secrets.
- Atomic publication: encrypt to a temp file in the same filesystem, fsync, rename,
  then write the sidecar, then prune.
- A lock file so two runs cannot interleave, and retention that only considers
  complete, authenticated artifacts and never the newest one.
- Restore that verifies authenticity before touching anything, removes `-wal` and
  `-shm`, keeps a pre-restore copy, and refuses to run against a live database
  without an explicit flag.
- Audit events on the existing system chain for create, verify, restore, prune and
  failures.
- Tests for every claim, and a reproducible restore drill script.

## 6. Status of this audit

Audit complete. Implementation follows in
[PHASE-2.1-ENCRYPTED-BACKUPS.md](PHASE-2.1-ENCRYPTED-BACKUPS.md); the drill is in
[BACKUP-RESTORE-DRILL.md](BACKUP-RESTORE-DRILL.md).

| Question | Answer |
| --- | --- |
| Can a copied backup be read today? | Yes. It is a plain SQLite file. |
| Can a tampered backup pass verification today? | Yes, by rewriting the sidecar. |
| Is any backup operation audited? | No. |
| Can a restore corrupt a restored database? | Yes, through a stale `-wal` beside the target. |
| Is there an HTTP path to backups? | No. |
| Is there a reproducibly executed restore drill? | No. |
