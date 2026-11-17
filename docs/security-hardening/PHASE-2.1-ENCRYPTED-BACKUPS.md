# Phase 2.1: encrypted database backups (SF-BKP-01)

Implemented: 17 November 2026
Finding: SF-BKP-01, database backups are not encrypted
Severity: High if a backup leaves the host, Medium while it stays on it
Final status: **PHASE 2.1 COMPLETE** for the local and single host deployment this
repository supports. See section L for the evidence and the two limits that keep
it short of a multi host deployment.

## A. Executive summary

| Field | Value |
| --- | --- |
| Phase | 2.1, encrypted database backups |
| Finding | SF-BKP-01 |
| Severity | High (off host), Medium (on host) |
| Verdict | PHASE 2.1 COMPLETE |
| Encryption | AES-256-GCM, versioned envelope, authenticated header |
| Key source | `BACKUP_ENCRYPTION_KEY(S)` or `BACKUP_KEY_FILE`, never the database or the backup directory |
| Restore | CLI only, authenticity checked first, live database replaced only with `--force`, stale WAL removed |
| Tests | 24 backup tests (8 lifecycle, 16 security), 220 total backend tests, 218 pass, 2 skipped |

## B. Initial audit

The full audit, with evidence and classification per requirement, is in
[PHASE-2.1-BACKUP-AUDIT.md](PHASE-2.1-BACKUP-AUDIT.md). In short, the existing
`backend/scripts/backup.mjs` produced a consistent `VACUUM INTO` copy, ran
`PRAGMA integrity_check`, wrote a SHA-256 sidecar, pruned by count and could
restore. It also:

- wrote the plaintext snapshot directly into the backup directory;
- had no encryption, no key handling and no key version;
- trusted a sidecar that anyone who can write the backup can recompute;
- restored over a database while leaving its `-wal` and `-shm` in place;
- published with no temp file, no fsync and no lock;
- pruned by mtime over a broad name pattern, without checking completeness;
- wrote no audit record for create, verify, restore or prune.

## C. Implementation

### Encryption

- AES-256-GCM from `node:crypto`, 256-bit key, a fresh 12-byte random nonce per
  artifact, 16-byte authentication tag.
- No custom construction and no third-party crypto dependency.
- Key identifiers are `[A-Za-z0-9._-]{1,64}`.

### Backup format, version 1

```
offset  size   content
0       4      "SFBK"
4       1      format version = 1
5       1      algorithm = 1 (AES-256-GCM)
6       4      header length, uint32 big endian
10      n      header JSON: { keyId, createdAt, nonce, plaintextBytes }
...            ciphertext
end-16  16     authentication tag
```

The bytes from the magic through the end of the header are passed as additional
authenticated data, so editing the format version, algorithm, key id, creation
time or nonce invalidates the tag. The tag sits at the end so the ciphertext is
streamed in 64 KiB chunks instead of being buffered. The header contains no
database content: a key id, a timestamp, a nonce and a length.

Each artifact has two small companions, written after the artifact is published:

- `<name>.sha256`: the digest, for accidental corruption and operator tooling.
  Explicitly **not** the tamper defence; that is the GCM tag.
- `<name>.meta.json`: format, key id, timestamps, sizes, digest, schema version,
  integrity result. No key material, no data.

### Key management

| Variable | Purpose |
| --- | --- |
| `BACKUP_ENCRYPTION_KEY` | One active key, base64 or hex, exactly 32 bytes |
| `BACKUP_ENCRYPTION_KEY_ID` | Identifier stored in every artifact, default `v1` |
| `BACKUP_ENCRYPTION_KEYS` | Versioned map, `{"v1":"…","v2":"…"}`, for rotation |
| `BACKUP_KEY_FILE` | Path to the same JSON outside the database and `backups/` |
| `BACKUP_DIR` | Artifact directory, default `./backups` |
| `BACKUP_KEEP` | Complete artifacts to retain, default 7 |

Rules enforced in code:

- No key means no backup. The command fails with `backup_key_missing`; there is
  no unencrypted creation mode and no silently generated ephemeral key.
- A key that does not decode to exactly 32 bytes fails with `backup_key_invalid`.
- The key is never written to the database, an artifact, a metadata file, an
  audit row, a log line or the frontend. Only the key id appears in metadata.
- A key file readable by other accounts produces a warning, not a silent pass.
- Rotation: add the new key to `BACKUP_ENCRYPTION_KEYS`, set
  `BACKUP_ENCRYPTION_KEY_ID` to it. New artifacts use it; old artifacts keep
  their own `keyId` and remain verifiable because the old key is still in the
  ring. Retirement is an explicit edit of the keyring after every artifact under
  that key has expired or been re-encrypted.

### Atomic publication

1. A private staging directory (`mkdtemp`, 0700) receives the snapshot.
2. `VACUUM INTO` writes the snapshot, `PRAGMA integrity_check` and a `users`
   table check run on it.
3. Encryption streams into a `.part-*` file inside the destination filesystem.
4. The temp artifact is decrypted again and its length compared before publication.
5. `fsync` on the file, then `rename` onto the final name, then a directory sync
   where the platform supports it.
6. `sha256` and `meta.json` are written through temp files and renames.
7. Retention runs, then the audit event is written.

Any failure removes the temp artifact, leaves the previous backups untouched,
records `backup.create_failed` and returns a typed error. The plaintext snapshot
is overwritten with zeros and unlinked on both paths; the limits of that are in
section J.

### Verification

`verifyBackup` performs, in order: header parse (magic, version, algorithm,
header shape), key lookup by id, sidecar comparison when present, authenticated
decryption, and with `deep` (the default) a `PRAGMA integrity_check` plus a
schema check on the decrypted copy. Every failure has a stable reason:
`not_a_backup`, `unsupported_version`, `unsupported_algorithm`, `truncated`,
`length_mismatch`, `invalid_header`, `key_unavailable`, `checksum_mismatch`,
`authentication_failed`, `integrity_check_failed`, `schema_invalid`,
`unreadable`.

### Restoration

`restoreBackup` refuses to touch the target until the artifact has passed deep
verification. It then decrypts into a private staging directory, revalidates the
SQLite file, `fsync`s it, and:

- refuses an existing target without `force`;
- removes the target's `-wal` and `-shm` so old pages cannot be replayed;
- refuses to proceed when the target has a non-empty WAL unless `--allow-live` is
  passed explicitly, because that is the signature of a database in use;
- renames the existing target to `<target>.pre-restore-<timestamp>` and renames
  the restored file into place, which works on Windows as well as POSIX;
- preserves the previous file mode;
- records `backup.restore_started`, `backup.restored` or `backup.restore_failed`.

### Retention

Count based as before, but now only complete artifacts that match this backup's
own generated name, have both companions and a parseable creation time are
counted. The newest is always kept, `keep` is clamped to at least 1, temporary
and foreign files are ignored, and files are only removed from the configured
directory. Pruning is audited as `backup.pruned`.

## D. File changes

Created:

- `backend/src/services/backup/keys.js`
- `backend/src/services/backup/format.js`
- `backend/src/services/backup/encryption.js`
- `backend/src/services/backup/service.js`
- `backend/scripts/restore-drill.mjs`
- `backend/tests/backup-encryption.test.mjs`
- `docs/security-hardening/PHASE-2.1-BACKUP-AUDIT.md`
- `docs/security-hardening/PHASE-2.1-ENCRYPTED-BACKUPS.md`
- `docs/security-hardening/BACKUP-RESTORE-DRILL.md`

Modified:

- `backend/scripts/backup.mjs` (now a CLI over the service, with `--inspect`,
  `--verify`, `--restore`, `--allow-live`, `--prune-only`)
- `backend/tests/backup.test.mjs` (rewritten for encrypted artifacts)
- `package.json` (`backup`, `backup:drill`)
- `.env.example` (six backup variables, no secrets)
- `docs/remediation/BACKUP_RECOVERY_GUIDE.md`, `docs/DEPLOYMENT.md`,
  `docs/SECURITY.md`, `docs/PROJECT_STATUS.md`, `docs/data-protection/README.md`,
  `README.md`, `docs/security-hardening/{BASELINE-AUDIT,REMEDIATION-ROADMAP}.md`

Deleted: none.

## E. Database safety

- Snapshot: `PRAGMA wal_checkpoint(TRUNCATE)` then `VACUUM INTO`, which produces a
  consistent database in a single transaction while other readers continue. The
  application database is never modified by the backup path; the handle is closed
  in a `finally`.
- WAL: checkpointed before the snapshot; the snapshot has no WAL of its own. On
  restore, the target's `-wal`/`-shm` are removed (or the restore refuses when the
  WAL is non-empty), which removes the roll-forward hazard the audit found.
- Validation: `PRAGMA integrity_check` must return `ok`, and a `users` table must
  exist, both before publication and after decryption on restore.
- Recovery: a failed create leaves prior artifacts intact; a failed restore never
  renames anything into place and leaves the target as it was.

## F. Audit logging

Events on the existing system chain (`org_id = 'system'`, actor `system`), through
the existing hash chain:

`backup.create_started`, `backup.created`, `backup.create_failed`,
`backup.verified`, `backup.verify_failed`, `backup.pruned`,
`backup.restore_started`, `backup.restored`, `backup.restore_failed`.

Metadata: key id, artifact name, digest, sizes, duration, schema version, result
code, target basename, pruned count. Never: key bytes, plaintext, passwords,
cookies, session tokens, decrypted payloads. A test serializes every recorded
event and asserts the key does not appear in base64 or hex.

There is no HTTP route for backups, so there is no download event: nothing serves
`backups/`, and `index.js` mounts only `frontend/dist`. If a download endpoint is
added later, it must be admin-only, CSRF protected, path checked and audited.

## G. Test results

`npm test`: **220 tests, 218 passed, 0 failed, 2 skipped** (the PostgreSQL and
Redis cases, unchanged).

`backend/tests/backup.test.mjs` (8, lifecycle):

1. artifact written with sidecar and metadata;
2. restore reproduces schema version and record counts;
3. existing target refused without `force`; `force` keeps a pre-restore copy;
4. stale WAL and SHM removed; non-empty WAL refused without `allowLive`;
5. retention keeps the requested count and drops companions with the artifact;
6. retention ignores `.part` files, notes and legacy plaintext files;
7. missing source fails with `source_missing` and publishes nothing;
8. a non-database source fails cleanly and leaves the source untouched.

`backend/tests/backup-encryption.test.mjs` (16, security):

1. no SQLite header, table name or `CREATE TABLE` text inside the artifact;
2. fresh nonce and distinct ciphertext for two backups under one key;
3. right key verifies; wrong key is `authentication_failed`; missing key is
   `key_unavailable`;
4. modified ciphertext, modified tag and edited authenticated header are all
   `authentication_failed`;
5. unsupported version, wrong magic, truncated and non-backup files fail safely;
6. an authenticated non-database payload is rejected on deep verification and
   restore;
7. a tampered artifact is refused and the target keeps its bytes, even when the
   sidecar was rewritten to match the tamper;
8. rotation: old artifacts verify under the new active key; without the old key
   they report `key_unavailable`;
9. wrong key length, non-key text, invalid key ids and an unknown active key are
   refused;
10. the environment loader fails closed with no key, and accepts base64, base64url
    and hex;
11. a second concurrent backup fails with `backup_in_progress` and the lock is
    released;
12. a `../../etc/passwd` label cannot escape the backup directory;
13. audit events are written, include a failure event, and contain no key material;
14. the artifact cannot be opened as a database; mode is 0600 on POSIX;
15. the envelope length and tag position are exact; an unknown algorithm is
    rejected;
16. deep verification rejects a file that decrypts but is not a database.

Regression: the full suite covers authentication, tenant isolation, audit chain,
migrations and the application database. Nothing in this phase changed request
handling.

## H. Restore drill

Executed with `node backend/scripts/restore-drill.mjs`: **15/15 checks passed**.
Full transcript and procedure in [BACKUP-RESTORE-DRILL.md](BACKUP-RESTORE-DRILL.md).

Live run against the development database (not the fixture):

| Step | Result |
| --- | --- |
| Create | `secureflow-2026-11-17T07-18-38-015Z-live-check-d3c58a6b.sfbk`, 1,843,331 bytes, key `v1`, schema 9, integrity `ok`, 146 ms |
| Verify | `ok: true`, key `v1`, `integrity: ok`, schema 9, digest `71bc4910…560dd` |
| Restore | into a new file, `schemaVersion: 9`, `integrity: ok` |
| Counts | users 4 = 4, incidents 43 = 43, organizations 2 = 2; audit rows 171 vs 175 because the snapshot predates the four events written after it |
| Plaintext in the backup directory | none: only `.sfbk`, `.sha256`, `.meta.json` |

## I. Deployment notes

Required variables: `BACKUP_ENCRYPTION_KEY` (or `BACKUP_KEY_FILE`),
`BACKUP_ENCRYPTION_KEY_ID`, `BACKUP_DIR`, `BACKUP_KEEP`.

Provisioning:

```powershell
node -e "console.log(require('crypto').randomBytes(32).toString('base64'))"
```

Store the output in the deployment secret store, or in a file that only the
service account can read:

```bash
install -d -m 700 /etc/secureflow
printf '%s' '{"v1":"<base64>"}' > /etc/secureflow/backup-keys.json
chmod 600 /etc/secureflow/backup-keys.json
```

Do not keep the key on the same host as the only copy of the backups. Keep an
offline copy of the keyring: without it, every artifact is unreadable by design.

Key backup: copy the keyring into the organisation's secret store, not into the
backup directory, not into the database dump and not into Git.

Rotation: add `v2` to the keyring, set `BACKUP_ENCRYPTION_KEY_ID=v2`, take a new
backup, confirm `--inspect` reports `keyId: v2`, and keep `v1` until every artifact
under it has expired. Never remove a key that still has unexpired artifacts.

Commands:

```bash
npm run backup -- --source /data/secureflow.db --out-dir /data/backups --label nightly --keep 7
node backend/scripts/backup.mjs --verify --backup /data/backups/<file>.sfbk
node backend/scripts/backup.mjs --inspect --backup /data/backups/<file>.sfbk
node backend/scripts/backup.mjs --restore --backup /data/backups/<file>.sfbk --target /data/secureflow.db --force
```

Storage permissions: the directory is created 0700 and artifacts 0600. On Windows
those modes are advisory; use an ACL that grants only the service account.

## J. Remaining risks

1. **Plaintext exists briefly.** `VACUUM INTO` needs a file. It lives in a private
   temporary directory, is overwritten with zeros and unlinked. On SSDs, copy on
   write filesystems and journaling filesystems, deletion is not provably complete.
   No secure-erase guarantee is claimed.
2. **The key is in process memory** and in the environment of the backup process.
   An attacker who can read the service account's memory or environment can read
   the backups. Disk encryption and least privilege are deployment controls, not
   application controls, and are not verified here.
3. **No off-host replication.** This phase encrypts what the host produces; it does
   not ship artifacts anywhere. Off-site storage and its access control remain an
   operational task.
4. **Audit writes depend on the application database.** Backing up an arbitrary
   SQLite file on a host without the application schema logs a warning and returns
   `audit_unavailable`; the operation still succeeds. In a deployment both live on
   the same host.
5. **The lock is advisory and local.** A second process honours it; a hostile one
   can ignore it. It prevents accidents, not an attacker with write access.
6. **Retention is count based.** Disk usage still grows with database size; a
   10 GB database with `keep=7` needs 70 GB plus headroom. No size quota exists.
7. **`--force` on a live database is possible** with `--allow-live`. It is refused
   by default when a non-empty WAL is present, but the operator can override. The
   documented procedure is to stop the application.
8. **No re-encryption tool.** Rotating keys does not rewrite old artifacts; they
   stay under their original key until they expire. A re-encrypt command is not
   implemented.
9. **Evidence files are not included.** The artifact contains the database only.
   `docs/remediation/BACKUP_RECOVERY_GUIDE.md` documents that `evidence/` must be
   copied by the storage layer; its hashes are in the database, so a mismatch is
   detectable.
10. **GCM is not a streaming AEAD.** The whole ciphertext is authenticated by one
    tag, so a partially downloaded or truncated artifact fails cleanly, but a very
    large database must be decrypted in full before the tag is checked. Decryption
    writes to a private temp file, never to the target, so a bad tag cannot leave a
    partial database in place.

## K. Next phase

Phase 2.2: database at-rest hardening (`PRAGMA secure_delete`, file mode checks,
host disk encryption requirement, vault key separation). Not implemented here.

## L. Final verdict

**PHASE 2.1 COMPLETE.**

Evidence: authenticated encryption with a versioned envelope (24 tests including
tamper, wrong key, missing key, unsupported version and non-database payload);
keys only from the environment or a key file, validated to 32 bytes, with rotation
covered by test; no plaintext artifact published; consistent snapshot; atomic
publication with fsync and rename; tamper detection primary and sidecar secondary;
restore verifies before writing, refuses a live database by default, removes stale
WAL, keeps a pre-restore copy; retention tested against temporary and foreign
files; audit events recorded without key material; restore drill 15/15 and a live
create-verify-restore cycle against the real development database; full backend
suite 218 passing.

Two facts keep this from being an unconditional production claim, and they are
deployment facts rather than code defects: no off-host replication exists, and key
custody depends on the operator's secret store. Neither was available to test
here.
