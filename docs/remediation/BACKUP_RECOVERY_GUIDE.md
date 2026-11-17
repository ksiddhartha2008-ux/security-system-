# Backup and recovery guide

## Status

| Item | Status |
| --- | --- |
| Encrypted backup tool (AES-256-GCM, versioned key) | IMPLEMENTED, TESTED |
| Restore tool with authentication, decryption and integrity verification | IMPLEMENTED, TESTED |
| Restore drill | TESTED, reproducible script, 15 checks ([BACKUP-RESTORE-DRILL.md](../security-hardening/BACKUP-RESTORE-DRILL.md)) |
| Scheduled off site backup | NOT IMPLEMENTED, operational task |
| Key management | IMPLEMENTED: environment or key file, versioned keyring, rotation documented |

## 1. What must be backed up

| Path | Contents | Notes |
| --- | --- | --- |
| `<SF_DATA_DIR>/secureflow.db` | all tenant data, audit chain, sessions | the database |
| `<SF_DATA_DIR>/evidence/` | sealed evidence files | not in the database, must be copied with it |
| `.env` or the secret manager export | provider keys, bootstrap values | never in the same backup as the database |

The backup tool covers the database. Evidence files are copied with the object storage or volume snapshot of the same host, and their hashes are in the database, so a restore can detect a mismatch.

## 2. Procedure

```bash
node backend/scripts/backup.mjs \
  --source /data/secureflow.db \
  --out-dir /data/backups \
  --label nightly \
  --keep 7
```

The tool:

1. checkpoints the write ahead log
2. creates a consistent snapshot with `VACUUM INTO` in a private temporary directory
3. runs `PRAGMA integrity_check` on the snapshot
4. encrypts it with AES-256-GCM into `<name>.sfbk` through a temp file, fsync and rename
5. decrypts the artifact again to confirm it before publishing
6. writes `.sha256` and `.meta.json` beside it
7. removes older `*.sfbk` artifacts beyond the retention count
8. removes the plaintext snapshot

Output is JSON with the path, key id, checksum, sizes, schema version, integrity
result, duration and how many old artifacts were pruned.

The key is required. Without `BACKUP_ENCRYPTION_KEY`, `BACKUP_ENCRYPTION_KEYS` or
`BACKUP_KEY_FILE` the command fails with `backup_key_missing` and writes nothing.
There is no unencrypted mode, and no key is ever generated for you or stored beside
an artifact.

## 3. Verify a backup

```bash
node backend/scripts/backup.mjs --verify --backup /data/backups/secureflow-2026-11-13T02-00-00-000Z-nightly.db
```

It checks the envelope, finds the key by the id recorded in the authenticated header,
compares the sidecar when present, decrypts to verify the GCM tag, then runs
`PRAGMA integrity_check` and a schema check on the decrypted copy. Exit code 1 means
the file must not be used.

`--inspect` prints the header without needing the key: format version, algorithm,
key id, creation time and size. Use it to find out which key an old artifact needs.

## 4. Restore

```bash
node backend/scripts/backup.mjs \
  --backup /data/backups/secureflow-2026-11-13T02-00-00-000Z-nightly.db \
  --target /data/secureflow.db \
  --force
```

Behaviour:

- refuses to run unless the artifact passes authentication and deep verification
- refuses to overwrite an existing database without `--force`
- refuses when the target has a non-empty `-wal`, which means it is probably in use; `--allow-live` overrides that deliberately
- decrypts into a private staging file, validates it, fsyncs it, and moves the verified file into place
- keeps the previous database beside it as `<target>.pre-restore-<timestamp>`
- removes stale `-wal` and `-shm` files so old pages cannot be replayed

Stop the API before restoring. Sessions are stored in the database, so a restore also restores the sessions that existed at backup time. If that is not wanted, delete the `sessions` rows after the restore.

## 5. Tested evidence

`backend/tests/backup.test.mjs` (8 cases) covers the lifecycle: create, restore,
target guard, pre-restore copy, stale WAL, retention, temporary files and a missing
source. `backend/tests/backup-encryption.test.mjs` (16 cases) covers the crypto:
no plaintext in the artifact, fresh nonce, right/wrong/missing key, tampered
ciphertext, tag and header, unsupported version, non-database payload, rotation,
key validation, locking, path traversal, audit redaction and file modes.

Run:

```
node --test backend/tests/backup.test.mjs backend/tests/backup-encryption.test.mjs
node backend/scripts/restore-drill.mjs
```

Result on 17 November 2026: 24 tests passed, drill 15/15.

## 6. Objectives

| Measure | Target | Basis |
| --- | --- | --- |
| RPO | 24 hours | nightly backup; lower requires WAL shipping or a managed database |
| RTO | 1 hour | copy and verify a database of this size; measured restore of the demo database takes under a second |
| Retention | 7 daily, 4 weekly, 12 monthly | operational policy; the tool only enforces the local count |

These are targets, not measurements from a production incident.

## 7. Encryption and off site copies

- Encrypt the backup before it leaves the host, for example with `age` or the storage provider's server side encryption.
- Keep at least one copy outside the host and outside the same cloud region.
- Restrict access to the backup directory to the service account.
- A backup that has never been restored is not a backup; schedule a monthly restore rehearsal into a scratch directory and run the verification command.

## 8. Limitations

- SQLite is single node. The backup is consistent for that node; it is not a replication strategy.
- Evidence files are not included by this tool.
- The restore procedure replaces the whole database. There is no partial table restore.
- A PostgreSQL deployment would need `pg_dump` and point in time recovery instead; that path is not implemented.
