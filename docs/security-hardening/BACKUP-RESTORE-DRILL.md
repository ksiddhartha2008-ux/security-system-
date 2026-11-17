# Backup and restore drill (Phase 2.1)

Executed: 17 November 2026
Command: `node backend/scripts/restore-drill.mjs` (or `npm run backup:drill`)
Result: **15 of 15 checks passed**

The drill builds its own throwaway database in a temporary directory, backs it up
with a throwaway key and removes everything afterwards. It never touches
`backend/data/secureflow.db`, the real `backups/` directory or the configured
production key.

## 1. Preconditions

| Requirement | Detail |
| --- | --- |
| Node.js | 24 or newer, `node:sqlite` available |
| Disk space | about three times the test database (source, artifact, restore) |
| Key access | none for the drill: it generates an ephemeral key in memory |
| Application state | irrelevant: no application process is started |
| Network | none |

For a **production** restore, additionally: the maintenance window is agreed, the
application is stopped, and the keyring that encrypted the artifact is available
(`BACKUP_ENCRYPTION_KEYS` or `BACKUP_KEY_FILE`).

## 2. What the drill does

1. Creates `drill-source.db` with WAL mode, schema version 9, two organizations,
   40 users split 20/20, 40 incidents and 40 audit rows.
2. Records the baseline counts, schema version and `integrity_check` result.
3. Creates an encrypted backup into `backups/` with a random 256-bit key.
4. Verifies it: format, key id, authentication tag, decryption, integrity check,
   schema version.
5. Verifies with a deliberately wrong key and with no key at all.
6. Restores into `restored.db` through the real restore path.
7. Reopens the restored database, runs `PRAGMA integrity_check`, compares counts,
   schema version and the tenant split.
8. Confirms the source database is unchanged.
9. Deletes the temporary directory.

## 3. Transcript

```
PASS  source database has 40 users and 40 incidents ({"organizations":2,"users":40,"incidents":40,"audit":40,"alphaUsers":20,"betaUsers":20,"schema":9,"integrity":"ok"})
PASS  source keeps tenant split
PASS  encrypted artifact written (53380 bytes)
PASS  artifact records its key id
PASS  artifact verifies with the correct key
PASS  verified schema version matches (9)
PASS  a wrong key is rejected (authentication_failed)
PASS  a missing key is reported, not guessed (key_unavailable)
PASS  restore publishes the database
PASS  restored schema version matches
PASS  restored database passes integrity_check
PASS  no data loss across users, incidents and audit rows
PASS  schema version preserved
PASS  tenant isolation preserved
PASS  the source database is untouched by the drill

15/15 checks passed
```

## 4. Production restore procedure

Tested shape, with the real key and real paths. Do this on a host where the
application is stopped.

```bash
# 0. Stop the application so nothing writes to the database.
#    On a systemd host: systemctl stop secureflow

# 1. Keep the current database. Never restore over the only copy.
cp -p /data/secureflow.db /data/secureflow.db.before-restore-$(date +%Y%m%dT%H%M%S)

# 2. Identify the artifact and the key it needs.
node backend/scripts/backup.mjs --inspect --backup /data/backups/<name>.sfbk

# 3. Verify authenticity, decryption and SQLite structure before touching anything.
node backend/scripts/backup.mjs --verify --backup /data/backups/<name>.sfbk
#    Exit code 0 and "ok": true are required. Anything else stops here.

# 4. Restore. --force is required because the target exists.
node backend/scripts/backup.mjs \
  --backup /data/backups/<name>.sfbk \
  --target /data/secureflow.db \
  --force

# 5. Validate.
sqlite3 /data/secureflow.db "PRAGMA integrity_check; PRAGMA user_version;"
sqlite3 /data/secureflow.db "SELECT COUNT(*) FROM users; SELECT COUNT(*) FROM incidents;"

# 6. Start the application and sign in.
```

Notes:

- The old database is renamed to `/data/secureflow.db.pre-restore-<timestamp>`, so
  a wrong restore is reversible. That file is a plaintext database: remove it once
  the restore is confirmed, and never copy it off the host.
- A non-empty `secureflow.db-wal` makes the restore refuse unless `--allow-live` is
  passed. That refusal is the safety net for "the application is still running".
- The artifact must be from the same or an older schema; opening it runs the
  normal migrations on next start, exactly as an upgrade would.

## 5. Expected results

| Check | Expected |
| --- | --- |
| `--verify` exit code | 0 |
| `verify.ok` | `true` |
| `verify.integrity` | `ok` |
| `verify.schemaVersion` | the version recorded at backup time |
| `PRAGMA integrity_check` after restore | `ok` |
| Row counts | equal to the source at backup time |
| Audit rows | may be lower than the live database by the number of events written after the snapshot; that is expected |

## 6. Failure recovery

| Symptom | Meaning | Action |
| --- | --- | --- |
| `backup_key_missing` | no keyring in this shell | load the secret store or `BACKUP_KEY_FILE` |
| `key_unavailable` | artifact needs a key id that is not in the keyring | add the old key to the keyring; never delete one that still protects an artifact |
| `authentication_failed` | ciphertext, tag or header was modified, or the key is wrong | do not restore; fetch another artifact and investigate the storage |
| `checksum_mismatch` | the file changed after publication | treat as corruption or tampering |
| `target_in_use` | the target has a non-empty WAL, so the application is probably running | stop the application, then retry |
| `target_exists` | `--force` was not passed | take a copy, then pass `--force` |
| `backup_in_progress` / `restore_in_progress` | another operation holds the lock | wait, or remove a lock older than six hours |
| power loss during create | a `.part-*` file may remain | delete it; the last valid artifact is untouched |

## 7. Key rotation during recovery

- Every artifact stores its `keyId` in the authenticated header. `--inspect` shows
  it without needing the key.
- The keyring may hold several keys. Restoring an old backup after rotation works
  as long as its key is still present.
- If a key is lost, the artifacts under it are unrecoverable. That is the intended
  property of authenticated encryption; keep an offline copy of the keyring.
- Removing a key from the keyring is a deliberate act that must wait until every
  artifact under it has expired.
