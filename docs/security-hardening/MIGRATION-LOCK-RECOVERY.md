# Migration lock: manual recovery procedure

Scope: the `migrate.lock` file that the migration runner creates next to the SQLite
database. Applies to SF-DB-02 and to every later schema change.

The runner is deliberately fail-closed. It releases the lock by itself when it created
it and its owner is verified dead on this host. Every other state stops the migration
with a specific error code and leaves the file untouched, because deleting a lock whose
owner cannot be proven gone can start a second writer on the same database.

This procedure is the only supported way to clear such a lock. Do not add a timeout that
deletes locks, and do not script the deletion into a startup path.

---

## 1. When you are here

You will see one of these on startup or in `[db]` log output:

| Error code | Meaning | Automatic reclaim |
| --- | --- | --- |
| `migration_in_progress` | A live process on this host holds the lock | No, wait for it |
| `migration_lock_foreign_host` | The lock names another host | Never |
| `migration_lock_unverifiable` | Malformed content, or missing pid, host or timestamp | Never |
| `migration_lock_unreadable` | The file exists but cannot be read | Never |
| `migration_lock_unsafe_path` | The path is a symbolic link or a directory | Never |
| `migration_lock_unavailable` | The directory does not exist | No |
| `migration_lock_path_invalid` | The lock path resolved outside the database directory | No |

Only `migration_in_progress` with a verified dead owner is cleared automatically. Every
other code needs a human decision.

## 2. Before touching anything

1. Stop the application and any scheduled task that could run a migration. On Windows:
   `Get-Process node | Where-Object { $_.Path -like '*node.exe' }` and confirm nothing of
   this application is left; on POSIX: `pgrep -af 'node .*src/index.js'`.
2. Locate the database directory. It is the directory of `SF_DB_PATH`, by default
   `backend/data`, so the lock is `backend/data/migrate.lock`.
3. Copy the lock file somewhere safe before you change it, so the decision can be
   reviewed later:

   ```powershell
   Copy-Item backend/data/migrate.lock backups/migrate.lock.$(Get-Date -Format yyyyMMdd-HHmmss)
   ```

   ```sh
   cp backend/data/migrate.lock backups/migrate.lock.$(date +%Y%m%d-%H%M%S)
   ```

## 3. Read the lock

```powershell
Get-Content backend/data/migrate.lock
```

The expected content is exactly three fields:

```json
{"pid":12345,"host":"host-name","at":"2026-12-08T15:00:00.000Z"}
```

Decide which case you are in. Do not delete the file until one case is proven.

### 3.1 Another host

`host` is not this machine. This happens when the database lives on shared storage.

1. Go to the named host, or ask its owner, and confirm no migration process is running
   there and none is stuck.
2. Only after that confirmation, remove the lock:

   ```powershell
   Remove-Item backend/data/migrate.lock
   ```

3. If you cannot reach that host, do not delete the lock. Stop and restore the database
   from the last verified pre-migration backup instead, following
   `docs/remediation/BACKUP_RECOVERY_GUIDE.md`.

### 3.2 A pid on this host

1. Check whether the process exists:

   ```powershell
   Get-Process -Id <pid>
   ```

   ```sh
   ps -p <pid> -o pid,etime,command
   ```

2. If it exists and is a migration or the application server, do not delete the lock.
   Let it finish, or stop it cleanly and wait for the process to exit.
3. If it does not exist, the owner is gone. Confirm the database is not mid-transaction
   before clearing the lock:

   ```powershell
   node -e "const {DatabaseSync}=require('node:sqlite');const db=new DatabaseSync(process.argv[1]);console.log(db.prepare('PRAGMA quick_check').get());console.log(db.prepare('SELECT version,name,applied_at FROM schema_migrations ORDER BY version DESC LIMIT 3').all());console.log(db.prepare('PRAGMA user_version').get());" backend/data/secureflow.db
   ```

   Expect `quick_check` to be `ok`, and `user_version` to equal the highest recorded
   version. A mismatch means a migration was interrupted between the schema change and
   the history row; do not delete the lock, restore the verified backup instead.

4. With the owner gone and the database consistent, remove the lock and start the
   application again. It will migrate normally.

### 3.3 Unreadable, malformed or incomplete

Examples: an empty file, truncated JSON, a file with only `pid`, a path that is a
symbolic link or a directory.

1. `Get-Content` the file. If it is unreadable, check why:
   `Get-Item backend/data/migrate.lock | Select-Object Mode,Length,LinkType`.
2. If the path is a symbolic link or a directory, do not follow or delete it with a
   recursive command. Move it aside:
   `Move-Item backend/data/migrate.lock backups/migrate.lock.suspect`
3. Run the consistency check from 3.2 step 3. Only if it is clean, start the
   application; a missing lock is created fresh.
4. If the check fails, restore the backup. A malformed lock is itself a sign that
   something other than the application wrote to that directory.

## 4. After the migration

1. Confirm the run reported a version and that no lock remains:
   `Test-Path backend/data/migrate.lock` must be `False`.
2. Confirm the history matches the schema:

   ```powershell
   node scripts/db-security-check.mjs
   ```

3. Record what was done: which error code, who owned the lock, what was verified, and
   whether the lock was removed or the backup restored.

## 5. What not to do

- Do not delete the lock because it looks old. Age proves nothing; a paused process
  holds a valid lock for hours.
- Do not delete it on another host's behalf without confirmation from that host.
- Do not edit the lock to change the pid or host. That converts a verifiable lock into
  an unverifiable one.
- Do not copy a lock file into place to "reserve" the database.
- Do not run two migrations to "see which wins". The second one stops by design.

## 6. Why it is built this way

A lock is the only thing that stands between two processes and the same migration. A
wrong reclaim does not fail immediately: it produces two writers, a half-applied schema
and a history row that no longer matches the files. Failing closed costs one manual
decision; failing open costs a database.

The automatic path in the runner is limited to the one case it can prove: the owner is
this host, the pid is not running, the file is well formed, and the recorded time is not
in the future. Everything else stops and asks.
