# Phase 2.2 audit: database at-rest hardening (SF-DB-01)

Audit performed: 17 November 2026, against commit `bdb3ecb`.
No code was changed during this audit.
Finding: SF-DB-01, the SQLite database is stored in plaintext with no at-rest control.
Severity: High for a stolen disk, a copied volume or a backup of the data directory;
Medium while the host itself is trusted.

## 1. What was inspected

| File | Why |
| --- | --- |
| `backend/src/db.js` | The single SQLite connection: open mode, pragmas, migrations |
| `backend/src/index.js` | Startup, shutdown, error handling, static mounts |
| `backend/src/seed.js` | Second writer, foreign key handling |
| `backend/src/lib/config.js` | Environment validation |
| `backend/src/lib/auth.js` | Password, session and CSRF hashing |
| `backend/src/routes/auth.js` | MFA secret storage and recovery codes |
| `backend/src/migrations/*.sql` | Table shapes and which fields are hashed or encrypted |
| `backend/src/services/ipVault.js` and `correlation.js` | The one existing field-encryption path |
| `backend/src/services/backup/*` | Phase 2.1 artifacts, staging, restore |
| `backend/tests/*.mjs` | Existing coverage |
| `docs/DEPLOYMENT.md`, `docs/SECURITY.md`, `docs/data-protection/README.md` | Documented deployment assumptions |
| Runtime probes | `node:sqlite` version, compile options, cipher support |

Runtime: Node 24.20.0, `node:sqlite` 3.53.4, project on `C:` (Windows), production
target assumed Linux.

## 2. Database lifecycle as the code actually behaves

```
startup
  db.js: mkdirSync(dataDir)                 default mode, no chmod
  db.js: new DatabaseSync(dbPath)           file created with the process umask
  db.js: journal_mode=WAL                   creates -wal and -shm beside the file
  db.js: foreign_keys=ON, busy_timeout=5000
  migrations                                user_version 1..9
requests
  prepared statements, synchronous
WAL
  default autocheckpoint (1000 pages)
shutdown
  SIGINT/SIGTERM: server.close -> db.close()
  no explicit checkpoint, no truncate
backup (Phase 2.1)
  VACUUM INTO inside a private staging dir, then AES-256-GCM
restore (Phase 2.1)
  decrypt to staging, validate, remove stale wal/shm, rename
```

Places where plaintext database content exists: the database file, the `-wal`
file after any write, the `-shm` file (index, not row data), SQLite temporary
files for sorts and temp tables, the Phase 2.1 snapshot before encryption, and the
`evidence/` directory beside them.

## 3. Data classification

| Data | Storage today | Recoverable by design | Assessment |
| --- | --- | --- | --- |
| Passwords | scrypt hash, per-user salt | no | Correct, do not touch |
| Session tokens | SHA-256 hash | no | Correct |
| CSRF tokens | SHA-256 hash | no | Correct |
| Password reset tokens | SHA-256 hash | no | Correct |
| Email verification tokens | SHA-256 hash | no | Correct |
| API keys | SHA-256 hash | no | Correct |
| MFA recovery codes | SHA-256 hash | no | Correct |
| MFA TOTP secret | **base32 plaintext** in `users.mfa_secret` | yes | Recoverable secret at rest; a database read yields working second factors |
| IP vault original address | AES-256-GCM with `SF_IP_VAULT_KEY` | yes | Correct already |
| Audit chain | hashes plus metadata | no (tamper evident) | Correct |
| Events, incidents, evidence metadata, notes | plaintext | yes | Inherent; needs at-rest protection |
| Organization and user profile | plaintext | yes | Inherent |

Every value that is already a hash stays a hash. Nothing here is a candidate for
reversible encryption except the MFA secret, and that is a separate decision with
its own key.

## 4. Storage security assessment

| Question | Finding | Evidence |
| --- | --- | --- |
| Is the database encrypted? | **No.** The file starts with `SQLite format 3`. | hexdump of `data/secureflow.db` |
| Are WAL files encrypted? | **No.** The WAL contains recent plaintext rows. | `data/secureflow.db-wal` is 300 KB after normal use |
| Are SHM files protected? | Only by whatever the umask produced; no explicit mode. | `db.js` creates the connection with no `chmod` |
| Are temporary database files protected? | **No.** `temp_store` is the SQLite default (`0`), so a large sort or temp table can spill to the OS temp directory in plaintext. | `db.js` sets no `temp_store` |
| Are database files readable by other local users? | On Linux with the common umask 022 the directory would be 0755 and the file 0644, so yes. This audit could not observe that because the host is Windows; the code does not set a mode, so it depends entirely on the deployment umask. | `db.js` `mkdirSync` without `mode`; no `chmod` anywhere |
| Are directory permissions restrictive? | Not enforced. | same |
| Are encryption keys stored separately? | Only the Phase 2.1 backup key, and only if configured. There is no database key because there is no database encryption. | `keys.js`, `.env.example` |
| Can a copied database be opened without the application? | **Yes.** Any SQLite client opens it read-write, including `node:sqlite` in a five line script. | verified during this audit |
| Can an unauthorized local process read it? | Yes, if the account can read the file. There is no application-level barrier. | file modes above |
| Does database recovery preserve encryption? | Not applicable: nothing is encrypted. A restore produces a plaintext database. | Phase 2.1 restore |
| Does the backup implementation support the chosen format? | Yes for plain SQLite; Phase 2.1 encrypts the artifact itself, so backups are protected even though the live file is not. | Phase 2.1 report |

### SQLCipher feasibility

`node:sqlite` is the SQLite build bundled inside the Node binary. It exposes no
codec API and cannot load a replacement encryption layer, because SQLCipher is a
fork of SQLite, not an extension. Probes run for this audit:

```
SELECT sqlite_version()            -> 3.53.4
PRAGMA cipher_version              -> (no row)
PRAGMA compile_options             -> 50 options, none matching cipher/codec/encrypt
ATTACH ... AS enc KEY 'secret'     -> parsed, file still starts "SQLite format 3"
                                      and the marker value is readable in the file
```

Conclusion: with the current driver there is **no supported way to encrypt the
database file itself**. The alternative driver `better-sqlite3-multiple-ciphers`
(13.2.0, Node >= 22) does bundle SQLCipher, but adopting it means replacing the
connection layer, the sync API surface, every test helper that opens the database
directly and the Phase 2.1 validation path, and it needs a native build or prebuilt
binary on every deployment platform. That is a driver migration, not an at-rest
hardening step, and it cannot be validated safely in this phase.

## 5. Confirmed gaps

1. **No encryption of the live database or WAL.** A copied file, a stolen laptop or
   a snapshotted volume yields the whole workspace, including password hashes and
   live session hashes.
2. **File and directory modes are left to the process umask.** With the common
   `umask 022` on Linux, `data/` is world readable and `secureflow.db` is 0644. The
   audit host is Windows, where these bits are synthesized, so this was not
   observed directly; the code contains no `chmod` and no explicit `mode`.
3. **SQLite temporary files can spill to disk in plaintext.** `temp_store` is not
   set, so large sorts or temp tables use the OS temp directory.
4. **Deleted and updated row images can remain in free pages.** `secure_delete` is
   off by default, so an old password hash, incident note or vault reference can
   persist in the file after an update.
5. **No checkpoint on shutdown.** The server closes the handle without a
   `wal_checkpoint`, leaving a populated `-wal` on disk after a clean stop.
6. **No at-rest verification.** Nothing checks that the deployment's modes are
   sane, and nothing reports whether the host volume is encrypted.
7. **MFA secrets are recoverable plaintext.** A database read gives a working TOTP
   secret for every enrolled account. Field-level encryption would be the correct
   long-term treatment, with its own key, but it changes the login path and is not
   part of this database phase.
8. **The phase 2.1 plaintext staging snapshot exists on every backup.** It is
   private and shredded, but it is plaintext; that limitation is already documented.

## 6. Existing protections worth keeping

- Every credential is already a one-way hash with a per-row salt where relevant.
- The IP vault is the one recoverable field and it already uses AES-256-GCM with a
  key outside the database (`SF_IP_VAULT_KEYS`).
- Backups are encrypted and verified independently of the live file.
- Parameterized statements throughout; no string-built SQL in the inspected paths.
- Tenant scoping is in the query layer, not in file layout.
- `busy_timeout` and WAL are configured.

## 7. Consequences for the architecture decision

- SQLCipher is **BLOCKED** on this runtime. Claiming database encryption without it
  would be false.
- The deployable alternative is operating-system volume encryption (BitLocker,
  LUKS, encrypted cloud volumes), which protects the file, the WAL, the SHM file
  and the temp directory at once, provided the key is not left unlocked on the
  host. This audit cannot verify the host volume from here, so it is **UNVERIFIED**
  and must be checked by the operator.
- What this application can do itself, and should do regardless of the volume:
  enforce restrictive modes, move SQLite temporary storage into memory, zero
  deleted content, checkpoint on shutdown, refuse to start with unsafe modes in
  production, and provide a check command that reports the real state.
- The MFA secret gap is recorded as a follow-up decision, not silently fixed with
  a new key in this phase.

## 8. Requirement classification

| Requirement | Status |
| --- | --- |
| Database file encrypted by the application | BLOCKED (no SQLCipher in `node:sqlite`) |
| WAL encrypted by the application | BLOCKED (same reason) |
| Host volume encryption | UNVERIFIED (no host access from this machine) |
| Restrictive file and directory modes | MISSING |
| Temporary file protection (`temp_store`) | MISSING |
| Deleted content zeroed (`secure_delete`) | MISSING |
| Checkpoint on shutdown | MISSING |
| Production startup refusal on unsafe modes | MISSING |
| At-rest status command | MISSING |
| Password and token hashing | IMPLEMENTED AND TESTED |
| IP vault field encryption | IMPLEMENTED AND TESTED |
| Encrypted backups | IMPLEMENTED AND TESTED (Phase 2.1) |
| MFA secret at rest | PARTIALLY IMPLEMENTED (plaintext by design today) |
| Backup and restore compatibility after hardening | NOT APPLICABLE YET, must be re-tested |

## 9. Next step

Repair only the confirmed gaps that this runtime can support, verify them with
tests, and document the SQLCipher limitation and the host-volume requirement
without overstating either. Implementation and evidence:
[PHASE-2.2-DATABASE-AT-REST-REPORT.md](PHASE-2.2-DATABASE-AT-REST-REPORT.md).
