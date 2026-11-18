# Security

This document describes what the application actually enforces, how it was verified, and what remains a known gap. It is not a certification.

## Authentication

- Passwords are hashed with scrypt and a per user random salt; the format is `scrypt$salt$digest` and verification uses `timingSafeEqual`. Request paths use the asynchronous scrypt API so a login cannot block the event loop; the seeder uses the synchronous variant because it runs once at startup.
- Optional TOTP multi-factor authentication. Enrolment requires the current password; login with MFA returns a five minute challenge instead of a session, and no cookie is issued until a valid six digit code is presented. Eight single use recovery codes are stored as SHA-256 hashes. Recovery codes are removed when used.
- Session tokens are 32 random bytes (base64url). Only the SHA-256 digest is stored, so a database read does not yield usable cookies.
- At most ten sessions are retained per user; the oldest is dropped. Changing a password deletes every session and issues a fresh one. "Sign out other sessions" is available in Settings.
- Cookie flags: `HttpOnly`, `SameSite=Lax`, `Path=/`, seven day expiry. `Secure` is added when `NODE_ENV=production`.
- Login failures return the same message and status for an unknown email and a wrong password, so the endpoint does not disclose account existence.
- Disabling a member deletes their sessions immediately.
- Schema migrations are validated, applied one transaction at a time with a recorded checksum, protected by a lock, and preceded by a verified encrypted backup whenever the database already holds data. A failed migration refuses startup and names the version.
- Backups are encrypted with AES-256-GCM. The key comes from the environment or a key file outside the database and the backup directory, is validated to 32 bytes, and is versioned so rotated artifacts still restore. Artifacts carry an authenticated header with the key id, a fresh 12-byte nonce and a 16-byte tag; a modified ciphertext, tag or header is refused before any restore. Creation, verification, restore and pruning write to the system audit chain without key material. No HTTP route serves the backup directory.
- Login is rate limited to 12 attempts per 15 minutes per IP, and to 10 failed attempts per account per 15 minutes. Registration is limited to 6 per hour.
- Password reset uses a single use token: 32 random bytes, only its SHA-256 hash stored, 30 minute expiry, revoked when a new one is issued. Consumption, the password write and session revocation happen in one transaction. The request endpoint answers the same neutral `202` for known, unknown, disabled and unverified addresses, and is limited to 5 requests per 15 minutes per client and 3 tokens per hour per account.
- A completed reset deletes every session for the account, so a stolen cookie stops working, and clears the caller's cookies. MFA is not touched: an enrolled administrator still has to present a TOTP code after the reset.

## Data at rest

- The database is **not encrypted by the application**. `node:sqlite` has no cipher codec and SQLCipher is a fork, not an extension, so the file and its WAL are plaintext and confidentiality depends on volume encryption (BitLocker, LUKS, encrypted cloud disk). `npm run security:db-check` reports this rather than implying otherwise, and never returns an overall PASS while the file encryption is blocked or the host volume is unverified.
- Every connection applies: `secure_delete=ON` (deleted and updated row images are zeroed, verified by scanning the file), `temp_store=MEMORY` (no plaintext spill to the OS temp directory), `trusted_schema=OFF`, WAL, `foreign_keys=ON`, `busy_timeout=5000`. `synchronous` stays at the SQLite default FULL; durability was not traded for benchmark numbers.
- The data directory is created 0700 and the database, WAL, SHM and journal files are 0600 on POSIX, at open and at close. A production start refuses to continue if they stay readable by other accounts, or if the data directory is missing, unwritable or the staging path is unusable. Windows uses an NTFS ACL; the module says so instead of pretending the POSIX bits apply.
- SIGINT and SIGTERM checkpoint the WAL before the handle closes, so a clean stop does not leave a populated `-wal` on disk.

## Authorization

- Three roles: `viewer` (read), `analyst` (operational writes), `admin` (users, settings, integrations, rule enablement, deletion).
- Every router applies `requireAuth`; writes apply `requireRole` on the server. Hiding a button in the client is never the control.
- Self service guardrails: an admin cannot remove their own admin role, and the last active admin cannot be demoted or disabled.

## Tenant isolation

- `org_id` is written from `req.user.orgId` on create and added to the `WHERE` clause on every read, update and delete.
- Client supplied `orgId` / `organizationId` fields are ignored by the schemas.
- Cross-tenant fetches return `404`, not `403`, so the existence of another organization's records is not disclosed.
- Verified by tests: a second workspace cannot read, patch, delete or start another workspace's asset, incident or simulation, and the demo workspace cannot see the second workspace's records.

## Request integrity

- Every cookie authenticated mutation requires a session-bound CSRF token: a `sf_csrf` cookie plus an `x-csrf-token` header whose SHA-256 hash matches the session row. Missing, malformed or mismatched tokens are rejected with `csrf_rejected`.
- `SameSite=Lax` plus an `Origin`/`Host` comparison on every non-GET request. A missing `Origin` no longer bypasses protection because the token is still required; a foreign `Origin` is rejected with `origin_rejected`.
- JSON bodies are parsed with an 8 MB limit; URL encoded bodies with a 1 MB limit.
- All input passes through Zod schemas with explicit types, lengths and enums. Unknown fields are stripped.
- SQL uses prepared statements with positional parameters. No string interpolation of user input reaches SQL.

## SSRF protection (URL scanner)

- Only `http` and `https`.
- Rejects URLs with embedded credentials, `localhost`, `*.local`, `*.internal`.
- Resolves the hostname and rejects any address in loopback, private, link local, multicast, reserved, documentation or IPv6 unique local ranges, including IPv4 mapped IPv6.
- Re-resolves and re-validates every redirect hop; redirects are capped at three.
- The address is pinned at connection time through a custom DNS lookup, so a second DNS answer cannot rebind the socket to a private range between validation and connect.
- Six second timeout per request, 256 kB response cap, no script execution, no form submission, no rendering of remote HTML.
- Access to a private address is refused before a request is made; verified by tests against `127.0.0.1`, `10.20.0.5`, `192.168.1.1`, `172.16.4.4`, `169.254.169.254`, `[::1]`, `0.0.0.0` and `100.64.1.1`.

## File uploads and evidence

- JSON base64 upload with a 5 MB decoded limit and a MIME allowlist.
- Filenames are reduced to a basename and stripped of path separators; storage names are generated by the server.
- The resolved storage path must remain inside the evidence directory (path traversal guard), checked again on download and verify.
- SHA-256 is computed on intake, recorded in the custody trail, and recomputed on demand. A tampered file reports `match: false`; this is covered by a test that overwrites the stored file.
- Downloads set `X-Evidence-SHA256` and `Content-Disposition` with a sanitised filename.

## Secrets and data exposure

- Provider keys are read from the process environment only. The settings API rejects keys matching `key`, `token`, `secret` or `password`.
- The client never receives a database path, service key or session token value.
- The production build contains no secrets; the bundle is static JavaScript with the API origin only.
- Responses omit stack traces. Errors are logged server side with request method and path.

## Headers

`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`, `Permissions-Policy` disabling camera, microphone and geolocation, `Cross-Origin-Opener-Policy: same-origin`, and a Content-Security-Policy on served HTML (`default-src 'self'`, no inline scripts, `frame-ancestors 'none'`). HSTS is intentionally left to the reverse proxy, because it must only be enabled once HTTPS works on every hostname.

## Audit trail

Security sensitive actions append to `audit_logs`: registration, login, logout, profile changes, asset and indicator changes, incident creation and status changes, rule changes, simulation creation/start/cancel/delete, workflow execution and approval, evidence access, integration changes and report generation. The trail is readable by admins in the UI.

Each organization has an append-only SHA-256 hash chain: every row stores the previous hash and a hash over the immutable fields (actor, action, resource, result, metadata, timestamp). `GET /api/settings/audit-logs/verify` recomputes the chain and reports the first broken row. Insert failures propagate instead of being swallowed. Rows created before schema v3 are reported as legacy rather than as tampering. Atomicity with the business write is partial: the chain proves integrity, not that every crash produced a matching audit row.

## Demo mode and first admin

Demo mode seeds a synthetic workspace with known accounts (`admin@secureflow.dev` and two others). It is **on by default outside production and off when `NODE_ENV=production`**. In production, an empty database is never seeded with a public password: the server requires `SF_BOOTSTRAP_EMAIL` and `SF_BOOTSTRAP_PASSWORD` (12 or more characters) to create the first admin, and exits with instructions if they are missing. `SF_DEMO_MODE=true` can force demo mode on a throwaway deployment.

The demo passwords are no longer compiled into the client bundle. The login page fetches `/api/auth/demo-accounts`, which returns an empty list unless demo mode is on. Verified: a production bundle built from this source contains no demo password string.

Run a real deployment with demo mode off, a bootstrap admin you control, and demo data removed.

## Website protection

- A website is verified by a DNS TXT record with a random token, compared exactly. The record is re-checked daily and a site lapses after the grace period.
- API keys are scoped to one site and one permission (`events:write`). The secret is shown once, stored as a SHA-256 hash, compared in constant time and revoked immediately with the validation cache purged.
- Key creation, revocation, website deletion and event data deletion require a password re-entry inside ten minutes, plus a TOTP code when MFA is enabled.
- Ingestion authenticates with the key only. The organization and site come from the key row. Cookies are ignored, query string keys are refused, and client supplied severity or organization ids do not exist in the schema.
- Event bodies are not stored beyond validated fields, and attribute names that look like credentials are dropped on both the SDK and the server.
- A rejected key that is revoked or expired writes one audit entry per hour, so a dead key cannot flood the chain.
- The full abuse case matrix is in [website/THREAT_MODEL.md](website/THREAT_MODEL.md). Launch gates and residual risk are in [website/STATUS.md](website/STATUS.md).

## Known gaps

| Gap | Impact | Mitigation |
| --- | --- | --- |
| Reset mail relies on a test sender here | `onboarding@resend.dev` only reaches the Resend owner; real users get no mail until a domain is verified | Verify a domain and set `EMAIL_FROM`; the API stays neutral either way |
| No reset notification email | A completed reset is only noticed when the old password fails | Send a "password changed" alert with a session list |
| TOTP only, no WebAuthn or SSO | Phishing proxies can relay codes; no hardware key support | Add WebAuthn and SAML/OIDC in a future release |
| No CSRF token for machine clients | None; the token is required for all cookie-authenticated writes | Use the `sf_csrf` cookie value in the `x-csrf-token` header |
| In-process rate limits | Limits reset on restart and are per instance | Move to a shared store when scaling horizontally |
| MFA is not enforced by organization policy | An admin can stay password-only | Enforce `mfaPolicy` at login with an enrolment-only session |
| Session is not bound to a device fingerprint | A stolen cookie works until expiry | Rotate on privilege change and keep the session list short |
| Host volume encryption is not verified by the app | A stolen disk yields a plaintext database and WAL | Enable BitLocker/LUKS, verify with the documented command, keep the recovery key in the secret store |
| MFA secrets are plaintext in the database | A database read yields working TOTP secrets | Encrypt the column with its own key in a later phase |
| Malware scanning not verified live | `scan_status` may be `not_scanned` or `error` if ClamAV is absent; production fails closed only when configured | Run ClamAV in staging and verify a clean and an infected sample |
| Audit atomicity is partial | A crash between a business write and its audit insert can leave a gap | Wrap critical mutations in one transaction; website actions are tested for rollback |
| Website launch gate G1 is blocked | There is no verified email requirement before adding a website | Keep `SF_WEBSITE_PROTECTION` off in production until email verification exists |
| DNS verification trusts the configured resolver | A spoofed DNS answer could satisfy the challenge | Optional two resolver corroboration is not implemented; daily re-checks limit the window |
| Evidence custody records are not chained | Deleting or reordering custody rows is not detectable | Hash chain custody entries |
| SQLite has no row level security | Isolation relies on application code | Covered by tests; move to PostgreSQL RLS for defence in depth |
| Integration collectors are not implemented | No automatic telemetry from Wazuh, Sysmon, Suricata, Zeek, ClamAV or YARA | Use the ingestion API; adapters are a documented backlog item |
| No deployment here | TLS, HSTS and host hardening are untested in a live environment | Follow DEPLOYMENT.md on a host you control |

## Reporting a vulnerability

Do not open a public issue for a live vulnerability. Contact the operator of the deployment. If you are working from this repository, open a private security advisory with reproduction steps, affected endpoint and impact. Never include real credentials or customer data.
