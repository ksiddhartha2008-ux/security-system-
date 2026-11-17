# Phase 1.4: password reset and account recovery (SF-AUTH-03)

Implemented: 16 November 2026
Finding: SF-AUTH-03, no password reset or account recovery flow
Status: **IMPLEMENTED, TESTED; live mailbox click-through UNVERIFIED**

Migration: schema v9, `backend/src/migrations/009_password_reset.sql`.
The database now has 52 tables. No existing table or row was modified.

## 1. Implementation summary

The application had no way back in after a forgotten password except another
administrator changing it. This phase adds the standard two step flow on the
existing authentication stack:

1. `POST /api/auth/password/forgot` accepts an address, answers the same neutral
   `202` for every outcome, and sends one message only when the account exists,
   is active and has a verified address.
2. `POST /api/auth/password/reset` consumes the single use token, replaces the
   scrypt hash and deletes every session for that account in one transaction.

It reuses the Phase 1.3 Resend adapter, the existing response envelope, Zod
schemas, rate limiter, audit chain, session store and Playwright harness. No new
dependency, no second email client, no second authentication system, no
dashboard change.

## 2. Files changed

New:

- `backend/src/migrations/009_password_reset.sql`
- `backend/src/services/passwordReset.js`
- `backend/scripts/live-reset-check.mjs`
- `backend/tests/password-reset.test.mjs`
- `backend/tests/password-reset-api.test.mjs`
- `frontend/src/pages/PasswordRecovery.tsx`
- `frontend/e2e/password-recovery.spec.ts`
- `docs/security-hardening/PHASE-1.4-PASSWORD-RESET.md` (this file)

Modified:

- `backend/src/db.js` (schema v9, applied inside a transaction)
- `backend/src/routes/auth.js` (two routes, two schemas)
- `backend/src/services/email/templates.js` (reset template)
- `backend/src/services/email/service.js` (`sendPasswordReset`)
- `frontend/src/App.tsx` (two lazy routes)
- `frontend/src/pages/Public.tsx` (forgot link on the sign in form, underlined)
- `frontend/src/styles.css` (`.recovery-title`, `.link-button`)
- `frontend/e2e/a11y.spec.ts` (both themes)
- `docs/API_DOCUMENTATION.md`, `docs/SECURITY.md`, `docs/PROJECT_STATUS.md`,
  `docs/security-hardening/{BASELINE-AUDIT,REMEDIATION-ROADMAP}.md`, `README.md`

`.env.example` needed no new variable: the flow uses `RESEND_API_KEY`,
`EMAIL_FROM` and `APP_BASE_URL`, which Phase 1.3 already documents.

## 3. Database migration

```sql
CREATE TABLE password_reset_tokens (
  id           TEXT PRIMARY KEY,
  user_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash   TEXT NOT NULL UNIQUE,
  expires_at   TEXT NOT NULL,
  consumed_at  TEXT,
  requested_ip TEXT,
  requested_ua TEXT,
  created_at   TEXT NOT NULL
);
```

Indexes on `(user_id, created_at DESC)` and `expires_at`. Forward only; no
earlier migration was edited. `migrate()` now wraps this step in
`BEGIN IMMEDIATE` / `COMMIT` with a rollback on failure, so a failing statement
cannot leave a half created table with a bumped `user_version`.

## 4. API endpoints

| Method | Path | Access | Behaviour |
| --- | --- | --- | --- |
| POST | `/api/auth/password/forgot` | public | `202 { data: { message: "If an eligible account exists, password reset instructions will be sent." } }` for every outcome |
| POST | `/api/auth/password/reset` | public | `200 { data: { reset: true } }`, or `400` with `password_reset_expired`, `password_reset_used`, `password_reset_invalid`, or `validation_failed` |

Limits: forgot is 5 requests per 15 minutes per client and 3 issued tokens per
hour per account; reset is 10 requests per 15 minutes per client. Both fail
closed when the shared store is unavailable, and both run behind the existing
origin check. Neither requires a CSRF token because neither accepts a session:
`requireCsrf` only enforces when a session exists.

The reset route returns `Cache-Control: no-store` through the existing `/api`
middleware and clears the session and CSRF cookies on success.

## 5. Token generation and storage

- 32 random bytes from `node:crypto`, base64url encoded.
- Only `sha256(token)` is stored; the raw value exists in the email and in the
  request body, never in the database, an audit row, a log line or a response.
- TTL 30 minutes, checked against the stored `expires_at` on the server.
- Issuing a token revokes any earlier unused token for that account, so at most
  one link is usable.
- Consumption runs in `BEGIN IMMEDIATE`, then a conditional
  `UPDATE ... WHERE consumed_at IS NULL`. Two concurrent requests cannot both
  win; the loser receives `password_reset_used`.
- The password write and `DELETE FROM sessions WHERE user_id = ?` happen inside
  the same transaction as the consumption. A failure rolls all three back.

## 6. Email integration

`passwordResetEmail` in the existing template module renders escaped HTML and a
plain text alternative with the link, the 30 minute expiry, a single use
statement, a "signs out every existing session" notice and an ignore-this
instruction. `createEmailService().sendPasswordReset` builds
`${APP_BASE_URL}/reset-password?token=...` and calls the same Resend adapter as
verification. If the provider is absent, times out or rejects, the route
invalidates the token it just created, records
`auth.password_reset_email_failed` with the code, and still answers the neutral
202. Nothing is ever reported as delivered.

## 7. Session invalidation

Every row in `sessions` for the account is deleted in the reset transaction, so
no cookie issued before the reset can authenticate afterwards. The response also
clears `sf_session` and `sf_csrf` in the requesting browser. The person signs in
again; if the account has MFA, the normal challenge still applies before a new
session is issued. Administrator MFA enforcement is untouched.

## 8. Security controls

| Requirement | How it is met |
| --- | --- |
| No enumeration | One status and body for existing, unknown, disabled and unverified addresses; the token work happens only for eligible accounts |
| No plaintext token | SHA-256 only, unique index, hash comparison in the service |
| Expiry | 30 minutes, server clock, checked before consumption |
| Single use | `consumed_at` with a conditional update |
| Concurrency | `BEGIN IMMEDIATE` plus conditional update; two parallel requests tested |
| Password policy | The same Zod schema as registration (10 to 200 characters) |
| Session revocation | `DELETE FROM sessions` inside the reset transaction |
| Rate limiting | Per client and per account, fail closed, shared store |
| Error hygiene | Provider codes only; no provider body reaches the client |
| CSRF and origin | Public routes follow the login and registration conventions; cookie authenticated writes are unchanged |
| Logging | No token, password or hash is logged; asserted in tests against the server output |
| Tenant isolation | Every token joins a user, never an organisation supplied by the client |
| Independence | Email verification is untouched and remains a separate token table |

No password reset bypass exists for administrators: an admin needs a valid token
like everyone else, and the reset does not touch `mfa_enabled`.

## 9. Backend test results

`backend/tests/password-reset.test.mjs` (6 tests, in process):

1. Only the hash is stored, the TTL is 30 minutes, and reissue revokes the old
   link.
2. A valid token changes the password, revokes the sessions and cannot be
   replayed.
3. An expired token is refused and the password is untouched.
4. A failing password write rolls the token consumption back too.
5. The email escapes dynamic values, carries the link and the single use notice.
6. The service sends a link, and reports `not_configured` without a provider.

`backend/tests/password-reset-api.test.mjs` (5 tests, real HTTP and database):

1. Existing, unknown and unverified addresses receive the same 202 and body; no
   token exists for the unknown or unverified account; the eligible token is
   invalidated when delivery fails; a fourth token in the hour is refused
   neutrally; the per client limit answers `429`.
2. A valid token resets, the previous session is rejected, the old password
   fails, the new one works, replay is refused, the audit chain verifies, and
   neither password nor token appears in the server output.
3. Invalid, short, expired and policy-rejected requests are refused without
   burning a usable token.
4. Two simultaneous resets produce one 200 and one 400; only the winning password
   works.
5. After a reset an administrator still needs the TOTP factor, and the recovered
   session keeps administrator access.

Full suite: `npm test` → 201 tests, 199 pass, 2 skipped (PostgreSQL and Redis are
not installed here), 0 fail.

## 10. Frontend test results

`frontend/e2e/password-recovery.spec.ts` (6 tests): the sign in link opens the
form, client side validation runs before any request, the neutral confirmation
appears, the reset page removes the token from the address bar and reports an
expired link, an unknown token is reported as invalid and a link without a token
never renders the form, a mismatched confirmation and a short password never
leave the browser, a successful reset confirms and links back to sign in, and
both pages fit a 390 px viewport without horizontal overflow. The success state
is also scanned with axe.

`frontend/e2e/a11y.spec.ts` gained one test that scans both recovery pages in
both themes and forced one fix: inline links are underlined because colour alone
failed `link-in-text-block`.

Full suite: `npx playwright test` → 92 passed, including 47 accessibility scans.

## 11. TypeScript and build results

`npm run typecheck` clean. `npm run build` success; the two recovery pages are
lazy chunks, so the initial bundle is unchanged.

## 12. Dependency and secret scan results

No dependency added or removed. `npm audit --omit=dev` → 0 vulnerabilities in
backend and frontend. `npm run scan:secrets` → clean. The Resend key remains only
in the ignored `backend/.env`; no token, password or key appears in the diff.

## 13. Manual verification results

`backend/scripts/live-reset-check.mjs` runs against the real API on the real
development database with the real Resend key, not a mock:

```
PASS  the recovery check account signs in
PASS  the first session is valid before the reset
provider accepted reset message id=01a1e565-7c87-7926-9d0c-f30f0915ccc6
PASS  the reset endpoint accepts a live token
PASS  the session that existed before the reset is rejected
PASS  the old password no longer works
PASS  the new password works
PASS  the consumed token cannot be replayed
PASS  the public forgot endpoint answers neutrally
PASS  one unused reset link is waiting in the recipient mailbox
```

The first message's link was consumed by the automated check, so opening it
later returns "no longer valid"; the second message, produced by the public
forgot endpoint, is the one that can be clicked. Both went to the Resend account
owner's address, the only recipient `onboarding@resend.dev` may reach. Inbox
arrival was not observed from this machine.

A `403` from Resend during an earlier run exposed a real constraint worth
recording: the test sender refuses any address other than the account owner, and
the message is always sent to the address on the account. A deployment must
verify a sending domain before recovery mail reaches real users.

## 14. Known limitations

- Mailbox delivery and the click from a real inbox are **UNVERIFIED**; only
  provider acceptance is observable here.
- The development database now contains one check account (`usr_recovery_check`)
  created by the live script, with role `viewer` in the demo organization. It is
  a local artifact, not part of the application schema.
- Response timing for an eligible address includes a provider call; the ineligible
  branch returns sooner. The body and status are identical, but a timing
  difference is measurable. No artificial delay was added, because a fixed floor
  would itself be a signal under load.
- The three-token hourly budget counts issued tokens, not delivered messages, so
  a failed send still spends budget.
- The reset page receives the token in the query string; it is removed from the
  address bar on load (`history.replaceState`), and API responses are `no-store`,
  but a proxy access log or a browser history entry written before the script runs
  could still contain it.
- Password reuse is not checked. A person can set the same password again.
- No notification is sent after a completed reset. The person whose mailbox was
  used sees only the sign in failure and any future login alerts (none exist).
- Reset does not clear MFA, recovery codes or API keys, by design: it is a
  password change, not an account takeover response.
- No staging deployment or independent penetration test was performed.

## 15. Remaining risks

- An attacker with mailbox access can reset the password, but still cannot pass
  the MFA challenge on an enrolled administrator account. That is the intended
  boundary and it is tested.
- `onboarding@resend.dev` is a test sender. Production must verify a domain and
  set `EMAIL_FROM` to it, or recovery silently fails for real users (the API would
  still answer neutrally, which is the correct external behaviour but a confusing
  operator experience).
- Rate limits are per process unless `SF_REDIS_URL` is configured. Horizontal
  scaling without Redis weakens both the IP and the account bucket.
- There is still no session notification email and no "password changed" alert,
  so a silent reset is only visible when the old password stops working.

## 16. Final status

| Item | Status |
| --- | --- |
| Database migration and token storage | IMPLEMENTED, TESTED |
| Forgot endpoint, neutrality, limits, audit | IMPLEMENTED, TESTED |
| Reset endpoint, atomicity, session revocation | IMPLEMENTED, TESTED |
| Email template and provider boundary | IMPLEMENTED, TESTED |
| Frontend forgot and reset pages | IMPLEMENTED, TESTED |
| Real provider acceptance | TESTED (two messages, ids above) |
| Real inbox delivery and click-through | UNVERIFIED |
| Phase 1.1, 1.2 and 1.3 regressions | TESTED, unchanged and green |
