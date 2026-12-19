# Testing

How the test suites are organized, how to run them and what the last run showed.
Exact evidence from the infrastructure-first pass is in
[trishield/TEST_AND_VERIFICATION_REPORT.md](trishield/TEST_AND_VERIFICATION_REPORT.md).

## 1. Commands

Run from the repository root:

| Command | What it runs |
| --- | --- |
| `npm test` | Backend suite (`node --test --test-concurrency=1` in `backend/`), 41 files, one isolated temp database and server per file |
| `npm run test:sdk` | Node SDK suite in `packages/sdk-node` against a local HTTP server |
| `npm run typecheck` | TypeScript project check in `frontend/` |
| `npm run build` | TypeScript check and Vite production bundle |
| `npm run scan:secrets` | Secret pattern scan over the repository |
| `npm run check:theme` | Astryx theme output matches `secureflowTheme.ts` |
| `npm run check:astryx` | Astryx dependency, theme, shell and lazy route rules |
| `npm run check:firewall` | nftables check; the real-kernel part needs Linux |
| `npm run db:check` | Database at-rest report |
| `cd frontend && npm run test:a11y` | Playwright chromium suite (92 tests) |
| `cd frontend && npm run test:motion` | Motion formatting unit tests (4 tests) |
| `npm run backup:drill` | Backup restore drill |

## 2. Last measured results

Environment: Windows 11, Node 24, run on 16 to 17 December 2026.

| Suite | Result |
| --- | --- |
| `npm test` | 310 tests, 306 pass, 0 fail, 4 skipped, 212 s |
| New adapter suites only | 37 tests, 37 pass: 11 contract, 10 Cloudflare, 11 Suricata and Wazuh, 5 API |
| `npm run test:sdk` | 13 tests, 13 pass |
| `cd frontend && npm run test:a11y` | 92 tests, 92 pass, 5.3 min |
| `cd frontend && npm run test:motion` | 4 tests, 4 pass |
| `npm run check:theme` | outputs up to date |
| `npm run check:astryx` | pass |
| `npm run scan:secrets` | clean |
| `npm run check:firewall` | BLOCKED on Windows, exit 2 |
| `npm run db:check` | exit 0, overall ATTENTION (POSIX mode checks are platform-blocked) |

The 4 skipped backend tests are:

- 2 POSIX file-mode tests in `database-hardening.test.mjs` on Windows.
- 2 Redis rate-limit tests in `ratelimit-redis.test.mjs` when `SF_REDIS_URL` is
  not set. CI runs them in a dedicated job with a Redis service.

## 3. What the backend suite covers

| Area | Test files |
| --- | --- |
| Auth, MFA, admin MFA gate, registration enumeration, password reset, email verification | `auth.test.mjs`, `mfa.test.mjs`, `admin-mfa.test.mjs`, `registration-enumeration.test.mjs`, `password-reset*.test.mjs`, `email-verification*.test.mjs` |
| Sessions, CSRF, headers, rate limits, SSRF | `security.test.mjs`, `ratelimit.test.mjs`, `ratelimit-redis.test.mjs`, `hardening.test.mjs` |
| Tenant isolation | `isolation.test.mjs` |
| Detection, workflow, evidence, reports | `detection.test.mjs`, `workflow.test.mjs` |
| Website protection: normalizer, API, detection, DNS, scheduler, SDK | `website-*.test.mjs` |
| TriShield: firewall lifecycle, policy, IP shield, API, health, EVE tail | `trishield.test.mjs`, `trishield-api.test.mjs`, `trishield-flag.test.mjs`, `trishield-health*.test.mjs`, `trishield-eve-tail.test.mjs` |
| Provider adapters and API | `integration-contract.test.mjs`, `integrations-cloudflare.test.mjs`, `integrations-adapters.test.mjs`, `integrations-api.test.mjs` |
| Migrations and lock ownership | `migration-safety.test.mjs`, `migration-lock.test.mjs` |
| Backup encryption, restore, database hardening | `backup.test.mjs`, `backup-encryption.test.mjs`, `database-hardening.test.mjs`, `data-protection.test.mjs` |
| Simulation and demo | `simulation.test.mjs`, `demo.test.mjs` |
| Reputation and PostgreSQL schema shape | `reputation.test.mjs`, `postgres-schema.test.mjs` |

Every test file starts its own server with `startServer()` from
`tests/helpers.mjs`, a random port and a temporary `SF_DB_PATH`. Tests never
contact the internet. `login()` in the helpers enrols an administrator with MFA;
do not point it at the development database.

## 4. Adapter fixtures

Adapter tests use injected fixtures, not real providers:

- Cloudflare: a stub `fetchImpl` routed by path name returning `{ success, result }`
  payloads. Cases: full read, 401, per-capability 403, 404 plan gap, 429,
  malformed body, 503, timeout, unconfigured (asserts zero calls), action types.
- Suricata: injected `listCollectors` and `latestEventAt` with a fixed clock.
- Wazuh: a stub client with `health()` and `agents()`.

These prove the contract and failure matrix. They do not prove a live provider
is reachable; the integration matrix labels every live state as not verified.

## 5. Frontend suite

`frontend/e2e/a11y.spec.ts` visits 18 routes in dark and light themes and fails
on serious or critical axe violations. It also checks the TriShield setup
center, the public verification page, recovery pages, the skip link, dialog
focus and the tab underline keyboard behaviour. `health.spec.ts` checks each
route renders without an uncaught error. `trishield-integrations.spec.ts` checks
the setup center cards and a real check that reports not configured instead of
healthy.

Two environment details:

- Playwright browsers must be in the path Playwright expects. If
  `PLAYWRIGHT_BROWSERS_PATH` points at an empty folder, point it at the installed
  browsers (for example `%LOCALAPPDATA%\ms-playwright`) for the run.
- The accessibility scan waits for finite entrance animations to settle before
  running axe. Scanning mid fade produced false contrast failures on `/simulations`
  under the light theme; the fix is in `scan()` and no assertion changed.

## 6. Known flake

The backend helper waits 15 seconds for a new server to answer `/health`. Under
heavy CPU contention one run failed 7 tests in `admin-mfa.test.mjs` with
"Server did not start in time". The same file passed 7 of 7 alone and the next
full run passed 306 of 306. Run the suite without competing heavy processes.

## 7. CI

`.github/workflows/ci.yml` defines three jobs:

- **test**: installs backend and frontend dependencies, runs the backend suite,
  SDK tests, secret scan, theme check, Astryx check, frontend build and motion
  tests.
- **redis**: starts a Redis 7 service and runs `ratelimit-redis.test.mjs` with
  `SF_REDIS_URL`.
- **accessibility**: installs Chromium, builds the client, runs
  `npm run test:a11y` and uploads axe results.

The workflows run on pushes to `main` and on pull requests. They do not deploy.

## 8. What is not tested

- Live Cloudflare, Wazuh or Suricata connectivity.
- A real firewall action on a Linux kernel or against a staging account.
- Outbound email delivery through a verified domain.
- ClamAV detection against a real sample.
- PostgreSQL runtime (schema shape is tested with `pg-mem` only).
- Load and long-running soak behaviour.
- Independent penetration testing.
