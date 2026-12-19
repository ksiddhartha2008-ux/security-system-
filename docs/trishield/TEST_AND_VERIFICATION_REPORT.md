# Test and Verification Report

Date of run: 2026-12-16. Platform: Windows (`win32`), Node 24. Commands were run
from the repository root unless a directory is shown.

## 1. Summary

| Check | Command | Result |
| --- | --- | --- |
| Backend test suite | `npm test` | 310 tests, 306 pass, 0 fail, 4 skipped (exit 0) |
| New integration suites | `node --test --test-concurrency=1` on the four files | 37 tests, 37 pass, 0 fail (exit 0) |
| Node SDK tests | `npm run test:sdk` | 13 tests, 13 pass, 0 fail (exit 0) |
| TypeScript typecheck | `npm run typecheck` | exit 0 |
| Frontend build | `npm run build` | exit 0, built in 38.16 s |
| Theme drift check | `npm run check:theme` | outputs up to date |
| Astryx rules check | `npm run check:astryx` | passed |
| Secret scan | `npm run scan:secrets` | clean |
| nftables verification | `npm run check:firewall` | `BLOCKED` on Windows (exit 2) |
| Database security check | `npm run db:check` | exit 0, overall `ATTENTION` (POSIX mode checks are platform-blocked) |
| Frontend e2e | `npm run test:a11y` (in `frontend/`) | 92 tests, 92 pass, 0 fail (exit 0) |

The 4 skipped backend tests are the POSIX file-mode assertions in
`database-hardening.test.mjs`, skipped by design on Windows.

## 2. New integration test suites (37 tests)

| File | Tests | Covers |
| --- | --- | --- |
| `backend/tests/integration-contract.test.mjs` | 11 | State machine, capability invariants, failure classification matrix, redaction of failure records, adapter shape assertion |
| `backend/tests/integrations-cloudflare.test.mjs` | 10 | Full read; 401; per-capability 403; plan 404; 429; malformed body; 503; timeout; unconfigured makes no request; empty action types |
| `backend/tests/integrations-adapters.test.mjs` | 11 | Suricata: no collector, fresh event, stale event, idle mode, ips without verification, ips with verification, unknown mode. Wazuh: unconfigured, healthy, stale agents, manager down, agent listing failure |
| `backend/tests/integrations-api.test.mjs` | 5 | Catalog lists adapters without claiming control; probe of unconfigured adapter returns `NOT_CONFIGURED`; Suricata prevention `UNSUPPORTED`; analyst can read catalog but gets 403 on probe; unknown adapter is 404 |

Run:

```powershell
cd backend
node --test --test-concurrency=1 tests/integration-contract.test.mjs tests/integrations-cloudflare.test.mjs tests/integrations-adapters.test.mjs tests/integrations-api.test.mjs
```

Result: tests 37, pass 37, fail 0, skipped 0.

## 3. Backend suite history

**First full run:** 310 tests, 299 pass, 7 fail, 4 skipped, exit 1.
All 7 failures were in `admin-mfa.test.mjs` and all reported
`Error: Server did not start in time.` The helper waits 15 s for `/health`; the
server log showed schema v9 and demo seeding completed but the port was not ready
inside the window. A separate integration test process was running concurrently
on this machine at the time, which slowed startup.

**Diagnosis runs:**

- `node --test tests/admin-mfa.test.mjs` alone: 7 tests, 7 pass, 0 fail (5.9 s).
- The four integration files with `--test-concurrency=1`: 37 tests, 37 pass.

**Second full run (nothing else running):** 310 tests, 306 pass, 0 fail,
4 skipped, exit 0, duration 212.4 s.

No code change was needed for `admin-mfa`; the failure was scheduler contention
on a 15 s startup budget. The flake is pre-existing behaviour of the helper and
is noted as a risk, not patched here.

## 4. Real providers versus fixtures

| Provider | Tested against | Evidence |
| --- | --- | --- |
| Cloudflare | Fixtures only (injected `fetchImpl`). No token or zone in this environment. | `integrations-cloudflare.test.mjs` |
| Suricata | Stub collectors and timestamps. No sensor. | `integrations-adapters.test.mjs` |
| Wazuh | Stub client. No manager. | `integrations-adapters.test.mjs` |
| SecureFlow collector ingest | Real local server, fake bearer token issued by the test. | `integrations-api.test.mjs`, `trishield-api.test.mjs` |

No test in this task made a successful call to a real Cloudflare, Wazuh or
Suricata endpoint. The `NOT_CONFIGURED` behaviour was verified by starting the
real server with the provider environment variables empty.

## 5. Enforcement and verification paths

| Path | Status |
| --- | --- |
| Adapter read-back of provider configuration | Implemented, tested with fixtures |
| Adapter capability evidence with timestamp | Implemented, tested |
| Firewall action propose, approve, execute, read-back, rollback | Existing code; not changed; tested with fakes in `trishield.test.mjs` |
| Staging action against a real provider, read back and verified | Not executed. `BLOCKED` (no staging credentials) |
| Suricata inline prevention | Not deployed. `UNSUPPORTED` unless operator declares inline and verifies the traffic path |

## 6. Frontend e2e

Command: `npm run test:a11y` in `frontend/` (Playwright, chromium, one worker). The
machine's `PLAYWRIGHT_BROWSERS_PATH` points at an empty folder; the browsers are
installed under `%LOCALAPPDATA%\ms-playwright`, so the run used that path for this
process only.

- Run 1: the setup step could not find the chromium headless shell at the configured
  path; 91 tests did not run.
- Run 2 with the browser path corrected: 91 passed, 1 failed.
  `/simulations has no serious violations in light` failed the axe contrast rule
  with `#447a60` on `#e6eee8` (4.22:1) and `#51836b` on `#e7efe9` (3.72:1) on the
  green "synthetic" badge. Those are not theme colours. The theme pair is `#2F6B4F`
  on `#E3EDE6` (5.25:1); the reported values are that pair blended at about 88 and
  78 percent opacity, which means the badge was scanned while its reveal row was
  still fading in.
- Fix: `scan()` in `frontend/e2e/a11y.spec.ts` now waits for finite running
  animations to finish before calling axe, the same wait that already existed for
  the tab panel. No assertion was changed or removed.
- Run 3 after the fix: 92 tests, 92 passed, 0 failed, 5.3 minutes, exit 0. The
  `/simulations` light test also passed on its own before the full run.

## 7. Frontend e2e result

`npm run test:a11y`: 92 tests, 92 passed, 0 failed (5.3 min), exit 0, after the
settle step in `frontend/e2e/a11y.spec.ts`. Typecheck was clean with the spec
change.

## 8. Known gaps found during verification

1. TriShield collector events (`source` = `suricata`, `wazuh`, `waf:<provider>`)
   are normalized and stored, but no rule in `detection.js` matches the event
   types they produce (`suricata.*`, `wazuh.*`, `waf.*`). The end-to-end
   ingestion to detection path that exists today is the website SDK pipeline
   (`web.sql_injection`, `web.xss`). Connecting collector telemetry to detection
   rules is not done in this task.
2. `npm run check:firewall` cannot run on Windows; nftables verification needs a
   Linux host.
3. `npm run db:check` reports `ATTENTION` because POSIX mode checks are not
   applicable on Windows.
4. The first full test run is sensitive to machine load: concurrent processes can
   push the 15 s server-start deadline. Run the suite alone.
5. Provider endpoint paths in the Cloudflare adapter were written from the
   documented API shape, not re-read from the live docs in this session. The
   adapter treats 404 as `UNSUPPORTED` and 403 as `BLOCKED`, so a wrong path shows
   as a blocked capability rather than a false success.
6. The accessibility scan can sample an entrance animation mid fade and report a
   false contrast failure. The wait added to `scan()` handles the finite reveal
   animations; a new animated component should use the same finite-animation
   pattern.
