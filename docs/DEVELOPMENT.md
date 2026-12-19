# Development

Setup, conventions and extension points for working on SecureFlow AI. Project
rules for agents are in [AGENTS.md](../AGENTS.md); contributing rules are in
[CONTRIBUTING.md](../CONTRIBUTING.md).

## 1. Environment

- Node.js 24 (the built-in `node:sqlite` module needs 22.5 or newer).
- npm from Node 24.
- Optional: Redis 7 for shared rate limit tests, Playwright Chromium for the
  browser suite, Docker for container checks.

```powershell
npm run install:all
npm run dev:api      # API on :4000
npm run dev:web      # Vite on :5173
```

The first start seeds `backend/data/secureflow.db` outside production. The
repository root `.env` is loaded by `backend/src/lib/loadEnv.js` unless
`NODE_ENV=test` or `SF_SKIP_ENV_FILE=true`; exported variables win. Never commit
`.env`.

## 2. Repository layout

| Path | Contents |
| --- | --- |
| `backend/src/index.js` | Express wiring, security headers, static hosting, SSE |
| `backend/src/db.js`, `services/database/` | SQLite connection, pragmas, migration runner and lock |
| `backend/src/lib/` | auth, http envelope, audit, rate limit, events, env loader, wazuh, totp, loadEnv |
| `backend/src/routes/` | 22 routers mounted under `/api` (and `/api/v1/websites`, `/api/v1/ingest`, `/api/trishield/ingest`) |
| `backend/src/services/` | detection, website rules, correlation, firewall, trishield*, integrations/, backup, simulation, reports |
| `backend/src/migrations/` | `001_init.sql` to `009_password_reset.sql` |
| `backend/tests/` | `node:test` suites, one isolated server and database per file |
| `frontend/src/pages/`, `components/`, `lib/` | React client, design primitives, API client, auth context |
| `frontend/src/styles.css`, `lib/theme/secureflowTheme.ts` | Design tokens and Astryx theme source; generated theme files are build output |
| `packages/sdk-node/` | Private server-side Node SDK |
| `docs/` | Evidence packs and guides |
| `scripts/` | Verification scripts |

## 3. Backend conventions

- ES modules, Express 4, Zod validation, `node:sqlite`.
- Use `lib/http.js` helpers (`ok`, `created`, `paginated`, `validate`, `ApiError`)
  so response envelopes stay consistent.
- Every query that touches tenant data filters by `org_id` from
  `req.user.orgId` or the API key record. Never read an organization id from the
  body.
- Parameterized statements only. Schema changes are new numbered migrations; never
  edit an applied migration.
- Writes that matter add an audit entry with `audit(req, action, resource, id, meta)`.
- A new security control needs a negative test: the attack case, not only the
  happy path.
- Provider adapters must implement the contract in
  `services/integrations/contract.js` and be registered in the registry. A
  capability without `evidence()` is not `SUPPORTED`; an action adapter must
  implement `verifyAction()`.

## 4. Frontend conventions

- React 19, TypeScript, Vite 6, Tailwind CSS v4 utilities in `styles.css`,
  Astryx 0.7.13 primitives from `@astryxdesign/core/<Component>`.
- Never import the unscoped `astryx` package; never use `@astryxdesign/charts` or
  `@astryxdesign/lab`.
- The theme source is `frontend/src/lib/theme/secureflowTheme.ts`. After editing
  it run `npm run theme:build` then `npm run check:theme`. Never hand-edit
  `secureflow.css`, `secureflow.js` or generated `.d.ts` files.
- No hardcoded colours; use tokens. Light, dark and system themes must all work.
- Reuse `components/ui.tsx` and `components/design.tsx` before adding a primitive.
- New routes in `App.tsx` are lazy loaded.
- Plain, specific copy. No marketing claims, no invented numbers, no em dashes
  in user-facing text.
- Status badges always include readable text, not colour alone. Icon-only
  buttons need an accessible name.

## 5. Adding a detection rule

1. Add the rule definition (key, severity, window, factors) in
   `services/detection.js` or `services/websiteRules.js`.
2. Keep the score deterministic and store the observed values.
3. Add an attack fixture and a benign near-miss fixture in tests.
4. Add the rule key to the documentation or status table if it changes counts.

## 6. Adding an adapter capability

1. In the adapter's `discoverCapabilities()`, call the provider and build a
   `capability({ key, label, evidenceKind, evidence: evidence({ detail, source }) })`.
2. On failure use the failure classification; map 404 to `UNSUPPORTED`, 403 and
   429 to `BLOCKED`, anything else to `ERROR`.
3. Add a test for success, authentication failure, permission failure, timeout,
   malformed response and outage where applicable.
4. Update `docs/trishield/INTEGRATION_MATRIX.md` with the new row and blocker.

## 7. Migrations

- New file `NNN_name.sql` in `backend/src/migrations/`, no gaps.
- The runner applies it in one transaction with a checksum and `user_version`.
- A data-bearing upgrade must be preceded by a verified encrypted backup when a
  key is configured.
- See `docs/security-hardening/PHASE-2.3-DATABASE-MIGRATION-SAFETY.md` and
  `MIGRATION-LOCK-RECOVERY.md`.

## 8. Scripts

| Script | Purpose |
| --- | --- |
| `npm run dev:api`, `dev:web` | Development servers |
| `npm run build`, `start` | Production build and server |
| `npm test`, `test:sdk`, `test:all` | Test suites |
| `npm run typecheck` | TypeScript project check |
| `npm run theme:build`, `check:theme` | Regenerate and verify Astryx theme |
| `npm run check:astryx` | Astryx rules and lazy route check |
| `npm run check:firewall` | nftables emulation check (Linux host needed for the real part) |
| `npm run scan:secrets` | Repository secret pattern scan |
| `npm run backup`, `backup:drill`, `db:check` | Backup, restore drill, at-rest report |
| `npm run seed`, `demo:snapshot` | Reseed demo workspace, regenerate sanitized snapshot |

## 9. Documentation rules

- Every status claim needs an evidence pointer (test file, command output or
  recorded probe).
- Use the status labels: IMPLEMENTED, TESTED, VERIFIED, PARTIALLY IMPLEMENTED,
  SIMULATED, PLANNED, BLOCKED, UNVERIFIED.
- Do not claim live protection without provider read-back or a traffic-path test.
- No secret values, local usernames, machine paths or private institutional
  information in committed documents.
- Run `node scripts/check-links.mjs` after editing Markdown in the root or
  `docs/` top level. It does not scan subdirectories yet.
