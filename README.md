# SecureFlow AI

Infrastructure-focused security operations platform for telemetry ingestion, deterministic detection, incident correlation and approval-gated response.

## Project overview

SecureFlow AI is a single-node full stack application that brings web application, network, endpoint and identity telemetry into one control plane. It normalizes events, evaluates deterministic detection rules, scores and correlates findings into incidents, and offers a controlled response path with approval, time limits, read-back verification and rollback.

The repository is a working application, not a mockup. A React 19 client talks to a Node 24 API over HTTP; every list, detail page and action reads or writes SQLite through the server. The three runtime parts are the browser, the Express API and the SQLite database in WAL mode.

Status labels used in this repository:

| Label | Meaning |
| --- | --- |
| VERIFIED | Exercised against the real target (provider, host or traffic path) and the result was read back |
| TESTED | Covered by automated tests that passed in this working tree |
| IMPLEMENTED | Code exists and is wired into the application; not directly covered by an automated test |
| PARTIALLY IMPLEMENTED | Core works, a named capability is absent |
| SIMULATED | Deliberate synthetic behaviour, labelled in the interface and the data |
| PLANNED | Not built |
| BLOCKED | Code exists but the environment cannot verify it (missing credentials, host or platform) |
| UNVERIFIED | No evidence either way |

No live infrastructure was verified from the development machine used for the last update. Provider adapters, firewall execution and collector feeds are tested with fixtures or fake connectors and are labelled as such below.

## The security problem being addressed

A college or a small organisation usually runs a handful of disconnected tools. A failed sign-in lives in one log, a suspicious web request in the web server, a blocked login in a WAF dashboard, a missing patch in a spreadsheet, and an incident write-up in a shared folder. Nobody can answer "what happened on this host or website across the edge, the application and the endpoint" without visiting several consoles.

SecureFlow AI puts the operational path in one application: collect events from the web application, collectors and providers; normalize and store them; run explainable rules; correlate findings into incidents; record the investigation and evidence; propose a response that an administrator must approve; verify the provider actually applied it; keep the audit trail.

External infrastructure is integrated at its own boundary. A provider that is not reachable is reported as `NOT_CONFIGURED`, `BLOCKED` or `UNVERIFIED`, never as protected.

## Project objectives

1. One control plane for edge, application, identity, network and endpoint signals.
2. Explicit states: a configured credential is not a verified control, and a health check is not proof of enforcement.
3. Deterministic, explainable detection. No machine learning model sits in the decision path; every score stores its factors.
4. Tenant isolation enforced on the server from the session or API key, never from a request body.
5. Response only through typed, allowlisted actions with approval, expiry, read-back and rollback. No artificial intelligence may propose, approve or execute a high-impact action.
6. Every sensitive action leaves a tamper-evident audit record.
7. Honest labelling of simulated data, demo data and unverified integrations.

## Core capabilities

| Capability | Status | Evidence |
| --- | --- | --- |
| Authentication, sessions, CSRF protection, rate limiting | TESTED | `backend/tests/auth.test.mjs`, `security.test.mjs`, `ratelimit.test.mjs` |
| TOTP multi-factor authentication, recovery codes, administrator enrolment gate | TESTED | `backend/tests/mfa.test.mjs`, `admin-mfa.test.mjs` |
| Role based access control (viewer, analyst, admin) and cross-tenant isolation | TESTED | `backend/tests/isolation.test.mjs` |
| Security event ingestion and normalization | TESTED | `backend/tests/trishield.test.mjs`, `website-normalize.test.mjs` |
| Deterministic detection engine (12 platform rules, 14 website rules) | TESTED | `backend/tests/detection.test.mjs`, `website-detection.test.mjs` |
| Risk scoring with stored factors and asset criticality | TESTED | `backend/tests/detection.test.mjs` |
| Incident correlation and lifecycle | TESTED | `backend/tests/workflow.test.mjs`, `website-api.test.mjs` |
| Investigation notes, findings, forensic evidence with SHA-256 and custody records | TESTED | `backend/tests/workflow.test.mjs` |
| Threat intelligence store and URL phishing scanner | PARTIALLY IMPLEMENTED | Local IOC store and lookup tested; VirusTotal and AbuseIPDB are optional and unconfigured without keys |
| Vulnerability management register | IMPLEMENTED | Routes and demo data; no automated test suite of its own |
| Reports and exports | TESTED | `backend/tests/workflow.test.mjs` |
| Website protection: DNS verification, key lifecycle, SDK ingestion, 14 rules | TESTED, production launch gate blocked | `backend/tests/website-*.test.mjs`, [status](docs/website/STATUS.md) |
| TriShield firewall action lifecycle: propose, approve, execute, read back, rollback | TESTED with fake connectors | `backend/tests/trishield.test.mjs`, `trishield-api.test.mjs` |
| nftables enforcement on a real Linux kernel | BLOCKED on Windows | `npm run check:firewall`; requires a Linux host with `nft` |
| Cloudflare firewall connector (create, verify, delete access rule) | TESTED with an injected fetch | No live Cloudflare token exists in this environment |
| Provider adapter layer (Cloudflare, Suricata, Wazuh), read only | IMPLEMENTED, TESTED with fixtures; real provider verification BLOCKED | `backend/tests/integration-*.test.mjs`, [matrix](docs/trishield/INTEGRATION_MATRIX.md) |
| Collector ingestion (Suricata EVE, Wazuh, WAF records) | TESTED | `backend/tests/trishield.test.mjs`, `trishield-eve-tail.test.mjs` |
| Live Suricata, Wazuh, Sysmon, Zeek, YARA, ClamAV feeds | BLOCKED | No collector, manager or sensor is installed here |
| Evidence malware scanning through ClamAV | IMPLEMENTED, live scanner UNVERIFIED | Scanner status surfaces via `CLAMAV_HOST`; missing scanner is reported, never clean |
| Threat simulation lab | TESTED, all data SIMULATED | `backend/tests/simulation.test.mjs` |
| Demo data generation and safe reset | TESTED | `backend/tests/demo.test.mjs` |
| Database migrations, lock ownership, encrypted backups, at-rest hardening | TESTED | `backend/tests/migration-*.test.mjs`, `backup*.test.mjs`, `database-hardening.test.mjs` |
| Accessibility and responsive shell in light and dark themes | TESTED | 92 Playwright tests, including axe scans in both themes |

There is no LLM, prompt template engine or agent framework in the repository. Detection is deterministic; the interface says so where scores appear. See [PROMPT_ENGINE_SECURITY_AUDIT.md](docs/PROMPT_ENGINE_SECURITY_AUDIT.md).

## Infrastructure-first architecture

SecureFlow is organized around the infrastructure it observes. Triage starts with the edge and the origin, then the application and identity layer, then endpoints and data. TriShield is the name of this three-layer defense architecture, and the provider adapters are the read-only boundary that reports what each layer actually exposes.

```mermaid
flowchart TB
  subgraph L1["Layer 1: Perimeter and Network"]
    EDGE["Cloudflare edge<br/>CDN, DDoS, WAF, rate limits"]
    ORIGIN["Origin server<br/>firewall and address inventory"]
    NET["Network telemetry<br/>Suricata EVE, flow records"]
  end
  subgraph L2["Layer 2: Application and Identity"]
    APP["Website and SDK events<br/>application security telemetry"]
    ID["Authentication, MFA, RBAC<br/>sessions and API keys"]
  end
  subgraph L3["Layer 3: Endpoint and Data"]
    HOST["Wazuh manager and agents<br/>endpoint telemetry"]
    DATA["Database, evidence, backups<br/>integrity and recovery"]
  end
  L1 --> INGEST["Ingestion and normalization"]
  L2 --> INGEST
  L3 --> INGEST
  INGEST --> DETECT["Detection engine"]
  DETECT --> CORR["Correlation and risk scoring"]
  CORR --> INC["Incidents and investigation"]
  INC --> RESP["Approved response engine"]
  RESP --> VERIFY["Verification and rollback"]
  VERIFY --> AUDIT["Audit and reporting"]
  ADAPTERS["Read-only provider adapters"] -.-> L1
  ADAPTERS -.-> L3
```

What the diagram means in practice:

- Telemetry collection alone does not block attacks. Storing an event, raising a detection and opening an incident are visibility operations.
- Suricata IDS and IPS are different deployment modes. EVE JSON proves a sensor observed traffic; it does not prove anything was dropped.
- A server-side SDK reports what the application chooses to send. It does not block a request.
- WAF, firewall and endpoint enforcement require a real provider or host-side integration. This repository ships one firewall action path (`backend/src/services/firewall.js`) and a read-only adapter layer; it does not configure host firewalls or WAF rulesets.
- AI recommendations cannot authorize destructive actions. No model exists here, and the response path is deterministic with human approval.

## TriShield architecture

[TriShield](docs/TRISHIELD_INFRASTRUCTURE.md) maps the defense layers onto modules that exist in this checkout.

### Layer 1: Perimeter and network security

| Item | In this repository | Status |
| --- | --- | --- |
| CDN and DDoS protection | Provider side; read through `zone_metadata` capability | Adapter implemented; not configured here (BLOCKED) |
| Web Application Firewall | Provider side; read through `waf_rulesets` capability | Adapter implemented; not configured here (BLOCKED) |
| Origin server protection | Proxied DNS state read through `dns_proxy_state`; origin address inventory in `services/infraAddresses.js` | Host firewall restriction on the origin is not configured or verified |
| Firewall | `services/firewall.js`: nftables connector and Cloudflare access-rule connector, approval, read-back, rollback | Lifecycle TESTED; real kernel BLOCKED; staging execution BLOCKED |
| Network telemetry | `security_events` with `source = suricata`, collector ingest | TESTED with records; live sensor BLOCKED |
| Suricata IDS/IPS | `services/integrations/suricata.js`, `scripts/trishield-eve-tail.mjs` | Telemetry adapter implemented; inline prevention declared UNSUPPORTED unless explicitly verified |
| Network event collection | `routes/trishieldIngest.js`, collector tokens | TESTED |

### Layer 2: Application and identity security

| Item | In this repository | Status |
| --- | --- | --- |
| Application security telemetry | Website SDK pipeline and `waf:<provider>` ingest | TESTED |
| API protection | CSRF binding, per-route and per-account rate limits, origin check | TESTED |
| Authentication monitoring | Login, MFA and password reset events feed platform rules | TESTED |
| Session security | Hashed session tokens, cap, rotation, revocation, recent-auth gate | TESTED |
| MFA-related events | TOTP enrolment, challenge, recovery codes | TESTED |
| Authorization monitoring | `auth.privileged_login`, forbidden attempts, role changes audited | TESTED |
| Application attack detection | `web.sql_injection`, `web.xss` and 14 website rules | TESTED |
| Protection of institutional applications | Website protection feature; production gate G1 is blocked | TESTED, launch gate BLOCKED |

### Layer 3: Endpoint, malware and data security

| Item | In this repository | Status |
| --- | --- | --- |
| Endpoint telemetry | Wazuh collector ingest, `endpoint_agents` inventory | TESTED with records; live agent BLOCKED |
| Wazuh integration | `services/integrations/wazuh.js` over `lib/wazuh.js` | Manager health and agent coverage implemented; live manager BLOCKED |
| File integrity monitoring | Requires Wazuh indexer access | NOT IMPLEMENTED |
| Vulnerability findings | Application vulnerability register exists; Wazuh vulnerability feed not implemented | PARTIALLY IMPLEMENTED |
| Malware scanning | Optional ClamAV scan of evidence uploads via `CLAMAV_HOST` | IMPLEMENTED; live scanner UNVERIFIED |
| YARA | Configuration surface only | PLANNED |
| Database security monitoring | Migration locks, at-rest pragmas, file mode checks, `npm run db:check` | TESTED on Windows; POSIX mode checks BLOCKED here |
| Backup and recovery visibility | Encrypted AES-256-GCM backups, verification and restore drill | TESTED; no encrypted backup exists in this checkout |

### Central security control plane

| Function | Where |
| --- | --- |
| Asset inventory | `backend/src/routes/assets.js`, `services/infraAddresses.js` |
| Integration management | `services/integrations/`, `services/trishieldHealth.js`, `routes/trishield.js` |
| Event ingestion and normalization | `services/trishieldIngest.js`, `services/websiteIngest.js`, `routes/ingest.js` |
| Detection engine | `services/detection.js`, `services/websiteRules.js` |
| Threat intelligence | `routes/intel.js`, `services/reputation.js` |
| Event correlation and risk scoring | `services/correlation.js`, `services/websiteIncidents.js`, `scoreDetection` |
| Incident management and investigation | `routes/incidents.js`, `routes/investigations.js` |
| Response approvals, execution, verification, rollback | `services/firewall.js`, `services/trishieldPolicy.js` |
| Audit logs | `lib/audit.js`, `routes/settings.js` verification endpoint |

Required state flow: protected infrastructure to security collectors and providers, to SecureFlow ingestion, validation and normalization, detection, correlation, incident creation, investigation, approved response, verification, audit trail.

## Security event pipeline

```mermaid
flowchart LR
  A["Website SDK<br/>POST /api/v1/ingest/website-events"] --> N
  B["Collector tokens<br/>POST /api/trishield/ingest/:kind"] --> N
  C["Session API<br/>authenticated event routes"] --> N
  N["Validation and normalization"] --> E[("security_events<br/>org scoped, origin labelled")]
  E --> R["evaluateRules(orgId)"]
  R --> D[("detections<br/>score and explanation factors")]
  D --> K["Correlation by asset or site, source address, actor"]
  K --> I[("incidents, incident_events<br/>timeline and linked evidence")]
  I --> INV["Investigation notes, findings, forensics"]
  I --> P["Typed action proposal"]
  P --> AP{"Administrator approval and expiry check"}
  AP --> EX["Provider connector execution"]
  EX --> RB["Read-back verification"]
  RB --> AU[("audit_logs hash chain")]
  RB --> RO["Rollback or unblock while TTL is active"]
```

Event origins are labelled:

- `REAL` for events that came from the session API, a collector or the SDK.
- `DEMO` for the deterministic demo workspace, removable only by the demo reset.
- `SIMULATED` for threat simulation runs; these never reach a real provider.

## Detection and incident lifecycle

1. **Ingest.** Events pass strict validation. WAF, Suricata and Wazuh records are mapped to the normalized schema in [TELEMETRY_SCHEMA.md](docs/trishield/TELEMETRY_SCHEMA.md).
2. **Detect.** `evaluateRules(orgId)` runs enabled rules over a time window. Twelve platform rules cover brute force, credential stuffing, API rate abuse, port scan, data exfiltration, ransomware behaviour, phishing interaction, web attack signatures, malware detection, privileged login anomaly, volume anomaly and privilege escalation. Fourteen website rules cover authentication abuse, request anomalies, account abuse, bad address intelligence, data access and API abuse.
3. **Score.** `scoreDetection` combines base severity, capped factor weights, asset criticality and confidence. The factors and observed values are stored with the detection so an analyst can audit the number.
4. **De-duplicate.** A signature produced in the last two hours is not inserted again.
5. **Correlate.** High-risk detections without an incident become one together with related events that share an asset or source address in the window. Website detections correlate by site, source and account.
6. **Investigate.** Incident timeline rows, notes, findings, evidence hashes and custody records stay linked to the incident.
7. **Respond.** Only typed actions (`block_ip`, `unblock_ip`) are accepted, through the approval pipeline.

Collector telemetry currently stops at storage and standard platform rules. Suricata, Wazuh and WAF records are indexed and available to the API, but no platform rule in `detection.js` matches `suricata.*`, `wazuh.*` or `waf.*` event types yet. The complete ingestion to incident chain that runs today is the website SDK pipeline. This gap is listed again under limitations.

## Infrastructure integration architecture

Provider adapters live in `backend/src/services/integrations/`. Every adapter implements the same read-only contract, enforced at registration by `assertAdapter()`.

```mermaid
classDiagram
  class IntegrationRegistry {
    +register(adapter)
    +catalog()
    +describeAll()
  }
  class Contract {
    +IntegrationState
    +CapabilityStatus
    +EvidenceKind
    +classifyFailure()
    +summarizeState()
  }
  class CloudflareAdapter
  class SuricataAdapter
  class WazuhAdapter
  IntegrationRegistry --> CloudflareAdapter
  IntegrationRegistry --> SuricataAdapter
  IntegrationRegistry --> WazuhAdapter
  CloudflareAdapter ..> Contract
  SuricataAdapter ..> Contract
  WazuhAdapter ..> Contract
```

Contract rules:

- A capability is `SUPPORTED`, `UNSUPPORTED`, `BLOCKED` or `ERROR`. An unsupported plan feature does not fail the integration; a refused or throttled read degrades it.
- Evidence carries a kind (`CONFIGURATION`, `TELEMETRY`, `READ_BACK`, `TRAFFIC_PATH`), a timestamp, a detail and the source endpoint.
- `VERIFIED` requires evidence on every supported capability. A capability without evidence drops the state to `DEGRADED` or `CONNECTED`.
- Failure records never contain a token, a request or a response body.
- An adapter that executes actions must implement `verifyAction()`; the current adapters declare `supportedActionTypes: []` and are read only.

| Adapter | Capabilities | Action types | Live status |
| --- | --- | --- | --- |
| Cloudflare API v4 | `zone_metadata`, `dns_proxy_state`, `waf_rulesets`, `rate_limits` per configured zone | none | NOT_CONFIGURED (no token or zone list here) |
| Suricata EVE JSON | `eve_telemetry`, `prevention_inline` | none | NOT_CONFIGURED (no sensor here); prevention UNSUPPORTED unless inline is declared and verified |
| Wazuh Manager API v4 | `manager_api`, `agent_coverage` | none | NOT_CONFIGURED (no manager here) |

Operator endpoints:

- `GET /api/trishield/integrations` returns the static catalog and performs no outbound call.
- `GET /api/trishield/integrations/:key` probes one adapter. Administrator only, rate limited to 12 per minute per caller, audited as `trishield.integration.probed`.

The detailed per-capability matrix, credentials and blockers is in [INTEGRATION_MATRIX.md](docs/trishield/INTEGRATION_MATRIX.md) and [docs/INTEGRATIONS.md](docs/INTEGRATIONS.md).

## Technology stack

| Part | Technology |
| --- | --- |
| Backend runtime | Node.js 24 (the built-in `node:sqlite` module requires Node 22.5 or newer; the SDK declares Node 24) |
| Backend framework | Express 4.21, Zod 4 validation, ES modules |
| Database | SQLite through `node:sqlite`, WAL mode, foreign keys on, 52 tables across 9 migrations (schema v9) |
| Optional backend services | Redis 5 for shared rate limiting (`SF_REDIS_URL`), Resend 6 for email delivery, tldts for domain parsing |
| Frontend | React 19, TypeScript 5.7, Vite 6, Tailwind CSS v4, react-router-dom 7 |
| Design system | Astryx 0.7.13 (`@astryxdesign/core`, `@astryxdesign/theme-neutral`, `@stylexjs/stylex`) with the SecureFlow theme compiled from `frontend/src/lib/theme/secureflowTheme.ts` |
| Charts | Hand written SVG components owned by the application |
| Node SDK | `packages/sdk-node`, private, zero runtime dependencies, built-in `fetch`, `crypto` and `timers` |
| Tests | `node:test` for backend and SDK, Playwright with axe-core for the browser suite |
| Container | Multi-stage `Dockerfile` with a non-root runtime user, `docker-compose.yml` |

## Project structure

```
.
├── backend/                       Node 24 + Express API
│   ├── src/
│   │   ├── index.js               app wiring, security headers, SPA hosting, SSE
│   │   ├── db.js                  node:sqlite connection and query helpers
│   │   ├── migrations/            001_init.sql through 009_password_reset.sql
│   │   ├── seed.js                synthetic demo workspace
│   │   ├── lib/                   auth, http envelope, audit chain, rate limit, env loader, external clients
│   │   ├── routes/                22 route modules (auth, events, detections, incidents, trishield, websites, ...)
│   │   └── services/              detection, correlation, firewall, integrations/, website*, simulation, backup, database
│   ├── scripts/                   backup, restore drill, database security check, benchmarks
│   └── tests/                     41 node:test files
├── frontend/                      React 19 + TypeScript + Vite + Tailwind CSS v4 + Astryx
│   ├── src/pages/                 module pages, public pages, detail views
│   ├── src/components/            design primitives, charts, shell, motion, error boundary
│   ├── src/lib/theme/             SecureFlow Astryx theme source and generated CSS
│   ├── e2e/                       Playwright accessibility, health, journey, motion and TriShield tests
│   └── public/                    theme-init.js and static assets
├── packages/sdk-node/             server side Node SDK for website events
├── docs/                          architecture, security, deployment, per-feature evidence packs
├── scripts/                       verification scripts (secrets, links, theme, firewall, EVE tail)
├── third_party/                   reference sources (not imported into the application)
├── Dockerfile, docker-compose.yml
├── .env.example, .github/workflows/ci.yml
└── package.json                   root scripts for both applications
```

## Installation prerequisites

- Node.js 24 (minimum 22.5 for the built-in SQLite module; the SDK requires Node 24).
- npm 11 or the version bundled with Node 24.
- Optional for the browser suite: Playwright Chromium (`npx playwright install chromium` in `frontend/`).
- Optional for the shared rate limit tests: a Redis 7 server.
- Optional for the nftables check: a Linux host with the `nft` binary.
- Optional for real provider checks: Cloudflare API token, Wazuh manager API user, Suricata sensor.

## Local development setup

```powershell
# from the repository root
npm run install:all

# terminal 1: API on :4000
npm run dev:api

# terminal 2: Vite dev server on :5173, proxies /api to :4000
npm run dev:web
```

The first start creates `backend/data/secureflow.db` and, outside production, seeds a demo workspace with synthetic records. Demo mode is on by default outside production and off in production. The server loads the repository root `.env` when present, unless `NODE_ENV=test` or `SF_SKIP_ENV_FILE=true`; real environment variables win.

Demo accounts (seeded only in demo mode, labelled **Demo data** in the interface):

| Role | Email | Password |
| --- | --- | --- |
| Admin | `admin@secureflow.dev` | `Admin#2026` |
| Security analyst | `analyst@secureflow.dev` | `Analyst#2026` |
| Viewer | `viewer@secureflow.dev` | `Viewer#2026` |

## Environment variable configuration

Copy `.env.example` to `.env` or export variables in the process manager. Every value in `.env.example` is a placeholder or an empty string. The full list of switches and their defaults is in [.env.example](.env.example).

| Variable | Purpose |
| --- | --- |
| `PORT`, `NODE_ENV` | Server port (default 4000) and environment |
| `SF_DATA_DIR`, `SF_DB_PATH` | Directory for the database and evidence, and the database file path |
| `SF_TRUST_PROXY`, `SF_ALLOW_ORIGIN` | Only behind a trusted TLS proxy that overwrites `X-Forwarded-For`; exact allowed origin |
| `SF_DEMO_MODE`, `SF_ALLOW_INSECURE_DEMO` | Demo workspace; never enable on real data |
| `SF_BOOTSTRAP_EMAIL`, `SF_BOOTSTRAP_PASSWORD`, `SF_BOOTSTRAP_ORG`, `SF_BOOTSTRAP_NAME` | First administrator on an empty production database |
| `BACKUP_ENCRYPTION_KEY`, `BACKUP_ENCRYPTION_KEY_ID`, `BACKUP_ENCRYPTION_KEYS`, `BACKUP_KEY_FILE`, `BACKUP_DIR`, `BACKUP_KEEP` | Encrypted backup configuration |
| `SF_MIGRATION_BACKUP` | Development-only switch to skip the pre-migration backup; ignored in production |
| `SF_REDIS_URL`, `SF_RATE_LIMIT_FAIL_MODE` | Shared rate limit store and fail mode |
| `SF_WEBSITE_PROTECTION` | Website protection feature switch |
| `SF_CLOUDFLARE_API_TOKEN`, `SF_CLOUDFLARE_ACCOUNT_ID`, `SF_CLOUDFLARE_ZONE_NAMES`, `SF_CLOUDFLARE_API_BASE` | Cloudflare firewall connector and read-only adapter |
| `SF_SURICATA_MODE`, `SF_SURICATA_INLINE_VERIFIED` | Suricata deployment mode and traffic path confirmation |
| `WAZUH_API_URL`, `WAZUH_API_USER`, `WAZUH_API_PASSWORD`, `WAZUH_API_TOKEN` | Wazuh manager API |
| `CLAMAV_HOST` | Optional ClamAV daemon for evidence uploads |
| `VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY` | Optional reputation lookups |
| `TRISHIELD_ENABLED`, `TRISHIELD_FIREWALL_APPLY`, `TRISHIELD_AUTO_APPLY`, `TRISHIELD_PROVIDER`, `TRISHIELD_MAX_RULES` | TriShield layer switches and response gates |
| `SF_IP_HMAC_KEYS`, `SF_IP_HMAC_KEY`, `SF_IP_VAULT_KEYS`, `SF_IP_VAULT_KEY`, `SF_IP_KEY_VERSION` | IP Shield fingerprints and address vault |
| `RESEND_API_KEY`, `EMAIL_FROM`, `APP_BASE_URL` | Email verification and password reset delivery |

The adapter-specific variables and probe commands are in [docs/trishield/DEPLOYMENT_RUNBOOK.md](docs/trishield/DEPLOYMENT_RUNBOOK.md).

## Database setup and migrations

- The database is SQLite in WAL mode. No external database is required.
- Schema version 9. Nine numbered migrations in `backend/src/migrations/` create 52 tables and 57 indexes.
- Migrations run automatically at startup before the port opens. Each applies in one transaction with its recorded checksum and `PRAGMA user_version` bump.
- A migration lock guards against concurrent runners. A lock that cannot be proven dead is never reclaimed; see [MIGRATION-LOCK-RECOVERY.md](docs/security-hardening/MIGRATION-LOCK-RECOVERY.md).
- An upgrade of a database that already holds data writes and verifies an encrypted backup first when a backup key is configured.
- `npm run backup` creates an encrypted, verified artifact. `npm run backup:drill` runs the restore drill. `npm run db:check` reports file modes, schema version, pragma state and WAL size; on Windows the POSIX mode checks report as not applicable and the overall status stays `ATTENTION` unless every check passes.
- The database file is not encrypted by the application. Volume encryption (BitLocker, LUKS, encrypted disk) is required for real data.

## Frontend startup

```powershell
npm run dev:web        # Vite on :5173 with API proxy
npm run build          # TypeScript check and production bundle into frontend/dist
```

The production client is served by the API from `frontend/dist`. New routes are lazy loaded. Light, dark and system themes are selected from `sf-theme` and applied before first paint by `frontend/public/theme-init.js`.

## Backend startup

```powershell
npm run dev:api        # node --watch src/index.js on :4000
npm start              # node backend/src/index.js, serves the built client too
```

Health checks: `GET /api/health` (liveness, unauthenticated, no tenant data) and `GET /api/health/ready` (database check and rate limit store name).

## SDK and collector setup

### Website SDK

`packages/sdk-node` is a private server-side package with no runtime dependencies. It batches explicit events and a heartbeat to `POST /api/v1/ingest/website-events` using a website API key created in the dashboard for a verified site. The key must stay on the server. Options are documented in [packages/sdk-node/README.md](packages/sdk-node/README.md).

### Collector tokens

Collector tokens are created in the TriShield page, stored hashed and shown once. They authenticate `POST /api/trishield/ingest/:kind` where `:kind` is `suricata`, `wazuh` or `waf`. The token resolves the organization; the payload cannot choose it.

### Suricata EVE tailer

```powershell
node scripts/trishield-eve-tail.mjs --help
```

The tailer reads EVE JSON and posts alerts to the Suricata collector endpoint. It skips malformed lines and never replays records after a restart. EVE events are telemetry evidence; they do not prove prevention.

### Wazuh

The manager is read through `backend/src/lib/wazuh.js` (`GET /manager/info` and `GET /agents`) and returned by the adapter as `manager_api` and `agent_coverage`. File integrity and vulnerability findings would need indexer access and are not implemented.

## Testing instructions

```powershell
npm test               # backend suite, isolated database per test file (about 3.5 minutes)
npm run test:sdk       # Node SDK tests (13)
npm run typecheck      # TypeScript project check
npm run build          # production client bundle
npm run scan:secrets   # repository secret pattern scan
npm run check:theme    # Astryx theme output matches source
npm run check:astryx   # Astryx rules and lazy routes check
npm run check:firewall # nftables emulation check; needs Linux on a real host
npm run db:check       # database at-rest report

# browser suite
cd frontend
npx playwright install chromium   # once
npm run test:a11y
```

Last measured results on Windows, Node 24, before this documentation update:

| Check | Result |
| --- | --- |
| `npm test` | 310 tests, 306 pass, 0 fail, 4 skipped (the 4 skipped are POSIX permission tests on Windows) |
| `npm run test:sdk` | 13 tests, 13 pass |
| `cd frontend && npm run test:a11y` | 92 tests, 92 pass |
| `npm run typecheck` | pass |
| `npm run build` | pass |
| `npm run check:theme` | outputs up to date |
| `npm run check:astryx` | pass |
| `npm run scan:secrets` | clean |
| `npm run check:firewall` | BLOCKED on Windows, needs a Linux host |
| `npm run db:check` | exit 0, overall ATTENTION because POSIX mode checks are platform-blocked |

Notes from the last runs:

- Run the backend suite without heavy competing processes. The test helper waits 15 seconds for a server to start; one run under contention failed 7 tests in `admin-mfa.test.mjs` with "Server did not start in time", and the same file passed 7 of 7 alone, with a second full run at 306 pass and 0 fail.
- Playwright needs browsers in its configured path. If `PLAYWRIGHT_BROWSERS_PATH` points at an empty directory, set it to the installed location (for example `%LOCALAPPDATA%\ms-playwright`) for the run.
- The accessibility scan waits for finite entrance animations to settle before calling axe. Scanning mid fade reports false contrast failures on colours that pass once settled.

## Security controls

| Control | Implementation |
| --- | --- |
| Password storage | scrypt with per-user salt, async on request paths, `timingSafeEqual` comparison |
| MFA | TOTP, enrolment requires the current password, five minute login challenge, eight single-use recovery codes hashed with SHA-256 |
| Sessions | 32-byte random tokens stored as SHA-256 digests, HttpOnly SameSite=Lax cookie, `Secure` in production, ten-session cap, rotation on password change |
| CSRF | Session-bound token required in `x-csrf-token` for cookie-authenticated writes; origin check on state-changing requests |
| Rate limits | Per-IP and per-account limits on authentication, registration and password reset; shared Redis store when configured |
| Tenant isolation | `org_id` from the session or API key on every query; cross-tenant reads return 404; verified by tests |
| Input validation | Zod schemas on request bodies; strict batch validation on ingestion endpoints |
| SSRF | URL scanner refuses loopback, private, link-local and reserved targets and non-HTTP schemes; tested |
| Uploads | Magic-byte checks, optional ClamAV scan, SHA-256 evidence records |
| Audit | Append-only per-organization hash chain with verification endpoint; fail-closed writes |
| Secrets | No secret in the frontend bundle; provider tokens are server-side only; secret scan script in CI |
| Headers | CSP for HTML, frame denial, nosniff, referrer policy, HSTS guidance for the proxy |
| Response safety | Typed actions only, administrator approval, expiry, idempotency, read-back verification, rollback, protected address refusal |
| Database | Parameterized SQL only, `secure_delete`, `trusted_schema=OFF`, migration lock and checksum, encrypted backups |

Detailed evidence and residual gaps: [docs/SECURITY.md](docs/SECURITY.md), [docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md) and [docs/trishield/THREAT_MODEL.md](docs/trishield/THREAT_MODEL.md).

## Authentication and authorization

- Roles: `viewer` reads; `analyst` adds operational writes such as detection feedback; `admin` manages users, settings, integrations, policies, key creation and deletion.
- Role checks are enforced by route middleware (`requireRole`), not by hiding buttons.
- Sensitive actions (API key creation and revocation, website deletion, permanent firewall changes) require recent authentication through `POST /api/auth/step-up`.
- An organization is always derived from the authenticated session. The server ignores any `orgId` or `organizationId` in the request body.
- API keys for website ingestion authenticate the route alone; the organization and site come from the key row.

## Data privacy and secret handling

- The application never sends event bodies, raw requests or secrets to a model. There is no model call in the repository.
- Event `raw` fields are built from allowlists per provider. Credential-like attribute names are dropped at ingest and in the SDK.
- Failure records from provider adapters never include the request, the token or the response body.
- Demo records, simulation records and real records are labelled distinctly, and demo reset removes only the demo batch.
- `.env`, databases, backups, logs, evidence uploads and build output are ignored by Git. `npm run scan:secrets` checks for website keys, private key blocks and AWS access key ids.
- The sanitized demo snapshot in `demo/` contains only synthetic records; sessions, audit logs, API keys, evidence and personal data were removed before publishing.

## Deployment instructions

```powershell
npm run build
npm start            # API and built client on PORT, default 4000
```

- Put a TLS terminating reverse proxy in front. Set `SF_TRUST_PROXY=true` only when that proxy overwrites `X-Forwarded-For`.
- Persist `SF_DATA_DIR` and `BACKUP_DIR` on separate volumes. Keep the backup key outside the database and the backup directory.
- Set `NODE_ENV=production`, leave `SF_DEMO_MODE` unset, and provide `SF_BOOTSTRAP_EMAIL` and `SF_BOOTSTRAP_PASSWORD` on the first start.
- `Dockerfile` is a multi-stage build with a non-root runtime user. `docker-compose.yml` maps port 4000 and a data volume.
- Single-node SQLite is the supported runtime. PostgreSQL schema tooling exists for tests, but application runtime support on PostgreSQL is not implemented.
- Provider connectivity needs outbound HTTPS from the API host to `api.cloudflare.com` and the Wazuh manager.

No production deployment was performed as part of this repository work. Full procedure: [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) and [docs/trishield/DEPLOYMENT_RUNBOOK.md](docs/trishield/DEPLOYMENT_RUNBOOK.md).

## Configuration examples

Local development:

```dotenv
PORT=4000
NODE_ENV=development
SF_DATA_DIR=./backend/data
SF_TRUST_PROXY=false
```

Production first start (values are placeholders):

```dotenv
NODE_ENV=production
PORT=4000
SF_DATA_DIR=/var/lib/secureflow
SF_BOOTSTRAP_EMAIL=admin@your-domain.example
SF_BOOTSTRAP_PASSWORD=<generate a strong password>
BACKUP_DIR=/var/backups/secureflow
BACKUP_ENCRYPTION_KEY=<32 random bytes, base64>
```

Read-only provider checks (values are placeholders):

```dotenv
SF_CLOUDFLARE_API_TOKEN=<token with Zone:Read, Zone WAF:Read, DNS:Read>
SF_CLOUDFLARE_ZONE_NAMES=college.example
SF_SURICATA_MODE=ids
WAZUH_API_URL=https://wazuh.example:55000
WAZUH_API_USER=<read-only API user>
WAZUH_API_PASSWORD=<password>
```

Keep `TRISHIELD_FIREWALL_APPLY=false` and `TRISHIELD_AUTO_APPLY=false` until a staging provider has been verified.

## Limitations and integration status

- **Provider adapters are read only and unverified against live providers here.** Cloudflare, Suricata and Wazuh adapters pass fixture tests; no token, manager or sensor exists in this environment, so every live state is `NOT_CONFIGURED` or `BLOCKED`.
- **Collector telemetry is not yet matched by detection rules.** Suricata, Wazuh and WAF events are normalized and stored but no platform rule matches their event types. The complete ingestion to incident chain is the website SDK pipeline.
- **Firewall enforcement on a real kernel is `BLOCKED` on Windows.** The nftables connector is tested with an emulator. A staging block with read-back was not executed.
- **Suricata inline prevention is declared `UNSUPPORTED`** unless both `SF_SURICATA_MODE=ips` and `SF_SURICATA_INLINE_VERIFIED=true` are set after the traffic path is verified.
- **Wazuh file integrity and vulnerability findings are not implemented** (no indexer client).
- **ClamAV scanning is optional and live unverified.** Without `CLAMAV_HOST`, evidence is stored with `scan_status` marking it not scanned, never clean.
- **YARA, Sysmon and Zeek are configuration surfaces only.**
- **Detection is threshold based and deterministic.** No machine learning, no AI scoring.
- **Response automation records actions as simulated** for the SOAR workflow module because no EDR or identity connector exists. The TriShield firewall path is real code but defaults to dry run and requires explicit flags and approval.
- **Password reset and email verification need SMTP or a verified Resend domain.** Without a provider, delivery is unverified.
- **MFA is TOTP only.** WebAuthn and SSO are not implemented.
- **Website protection production gate G1 is blocked** (no verified-email requirement before adding a website); the feature is off in production by default.
- **The database file is not encrypted by the application.** Volume encryption is required.
- **PostgreSQL runtime support is not implemented.**
- **No penetration test or production deployment has been performed.**
- **No LICENSE file exists.** See the license section below.

The full list with impact and mitigation is in [docs/KNOWN_LIMITATIONS.md](docs/KNOWN_LIMITATIONS.md).

## Roadmap

1. **Connect collector telemetry to detection rules and incidents.** Add rules over `suricata.*`, `wazuh.*` and `waf.*` events with false-positive fixtures, then verify the end-to-end chain.
2. **Verify one provider read path per provider with real credentials.** Cloudflare token, Wazuh manager, Suricata sensor; record the evidence timestamps.
3. **Origin protection verification.** Restrict origin ingress to Cloudflare egress and document the test on a staging host.
4. **Staging firewall action.** Execute one approved block through a real adapter, read it back, roll back; mark acceptance criterion 4 passed only then.
5. **Real host and scan integrations.** Wazuh indexer client for file integrity and vulnerability findings; ClamAV in staging; YARA matching.
6. **Operator UI for adapter evidence.** Surface the read-only adapter catalog and probe results in the TriShield page.
7. **Email delivery and verified-email gate.** Unblocks website protection production gate.
8. **SSO and WebAuthn.** TOTP exists; organisation MFA policy and hardware authenticators do not.
9. **PostgreSQL runtime path and shared sessions.** Needed for horizontal scaling.
10. **Independent security assessment.**

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). In short: Node 24, run `npm run install:all`, keep the server, client and tests in step, run `npm test`, `npm run test:sdk`, `npm run typecheck`, `npm run build` and `npm run scan:secrets` before a pull request, never commit secrets or databases, and label synthetic data.

## Security vulnerability reporting

Do not open a public issue for a live vulnerability. Use the GitHub repository Security tab to open a private security advisory with reproduction steps, the affected endpoint and the impact. Do not include real credentials or customer data. The operator-facing policy is in [docs/SECURITY.md](docs/SECURITY.md).

## License

No license file is present in this repository. The packages declare `private: true` and the SDK declares `UNLICENSED`. Without a license, default copyright applies and redistribution or reuse needs the owner's permission. Add a license file before distributing the code.

## Contact and project ownership

The repository belongs to the GitHub account `ksiddhartha2008-ux` (remote `https://github.com/ksiddhartha2008-ux/security-system-`). No public email address, website or support channel is recorded in the repository; use GitHub issues for non-sensitive questions and a private security advisory for vulnerabilities.

## Documentation

- [docs/README.md](docs/README.md) - documentation index by category
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) - components, data model, request flow
- [docs/TRISHIELD_INFRASTRUCTURE.md](docs/TRISHIELD_INFRASTRUCTURE.md) - TriShield layers and the adapter contract
- [docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md) - assets, trust boundaries, threats and controls
- [docs/DATA_FLOW.md](docs/DATA_FLOW.md) - event and response data flows
- [docs/INTEGRATIONS.md](docs/INTEGRATIONS.md) - integration status and setup
- [docs/TESTING.md](docs/TESTING.md) - test suites, commands and last results
- [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) - conventions and extension points
- [docs/ROADMAP.md](docs/ROADMAP.md) - prioritised work
- [docs/KNOWN_LIMITATIONS.md](docs/KNOWN_LIMITATIONS.md) - honest limits and blockers
- [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) and [docs/trishield/DEPLOYMENT_RUNBOOK.md](docs/trishield/DEPLOYMENT_RUNBOOK.md)
- [docs/API_DOCUMENTATION.md](docs/API_DOCUMENTATION.md) - endpoint reference
- [docs/SECURITY.md](docs/SECURITY.md) - controls, threat model, reporting
- [docs/trishield/INTEGRATION_MATRIX.md](docs/trishield/INTEGRATION_MATRIX.md) - provider capability matrix
- [docs/trishield/TEST_AND_VERIFICATION_REPORT.md](docs/trishield/TEST_AND_VERIFICATION_REPORT.md) - exact test evidence
- [docs/trishield/IMPLEMENTATION_STATUS.md](docs/trishield/IMPLEMENTATION_STATUS.md) - acceptance criteria status
