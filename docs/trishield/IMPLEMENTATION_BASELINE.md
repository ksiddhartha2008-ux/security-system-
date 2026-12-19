# Implementation Baseline

Recorded before Phase B changes landed. This file describes what the repository
already contained, what was reused, and what could not be observed from this
machine. It is deliberately factual: no provider was reachable during this work,
so every external fact below is a blocker, not an assumption.

## 1. Repository state at baseline

| Item | Value |
| --- | --- |
| Branch | `phase-2.3-migration-safety` |
| HEAD at baseline | `59efc7d` (two UI commits above the pushed `8cab2ab`) |
| Database schema | v9, migrations `001_init` through `009_password_reset` |
| Migration files | 9 |
| `CREATE TABLE` statements across migrations | 52 |
| Backend test files | 37 before this work (41 after the four integration suites) |
| Backend suite at baseline | 273 tests, 269 pass, 4 skipped, 0 fail |

The working tree also carried the uncommitted UI work from the previous task
(`frontend/src/styles.css`, `frontend/src/components/motion.tsx`,
`frontend/e2e/a11y.spec.ts`, theme source and generated files). This work does not
touch those files.

## 2. TriShield code that already existed

| File | Size | What it does |
| --- | --- | --- |
| `backend/src/services/trishieldHealth.js` | 19,447 B | Integration states (`NOT_CONFIGURED`, `CONFIGURED`, `CONNECTED`, `VERIFIED`, `DEGRADED`, `ERROR`, `UNAVAILABLE`), per-provider setup guidance, `DEFINITIONS`, `checkIntegration`, `healthSummary`, `integrationHealth` |
| `backend/src/services/trishieldIngest.js` | 15,167 B | Collector tokens (`createCollector`, `revokeCollector`, `listCollectors`), event ingest, `collectorHealth`, `endpointSummary` |
| `backend/src/services/trishieldPolicy.js` | 4,882 B | Deny-by-default response policy: severity and category allowlists, protected-address guard, synthetic-source guard, `TRISHIELD_AUTO_APPLY` gate, `DEFAULT_POLICIES`, `ensurePolicies`, `listPolicies` |
| `backend/src/services/firewall.js` | 25,423 B | `proposeAction`, `approveAction`, `executeAction`, `rejectAction`, `rollbackAction`, read-back verification after execution, `firewallStatus`, `listActions`, `listRules`, `refreshFirewallHealth` |
| `backend/src/routes/trishield.js` | 17,622 B before this work | Operator API: overview, health, collectors, endpoints, infrastructure addresses, policies, actions |
| `backend/src/routes/trishieldIngest.js` | 1,364 B | Collector-authenticated ingest endpoint |
| `backend/src/lib/wazuh.js` | 4,089 B | `wazuhConfig()`, `createWazuhClient()` with `health()` (`GET /manager/info`) and `agents()` (`GET /agents`) |

Tables that already existed: `trishield_collectors`, `trishield_policies`,
`trishield_allowlist`, `trishield_health_checks`, `firewall_rules`,
`firewall_actions`.

Detection and correlation already existed and were reused unchanged:

- `backend/src/services/detection.js`: `evaluateRules`, `scoreDetection` (weighted
  risk factors), `refreshAssetRisk`, `ensureRules`.
- `backend/src/services/correlation.js`: `correlateDetections`.
- `security_events` is the normalized event store (single row per event, with
  `source`, `severity`, `category`, `src_ip`, `dest_ip`, `raw`, `occurred_at`).

## 3. Documented but not implemented at baseline

The seven existing files in `docs/trishield/` (`ARCHITECTURE.md`, `INTEGRATIONS.md`,
`IP_SHIELD.md`, `OPERATIONS.md`, `README.md`, `SECURITY.md`, `TEST_EVIDENCE.md`)
described provider integrations, but there was no provider adapter layer. Health
checks in `trishieldHealth.js` used inline per-provider probe functions keyed by a
flat list of `INTEGRATION_KEYS`; there was no shared contract, no capability model,
no per-capability evidence, and no way to distinguish "the token is valid" from
"this control is proven".

Concretely, the gaps this work addresses:

1. **No provider-neutral contract.** Each provider check returned `{state,
   latencyMs, version}`; a 403 on one endpoint could only degrade the whole
   integration, and a 404 (plan does not include the feature) was indistinguishable
   from an outage.
2. **No evidence record.** The state `VERIFIED` was reachable without recording
   what was actually read, when, and from which endpoint.
3. **No read-only Cloudflare adapter.** The firewall service can act on
   Cloudflare, but nothing reported zone status, proxied DNS state, WAF rulesets
   or rate limits with evidence.
4. **No Suricata adapter.** EVE ingestion existed (the tail script and the
   collector), but no adapter declared what that telemetry does and does not
   prove. In particular nothing prevented an operator from assuming an IDS is
   blocking.
5. **No Wazuh adapter.** `lib/wazuh.js` could call the manager, but nothing turned
   manager health and agent heartbeats into a coverage statement.
6. **No operator view of the above.** `/trishield/health` returned a flat list; it
   did not expose per-capability evidence, blockers or limitations.

## 4. What this work adds

New files under `backend/src/services/integrations/`:

| File | Purpose |
| --- | --- |
| `contract.js` | Shared state machine, capability/evidence constructors, failure classification, adapter shape assertion, state summariser |
| `cloudflare.js` | Read-only Cloudflare API v4 adapter, 4 capabilities per configured zone |
| `suricata.js` | Suricata EVE telemetry adapter, 2 capabilities, prevention gated on verified inline path |
| `wazuh.js` | Wazuh manager API adapter, 2 capabilities, agent coverage with 24 h staleness |
| `index.js` | Registry: static catalog, sequential probe with per-adapter failure isolation, default wiring |

Route additions in `backend/src/routes/trishield.js`:

- `GET /trishield/integrations`: static catalog, any authenticated role.
- `GET /trishield/integrations/:key`: probe one adapter, admin only, rate limited
  to 12 per minute per caller, audit event `trishield.integration.probed`.

Tests added: `integration-contract.test.mjs`, `integrations-cloudflare.test.mjs`,
`integrations-adapters.test.mjs`, `integrations-api.test.mjs`.

## 5. Reuse decisions

- The existing `trishieldHealth.js` `INTEGRATION_KEYS` and `/trishield/health`
  behaviour were left unchanged. The new adapter layer is additive; nothing in
  the existing health path depends on it, so a probe failure cannot break the
  existing health page.
- The existing firewall action pipeline (`proposeAction` to `approveAction` to
  `executeAction` to read-back to `rollbackAction`) was left unchanged. The new
  adapters declare `supportedActionTypes: []` and are read-only.
- The existing `lib/wazuh.js` client was wrapped, not replaced.
- Existing collector rows and `security_events.source` values were reused; no
  schema migration was added for this layer.

## 6. Blockers recorded at baseline

| Blocker | Effect |
| --- | --- |
| No Cloudflare API token or zone list in this environment | Cloudflare adapter can only be tested against fixtures; real verification is `BLOCKED` |
| No Suricata sensor and no reachable collector in this environment | Suricata adapter tests run against injected collectors; live freshness is `BLOCKED` |
| No Wazuh manager, no API user | Wazuh adapter tests run against a stub client; live manager and agent coverage is `BLOCKED` |
| No staging host and no staging credentials | No approved staging response can be executed and verified; acceptance criterion 4 is `BLOCKED` |
| Repository lives inside a OneDrive folder | Dehydration and torn-read risk for SQLite files; no provider impact |
| Git push requires interactive credentials | Commits stay local until an operator signs in; not a code blocker |

No topology, credential or provider fact in this document was inferred from
documentation without saying so. Where a provider endpoint was used from memory
rather than read in this session, the adapter is written defensively so an
incorrect path returns a normal `UNSUPPORTED` or `BLOCKED` capability.
