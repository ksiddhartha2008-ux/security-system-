# TriShield Infrastructure

TriShield is the infrastructure defense architecture of SecureFlow AI. It is a
three-layer model (perimeter and network, application and identity, endpoint and
data) with a central control plane and a provider adapter boundary. This document
maps each element to the code that exists today and states what is not built.

For the per-capability matrix with credentials, setup and blockers, see
[trishield/INTEGRATION_MATRIX.md](trishield/INTEGRATION_MATRIX.md). For the
mandatory record from the infrastructure-first pass, see
[trishield/IMPLEMENTATION_STATUS.md](trishield/IMPLEMENTATION_STATUS.md).

## 1. Three layers and the control plane

```mermaid
flowchart TB
  subgraph L1["Layer 1: Perimeter and Network"]
    CDN["CDN and DDoS protection<br/>(provider side)"]
    WAF["Managed WAF<br/>(provider side)"]
    RL["Rate limiting and bot protection<br/>(provider side)"]
    ORIGIN["Origin protection<br/>proxied DNS state, address inventory"]
    FW["Firewall<br/>nftables or Cloudflare connector"]
    NET["Network telemetry<br/>Suricata EVE, flow records"]
  end
  subgraph L2["Layer 2: Application and Identity"]
    APPT["Application telemetry<br/>website SDK, WAF records"]
    ID["Authentication, MFA, RBAC,<br/>sessions, API keys"]
    DET["Application attack detection<br/>web rules, website rules"]
  end
  subgraph L3["Layer 3: Endpoint and Data"]
    EP["Endpoint telemetry<br/>Wazuh agents"]
    MAL["Malware scanning<br/>optional ClamAV"]
    DB["Database and backup<br/>integrity, encrypted backups"]
  end
  subgraph CP["Central Security Control Plane"]
    INV["Asset and address inventory"]
    REG["Integration registry and adapters"]
    ING["Ingestion and normalization"]
    RULE["Detection and correlation"]
    INC["Incidents and investigation"]
    RESP["Approved response engine"]
    AUD["Audit chain and reports"]
  end
  L1 --> CP
  L2 --> CP
  L3 --> CP
  REG -. "read-only probe" .-> L1
  REG -. "read-only probe" .-> L3
```

## 2. Layer 1: perimeter and network

| Element | Code | Status |
| --- | --- | --- |
| CDN and DDoS protection | Not configured by this application; provider state is read by the Cloudflare adapter | `zone_metadata` capability; NOT_CONFIGURED here |
| Web Application Firewall | Provider side; `waf_rulesets` capability reads ruleset count and phases | NOT_CONFIGURED here |
| Bot protection | No probe | Not implemented |
| Rate limiting | Provider side; `rate_limits` capability reads rate limit rules where the plan exposes them | NOT_CONFIGURED here |
| Origin protection | `services/infraAddresses.js` (inventory, classification, protection status); `dns_proxy_state` reports proxied and unproxied names; `firewall.js` refuses protected addresses | Inventory exists; origin ingress restriction is an operator step and is not verified |
| Firewall | `services/firewall.js`: nftables connector and Cloudflare access-rule connector, `proposeAction`, `approveAction`, `executeAction`, `rollbackAction`, read-back | Lifecycle TESTED with fakes and an emulator; real kernel BLOCKED on Windows; staging execution BLOCKED |
| Suricata IDS/IPS | `services/integrations/suricata.js`, `scripts/trishield-eve-tail.mjs`, collector ingest | Telemetry adapter implemented; inline prevention UNSUPPORTED unless declared and verified |
| Network event collection | `routes/trishieldIngest.js`, `services/trishieldIngest.js` | TESTED |

## 3. Layer 2: application and identity

| Element | Code | Status |
| --- | --- | --- |
| Application security telemetry | `routes/ingest.js`, `services/websiteIngest.js`, `services/websitePipeline.js`, WAF collector | TESTED |
| API protection | CSRF binding, origin check, per-route rate limits, auth middleware | TESTED |
| Authentication monitoring | `routes/auth.js`, events feeding platform rules | TESTED |
| Session security | `lib/auth.js`, session table, recent-auth gate | TESTED |
| MFA events | `lib/totp.js`, `routes/auth.js` | TESTED |
| Authorization monitoring | RBAC middleware, audit entries, `auth.privileged_login` rule | TESTED |
| Application attack detection | `services/detection.js` (`web-attack`), `services/websiteRules.js` (14 rules) | TESTED |
| Protection of institutional applications | Website protection feature | TESTED, production launch gate G1 BLOCKED |

## 4. Layer 3: endpoint and data

| Element | Code | Status |
| --- | --- | --- |
| Endpoint telemetry | Wazuh collector ingest, `endpoint_agents` table | TESTED with records |
| Wazuh integration | `lib/wazuh.js` (manager info, agents), `services/integrations/wazuh.js` | Adapter implemented; real manager BLOCKED |
| File integrity monitoring | Needs Wazuh indexer access | Not implemented |
| Vulnerability findings | Application vulnerability register exists; Wazuh vulnerability feed not implemented | PARTIALLY IMPLEMENTED |
| Malware scanning | `CLAMAV_HOST`, evidence upload path in `routes/forensics.js` | IMPLEMENTED; live scanner UNVERIFIED |
| YARA | `YARA_RULES_PATH` shown in settings status only | PLANNED |
| Database security monitoring | `services/database/`, migration lock, `npm run db:check`, at-rest pragmas | TESTED on Windows; POSIX checks BLOCKED there |
| Backup and recovery visibility | `services/backup/`, `npm run backup`, `npm run backup:drill` | TESTED; no encrypted backup exists in this checkout |

## 5. Central control plane

| Function | Code |
| --- | --- |
| Asset inventory | `routes/assets.js`, `services/infraAddresses.js` |
| Integration management | `services/integrations/index.js` registry, `services/trishieldHealth.js`, `routes/trishield.js` |
| Event ingestion | `routes/ingest.js`, `routes/events.js`, `routes/trishieldIngest.js` |
| Event normalization | `services/websiteIngest.js`, `services/trishieldIngest.js` |
| Detection engine | `services/detection.js` (12 platform rules), `services/websiteRules.js` (14 website rules) |
| Threat intelligence | `routes/intel.js`, `services/reputation.js` (optional VirusTotal and AbuseIPDB lookups) |
| Event correlation | `services/correlation.js`, `services/websiteIncidents.js` |
| Risk scoring | `scoreDetection` in `services/detection.js` |
| Incident management | `routes/incidents.js` |
| Investigation | `routes/investigations.js`, `routes/forensics.js` |
| Response approvals and execution | `services/firewall.js`, `services/trishieldPolicy.js`, `routes/trishield.js` |
| Verification and rollback | read-back in `executeAction`, `rollbackAction` |
| Audit logs | `lib/audit.js`, `routes/settings.js` verification endpoint |

## 6. Complete flow

```mermaid
sequenceDiagram
  participant Infra as Protected infrastructure
  participant Col as Collectors and providers
  participant API as SecureFlow API
  participant DB as SQLite
  participant Ops as Administrator
  Infra->>Col: events, logs, alerts
  Col->>API: ingest with collector token or API key
  API->>API: validate and normalize
  API->>DB: security_events (org scoped, origin labelled)
  API->>DB: detections with score factors
  API->>DB: incidents and incident_events
  Ops->>API: investigate, record evidence
  Ops->>API: propose typed action
  Ops->>API: approve with recent authentication
  API->>Infra: provider connector call (block or unblock)
  API->>Infra: read back provider state
  API->>DB: audit_logs hash chain
  API->>Infra: rollback while TTL is active
```

## 7. The adapter boundary

The adapter layer in `backend/src/services/integrations/` is read only.

| File | Role |
| --- | --- |
| `contract.js` | States, capability and evidence constructors, failure classification, `summarizeState`, `assertAdapter` |
| `cloudflare.js` | Cloudflare API v4 read-only adapter: zone metadata, proxied DNS state, WAF rulesets, rate limits |
| `suricata.js` | Suricata EVE telemetry freshness and inline prevention declaration |
| `wazuh.js` | Wazuh manager health and agent coverage (24 hour heartbeat window) |
| `index.js` | Registry: static catalog, sequential probe with per-adapter failure isolation |

States: `NOT_CONFIGURED`, `CONFIGURED`, `CONNECTED`, `VERIFIED`, `DEGRADED`,
`ERROR`, `UNAVAILABLE`. A state of `VERIFIED` means every supported capability
returned evidence with a timestamp. It does not mean an attack was blocked.

API surface:

- `GET /api/trishield/integrations` - catalog, any authenticated role, no
  outbound call.
- `GET /api/trishield/integrations/:key` - probe one adapter, administrator
  only, rate limited to 12 per minute, audited.

## 8. What telemetry does and does not prove

- Telemetry collection alone does not block attacks. Storing events, raising
  detections and opening incidents are visibility operations.
- IDS and IPS are different deployment modes. An EVE event proves a sensor
  observed traffic. It does not prove a packet was dropped.
- A server-side SDK reports what the application chose to send. It does not
  block a request.
- WAF, firewall and endpoint enforcement require a real provider or host-side
  integration. This repository ships one response path (`firewall.js`) and it
  is off by default.
- AI recommendations cannot authorize destructive actions. No model exists in
  this codebase, and the response path is deterministic with human approval.

## 9. Acceptance status (infrastructure-first pass)

| # | Criterion | Status |
| --- | --- | --- |
| 1 | Cloudflare, Suricata, Wazuh adapter paths implemented; blockers recorded | PASSED |
| 2 | Real read-only connection per configured provider, otherwise labelled mocks | BLOCKED (no credentials, manager or sensor) |
| 3 | Ingestion through normalization, storage, detection, incident and audit | PASSED for website SDK path; collector path stops at storage |
| 4 | Approved staging action executed, read back, verified | BLOCKED (no staging credentials) |
| 5 | No protection claims without evidence | PASSED |
| 6 | Existing tests remain passing | PASSED |

Evidence: [trishield/TEST_AND_VERIFICATION_REPORT.md](trishield/TEST_AND_VERIFICATION_REPORT.md).
