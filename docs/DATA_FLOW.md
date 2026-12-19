# Data Flow

How events, findings and response actions move through SecureFlow AI. The
normalized event schema is in [trishield/TELEMETRY_SCHEMA.md](trishield/TELEMETRY_SCHEMA.md).
The code references below are the source of truth.

## 1. Event sources

| Source | Entry point | Authentication | Normalized `source` value |
| --- | --- | --- | --- |
| Website Node SDK or raw HTTP batch | `POST /api/v1/ingest/website-events` | Website API key in `Authorization` | `sdk` or website source value set by the pipeline |
| Suricata tailer or forwarder | `POST /api/trishield/ingest/suricata` | Collector bearer token (`kind = suricata`) | `suricata` |
| Wazuh forwarder | `POST /api/trishield/ingest/wazuh` | Collector bearer token (`kind = wazuh`) | `wazuh` |
| WAF log shipper | `POST /api/trishield/ingest/waf` | Collector bearer token (`kind = waf`) | `waf:<provider>` |
| Session API (authenticated user or simulation) | `POST /api/events`, simulation pipeline | Session cookie or API key | route dependent |
| Demo generator | `POST /api/demo/...` | Admin session | demo origin labelled `DEMO` |
| Threat simulation | `services/simulation.js` | Admin session | `SIMULATED` |

The organization is never taken from the payload. A website key resolves the
site and its organization. A collector token resolves one collector and its
organization. A session resolves `req.user.orgId`.

## 2. Ingestion pipeline

```mermaid
flowchart TD
  A["Request body"] --> B{"Transport checks<br/>content type, size, encoding"}
  B --> C["Authenticate: API key or collector token or session"]
  C --> D["Parse and validate record schema"]
  D --> E{"Duplicate?"}
  E -- yes --> F["Count as duplicate, do not store"]
  E -- no --> G["Insert security_events<br/>org_id, source, severity, category, raw allowlist, occurred_at"]
  G --> H["Upsert endpoint_agents for Wazuh records"]
  H --> I["evaluateRules(orgId)"]
  I --> J["correlateDetections or correlateWebsiteDetections"]
  J --> K["refreshAssetRisk(orgId)"]
  K --> L["Post-commit job row removed, SSE event broadcast"]
  G --> M["Policy evaluation<br/>evaluateEventForBlock"]
  M --> N{"Decision"}
  N -- none/monitor --> O["Recorded only"]
  N -- propose --> P["firewall_actions row awaiting approval"]
```

- Collector routes run a per-token rate limit (600 requests per minute per
  caller at the route level).
- Website ingest rejects an invalid key before reading the body, enforces the
  batch limit and records rejected key use without the key value.
- A failed post-commit pipeline leaves a `website_jobs` row with an error and a
  retry time, so stored events are not lost. A server restart does not replay
  already accepted records twice because dedupe keys are stored.

## 3. Detection

`evaluateRules(orgId, { write, dataOrigin })` in `backend/src/services/detection.js`:

- Loads enabled rules for the organization from `detection_rules`.
- Each rule runs a bounded SQL aggregate over its window. Platform rules read
  `security_events` (and `network_events` for flow rules). Website rules live in
  `services/websiteRules.js` and read website event fields.
- `scoreDetection({ severity, confidence, factors, assetCriticality })` adds
  capped factor weights to the base severity and confidence lift.
- Duplicate suppression compares a rule signature with detections from the last
  two hours.
- A written detection stores `explanation` JSON: rule key, factors, observed
  values, score model. The UI displays them.
- `refreshAssetRisk(orgId)` recalculates risk for the affected assets.

Rules and event types:

| Rule family | Count | Event types or tables |
| --- | --- | --- |
| Platform rules | 12 | `login_attempts` derived events, `security_events`, `network_events`, `phishing_scans` |
| Website rules | 14 | normalized website events (`w-auth-*`, `w-req-*`, `w-acc-*`, `w-intel-*`, `w-db-*`, `w-api-*`) |

Gap: no platform rule matches `suricata.*`, `wazuh.*` or `waf.*` event types
produced by collector ingestion. Those records are stored and visible through the
API but do not create detections today.

## 4. Correlation and incidents

- **Platform:** `services/correlation.js` takes open detections with risk score
  70 or above that are not linked to an incident, links related events sharing
  an asset or source address in the last two hours, and inserts one incident
  with `incident_events` rows (`created`, `evidence`) carrying the detection id,
  event ids and the correlation method.
- **Website:** `services/websiteIncidents.js` groups website detections by site,
  source address and account, sets priority from severity and site criticality,
  and writes the same timeline and evidence rows.
- **Manual:** `POST /api/detections/:id/promote` opens an incident from one
  detection and writes an audit entry.
- Incident state changes, notes and assignments are written by
  `routes/incidents.js` with audit entries.

## 5. Investigation and evidence

- Investigation notes and findings belong to an incident or stand alone.
- `POST /api/forensics` stores an evidence file with a SHA-256 hash, a magic-byte
  type check, an optional ClamAV scan result and custody records.
- Custody records are not hash-chained (known limitation).

## 6. Response

```mermaid
stateDiagram-v2
  [*] --> proposed: proposeAction (typed, validated)
  proposed --> approved: administrator approves
  proposed --> rejected: administrator rejects
  approved --> executed: connector call succeeds
  approved --> failed: connector fails
  executed --> verified: read-back matches intent
  executed --> failed: read-back mismatch
  verified --> rolled_back: rollbackAction (block_ip only)
  proposed --> expired: TTL passes
```

- The deterministic auto-block policy (`evaluateEventForBlock`) is disabled by
  default. It only proposes a temporary `block_ip` for a public address that is
  not protected, skips synthetic events, and still requires
  `TRISHIELD_AUTO_APPLY=true` to execute in auto mode.
- `firewall.js` refuses private, loopback, link-local, multicast, reserved,
  allowlisted and management addresses before any provider call.

## 7. Audit and reporting

- `lib/audit.js` appends an entry per organization in a hash chain
  (`audit_logs`), with actor, action, resource, IP, request id and metadata.
- `GET /api/settings/audit-logs/verify` recomputes the chain.
- Reports are assembled from SQL aggregates in `services/reports.js` and can be
  exported; CSV export neutralizes formula injection.

## 8. Origin labels

| Label | Meaning | How it enters |
| --- | --- | --- |
| `REAL` (default) | Live or imported telemetry | Ingest routes, SDK, collectors |
| `DEMO` | Deterministic demo workspace batch | `services/demo.js`, batch id recorded |
| `SIMULATED` | Threat simulation run | `services/simulation.js` |

Synthetic or demo events are excluded from automated response. The demo reset
deletes only rows with the demo origin and batch id.
