# Target Architecture

This describes the architecture the repository is building toward and, for each
box, whether it exists in code today. The three-layer diagram from the TriShield
brief maps onto existing modules; nothing here is a new product.

## 1. Control plane

```
                    SecureFlow API (Express, :4000)
                                |
        +-----------------------+-----------------------+
        |                       |                       |
   Operator routes        Ingest routes           Scheduler
   /api/trishield/*       /api/trishield/ingest    website + health jobs
        |                       |                       |
        +-----------+-----------+-----------------------+
                    |
             Application services
   detection.js -> correlation.js -> incidents -> firewall.js
        |
   integration adapters (read only)
        |
   Cloudflare API v4   Suricata EVE   Wazuh manager
```

Everything above the adapter line is implemented. The adapter line is new and
read only. The response path below the incident table already existed.

## 2. Layer mapping

### Layer 1: Perimeter and network

| Diagram item | In this repository | Status |
| --- | --- | --- |
| DDoS protection | Provider-side (Cloudflare). SecureFlow only reads zone state. | Adapter capability: `zone_metadata` evidence. Not configured in this environment. |
| Managed WAF | Provider-side. Read through `GET /zones/{id}/rulesets`. | Adapter capability: `waf_rulesets`. |
| Bot protection | Provider-side. Not probed. | `NOT_CONFIGURED` / no capability claimed |
| Rate limiting | Provider-side. Read through `GET /zones/{id}/rate_limits`. | Adapter capability: `rate_limits` (plan dependent) |
| Origin protection | `services/infraAddresses.js` (address inventory, origin protection status, reveal, sync); adapter reads proxied DNS state. | Address inventory exists. `dns_proxy_state` capability exposes unproxied origin names. Ingress blocking is not verified. |
| Firewall | `services/firewall.js` with propose, approve, execute, read-back, rollback; `trishieldPolicy.js` for the deny-by-default guard. | Implemented for `block_ip` / `unblock_ip` against the existing Cloudflare connector. No staging execution in this work. |
| Suricata IDS/IPS | `services/integrations/suricata.js`, collector ingest, EVE tail script. | Telemetry capability. Prevention is `UNSUPPORTED` unless `SF_SURICATA_MODE=ips` and `SF_SURICATA_INLINE_VERIFIED=true`, and is not deployed here. |

### Layer 2: Application and identity

| Diagram item | In this repository | Status |
| --- | --- | --- |
| Authentication | `lib/auth.js`, `routes/auth.js`, MFA, sessions | Implemented before this work |
| MFA / RBAC | TOTP enrolment, `requireRole`, roles admin / analyst / viewer | Implemented before this work |
| API protection | CSRF token, rate limiting (`lib/ratelimit.js`), auth middleware, origin checks | Implemented before this work |
| Session security | Cookie flags, recent-auth gate for sensitive actions, session revocation | Implemented before this work |
| Access policies | `trishieldPolicy.js`, firewall action approvals | Implemented before this work |
| App security | Detection rules over `security_events`, website ingest pipeline (`services/websitePipeline.js`) | Implemented before this work |
| API abuse detection | Rate limits and detection rules; no dedicated abuse classifier | Partial |

### Layer 3: Endpoint and data

| Diagram item | In this repository | Status |
| --- | --- | --- |
| Endpoint agents | Wazuh agent inventory via `lib/wazuh.js` | Adapter capability `agent_coverage` |
| Wazuh / EDR | `services/integrations/wazuh.js` | Manager health and agent coverage read only. File integrity and vulnerability findings are `UNSUPPORTED` (no indexer client). |
| File integrity | Requires Wazuh indexer access | Not implemented |
| Malware scanning | Not in repository | Not implemented |
| Database security | SQLite file permissions, migration lock (see `docs/security-hardening/MIGRATION-LOCK-RECOVERY.md`), backup encryption drift guard | Partially implemented before this work |
| Backup protection | `services/backup/*`, `npm run backup`, `npm run backup:drill` | Implemented; no encrypted backup exists in this environment |
| YARA / ClamAV | Not in repository | Not implemented |

## 3. The adapter contract

Every provider adapter implements the same shape, enforced by `assertAdapter()`
in `services/integrations/contract.js`:

```
key, provider, product, adapterVersion, supportedApiVersions,
requiredPermissions[], supportedActionTypes[], configured, limitations[]
testConnection()        -> { ok, configured, latencyMs?, diagnosis? }
discoverCapabilities()  -> { capabilities[], limitations }
readConfiguration()     -> provider specific, read only
describe()              -> full operator record (state derived from evidence)
executeAction?()        -> only when supportedActionTypes is non-empty
verifyAction?()         -> required if executeAction exists
```

### States

| State | Meaning |
| --- | --- |
| `NOT_CONFIGURED` | The adapter has nothing to probe. No request leaves the process. |
| `CONFIGURED` | Configured, probed, but no supported capability produced evidence. |
| `CONNECTED` | Every capability answered but none produced evidence. |
| `VERIFIED` | Every supported capability carries evidence with a timestamp. |
| `DEGRADED` | A capability that was meant to be read was refused, throttled or lacked evidence. |
| `ERROR` | Authentication failed, a capability errored, or a response was malformed. |
| `UNAVAILABLE` | Provider outage, timeout or network failure: the credential may be fine. |

A capability is one of `SUPPORTED`, `UNSUPPORTED` (the plan or product does not
offer it), `BLOCKED` (it should be there but could not be read) or `ERROR`.

### Evidence kinds

`CONFIGURATION` < `TELEMETRY` < `READ_BACK` < `TRAFFIC_PATH`. A capability with
no evidence cannot be `SUPPORTED` in the summary; the state drops accordingly.

## 4. Data flow for telemetry

```
Collector (Suricata EVE, Wazuh forwarder, SDK batch)
    -> POST /api/trishield/ingest (collector token, org scoped)
    -> normalize (source, severity, category, src/dest, raw)
    -> security_events
    -> detection.evaluateRules(orgId)
    -> correlation.correlateDetections(orgId)
    -> incidents / alerts with rule key and risk factors
    -> operator approves an action (firewall.js)
    -> adapter executes, reads back, records result
    -> rollback available for a successful block
```

This pipeline existed before the adapter layer. The new adapters do not write to
`security_events`; they only report provider state on demand.

## 5. Tenant isolation

All adapter probes are constructed per request from the caller's `orgId`. The
Cloudflare adapter uses environment credentials (one operator-managed account);
the Suricata adapter reads only the caller's collectors; the Wazuh adapter uses
the environment manager. No capability record is shared between organisations, and
the catalog endpoint returns only static metadata.

## 6. What the diagram shows that is not built

- Bot protection posture is not probed.
- ClamAV, YARA, file integrity and vulnerability findings are not implemented.
- The EDR path is Wazuh agent status only.
- No automated response is triggered by an adapter state change. Adapter states
  are observational; the response path remains the existing approval pipeline.
