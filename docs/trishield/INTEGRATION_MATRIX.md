# Integration Matrix

Required columns: provider, capability, code status, credential requirement,
external setup requirement, test evidence, last verified time, blockers.

"Last verified" is the timestamp of the last **automated test** that exercised the
code path. No row has been verified against a live provider account: the string
`never (no provider credentials in this environment)` appears wherever a real
provider read-back would be required.

Code status vocabulary:

- `IMPLEMENTED`: adapter code and tests exist.
- `IMPLEMENTED, READ ONLY`: adapter code and tests exist; declares no action types.
- `PARTIAL`: exists in another module, not covered by the adapter layer.
- `NOT IMPLEMENTED`: no code.

## 1. Cloudflare (API v4, read only)

| Provider | Capability | Code status | Credential requirement | External setup requirement | Test evidence | Last verified | Blockers |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Cloudflare | `zone_metadata` (zone exists, active, plan, paused) | IMPLEMENTED, READ ONLY | `SF_CLOUDFLARE_API_TOKEN` with `Zone:Read` | Token scoped to the zone; zone name in `SF_CLOUDFLARE_ZONE_NAMES` | `integrations-cloudflare.test.mjs`: full read, 401, 503, timeout | never (fixtures only) | No token in this environment |
| Cloudflare | `dns_proxy_state` (proxiable records, proxied vs origin-exposed names) | IMPLEMENTED, READ ONLY | same token, `DNS:Read` | `GET /zones/{id}/dns_records` reachable | same suite: asserts `1 of 2 proxiable records are proxied` and names the unproxied host | never (fixtures only) | No token |
| Cloudflare | `waf_rulesets` (ruleset count and phases) | IMPLEMENTED, READ ONLY | same token, `Zone WAF:Read` | Plan must expose rulesets; 403 reported as `BLOCKED` | same suite: 403 degrades only this capability; non-JSON becomes `ERROR` | never (fixtures only) | No token; endpoint paths not re-read from live docs this session |
| Cloudflare | `rate_limits` (rules readable) | IMPLEMENTED, READ ONLY | same token | Plan-dependent; 404 reported as `UNSUPPORTED` | same suite: 404 stays `UNSUPPORTED`, 429 becomes `BLOCKED` with retry hint | never (fixtures only) | No token |
| Cloudflare | Zone firewall actions (`block_ip`, `unblock_ip`) | PARTIAL (existing `firewall.js`, not re-verified) | Existing connector env vars | Live zone and an approved staging action | Existing `trishield-api.test.mjs` exercises the approval gate with fake credentials | never (no staging action executed) | No staging credentials; acceptance criterion 4 `BLOCKED` |

## 2. Suricata (EVE JSON)

| Provider | Capability | Code status | Credential requirement | External setup requirement | Test evidence | Last verified | Blockers |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Suricata | `eve_telemetry` (collector exists and an EVE event arrived inside 15 min) | IMPLEMENTED, READ ONLY | Collector token issued by this application | Sensor running `scripts/trishield-eve-tail.mjs` with outbound HTTPS to the API | `integrations-adapters.test.mjs`: no collector, fresh event, stale event | never (stub collectors) | No sensor, no collector in this environment |
| Suricata | `prevention_inline` | IMPLEMENTED, DECLARED UNSUPPORTED | none | Inline deployment plus `SF_SURICATA_MODE=ips` and `SF_SURICATA_INLINE_VERIFIED=true` | same suite: ids mode, ips without verification, ips with verification, unknown mode | never | No inline sensor; product does not deploy one |

## 3. Wazuh (Manager API v4)

| Provider | Capability | Code status | Credential requirement | External setup requirement | Test evidence | Last verified | Blockers |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Wazuh | `manager_api` (manager answers, version, latency) | IMPLEMENTED, READ ONLY | `WAZUH_API_URL` plus API user or token | Manager reachable from the API host | `integrations-adapters.test.mjs`: healthy, 503, unconfigured | never (stub client) | No manager |
| Wazuh | `agent_coverage` (active agents with heartbeat inside 24 h) | IMPLEMENTED, READ ONLY | same | Agents enrolled and checking in | same suite: 2 of 2 active, stale/disconnected, zero agents, listing failure | never | No manager, no agents |
| Wazuh | File integrity, vulnerability findings | NOT IMPLEMENTED | indexer credentials | Indexer reachable | none | never | No indexer client; declared as a limitation in the adapter |

## 4. Application-layer integrations

| Provider | Capability | Code status | Credential requirement | External setup requirement | Test evidence | Last verified | Blockers |
| --- | --- | --- | --- | --- | --- | --- | --- |
| SecureFlow website SDK | Event ingestion (`POST /api/website/...`) | IMPLEMENTED | Site key | Site registered in the workspace | `website-api.test.mjs`, `website-sdk.test.mjs`, `npm run test:sdk` | not re-run in this task | none |
| ModSecurity / Coraza CRS | WAF log ingestion | NOT IMPLEMENTED | none defined | Log shipper and a parser | none | never | Out of scope for this phase; no parser exists |
| Application SDK / management API | Collector and endpoint registration | PARTIAL (existing `trishieldIngest.js`) | Collector token | n/a | `trishield.test.mjs`, `trishield-eve-tail.test.mjs` | not re-run in this task | none |

## 5. Summary

- 3 provider adapters implemented, all read only, all with `supportedActionTypes: []`.
- 8 capabilities declared in the adapter layer: 4 Cloudflare per zone, 2 Suricata,
  2 Wazuh.
- 0 capabilities verified against a real provider from this machine.
- The only action path remains the pre-existing `firewall.js` pipeline, which was
  not executed against a staging provider in this task.
