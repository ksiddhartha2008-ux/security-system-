# Integrations

Status of every external integration in the repository. A row marked
`NOT_CONFIGURED` or `BLOCKED` means the code path exists but no live provider
answered from the development machine used for this update. The per-capability
matrix with credentials and test evidence is in
[trishield/INTEGRATION_MATRIX.md](trishield/INTEGRATION_MATRIX.md).

## 1. Provider adapter layer (read only)

Location: `backend/src/services/integrations/`. Contract: `contract.js`.

| Provider | Capabilities | Adapter file | Action types | Live status |
| --- | --- | --- | --- | --- |
| Cloudflare API v4 | `zone_metadata`, `dns_proxy_state`, `waf_rulesets`, `rate_limits` per zone | `cloudflare.js` | none | NOT_CONFIGURED (no token or zone list) |
| Suricata EVE JSON | `eve_telemetry`, `prevention_inline` | `suricata.js` | none | NOT_CONFIGURED (no sensor); prevention UNSUPPORTED |
| Wazuh Manager API v4 | `manager_api`, `agent_coverage` | `wazuh.js` | none | NOT_CONFIGURED (no manager) |

Configuration:

| Variable | Adapter | Notes |
| --- | --- | --- |
| `SF_CLOUDFLARE_API_TOKEN` | Cloudflare | Read token: `Zone:Read`, `Zone WAF:Read`, `DNS:Read` |
| `SF_CLOUDFLARE_ZONE_NAMES` | Cloudflare | Comma separated zone names, up to 20 probed |
| `SF_CLOUDFLARE_API_BASE` | Cloudflare | Optional override of `https://api.cloudflare.com/client/v4` |
| `SF_SURICATA_MODE` | Suricata | `ids` (default) or `ips` |
| `SF_SURICATA_INLINE_VERIFIED` | Suricata | `true` only after the inline traffic path is verified |
| `WAZUH_API_URL`, `WAZUH_API_USER`, `WAZUH_API_PASSWORD`, `WAZUH_API_TOKEN` | Wazuh | Manager URL and read-only credentials |

Operator endpoints: `GET /api/trishield/integrations` (catalog) and
`GET /api/trishield/integrations/:key` (admin probe, 12 per minute, audited).

## 2. Firewall connectors (write path)

Location: `backend/src/services/firewall.js`, policy in
`backend/src/services/trishieldPolicy.js`.

| Connector | How it acts | Status | Gate |
| --- | --- | --- | --- |
| nftables | `nft` commands against table `inet secureflow` on Linux | Connector TESTED with an emulator; real kernel BLOCKED on Windows | `TRISHIELD_FIREWALL_APPLY=true` and admin approval |
| Cloudflare access rules | Create, list, verify and delete an IP access rule through API v4 | TESTED with an injected fetch; no live Cloudflare token here | Same gates plus a live token and account id |

Both connectors support `block_ip` and `unblock_ip` only. Every execution is
followed by a read-back; rollback is available for a successful block while its
TTL is active.

## 3. Telemetry collectors (ingest)

Location: `backend/src/routes/trishieldIngest.js` and
`backend/src/services/trishieldIngest.js`.

| Collector | Endpoint | Record shape | Status |
| --- | --- | --- | --- |
| Suricata | `POST /api/trishield/ingest/suricata` | Eve JSON record | Parser, dedupe and tenant scope TESTED; live sensor BLOCKED |
| Wazuh | `POST /api/trishield/ingest/wazuh` | Wazuh alert record | Parser and agent upsert TESTED; live manager BLOCKED |
| WAF | `POST /api/trishield/ingest/waf` | Normalized record with category and action | Parser TESTED; no ModSecurity or Coraza log parser exists |

The Suricata tailer script is `scripts/trishield-eve-tail.mjs`.

## 4. Optional capabilities

| Integration | Code | Status | Notes |
| --- | --- | --- | --- |
| ClamAV | `CLAMAV_HOST`, evidence upload path | IMPLEMENTED, live UNVERIFIED | Missing scanner is reported as not scanned, never clean |
| VirusTotal | `VIRUSTOTAL_API_KEY` | PARTIALLY IMPLEMENTED | Optional phishing URL reputation; no call without a key |
| AbuseIPDB | `ABUSEIPDB_API_KEY` | PARTIALLY IMPLEMENTED | Optional address reputation; no call without a key |
| YARA | `YARA_RULES_PATH` | PLANNED | Shown in settings status only; no matcher |
| Sysmon | `SYSMON_COLLECTOR_URL` | PLANNED | Settings status surface only |
| Zeek | `ZEEK_LOG_PATH` | PLANNED | Settings status surface only |
| Resend email | `RESEND_API_KEY`, `EMAIL_FROM` | IMPLEMENTED, delivery UNVERIFIED | Without it, accounts stay unverified and reset requests stay neutral |
| Redis rate limit store | `SF_REDIS_URL` | TESTED when a Redis server is present | CI runs a Redis service job; local test skips without one |
| MiroFish | `MIROFISH_BASE_URL`, `MIROFISH_API_KEY` | Adapter IMPLEMENTED, service not runnable here | Separate Flask service with its own Python and LLM credentials; see [MIROFISH_INTEGRATION.md](MIROFISH_INTEGRATION.md) |
| API Anything | `API_ANYTHING_ENABLED` | Development tool only | Not a runtime dependency; see [API_ANYTHING_INTEGRATION.md](API_ANYTHING_INTEGRATION.md) |
| Website SDK | `packages/sdk-node` | TESTED (13 tests) | Server-side event reporting; does not block requests |

## 5. Required external setup for the perimeter stack

These steps are performed by the institution, not by SecureFlow:

1. Delegate the college zone to Cloudflare and set HTTP records to proxied.
2. Enable the managed WAF ruleset and any plan features in use.
3. Restrict origin ingress to Cloudflare egress ranges and test the restriction.
4. Issue a read-only Cloudflare API token for the adapter and a separate
   firewall connector token only if response actions are approved.
5. Install the Suricata sensor, run the tailer with a collector token.
6. Install Wazuh agents and create a read-only manager API user.
7. Record the origin and campus NAT ranges in SecureFlow's protected address
   inventory before enabling any response policy.

Onboarding order and verification for a college website:
[trishield/COLLEGE_WEBSITE_ONBOARDING.md](trishield/COLLEGE_WEBSITE_ONBOARDING.md).

## 6. What is not an integration yet

- No ModSecurity or Coraza CRS audit-log parser.
- No Wazuh indexer client for file integrity or vulnerability findings.
- No YARA scanning engine.
- No ClamAV verification in this environment.
- No automatic collection from Sysmon or Zeek.
- No DNS, Cloudflare setting, firewall rule or manager policy is changed by the
  adapter layer.
