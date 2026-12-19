# Threat Model

Scope: the TriShield control plane in this repository and the infrastructure it
observes. The threat model distinguishes what SecureFlow can enforce from what it
can only observe. That distinction is the point of the adapter contract: a state
of `VERIFIED` means evidence was read, not that an attack is impossible.

## 1. Assets

| Asset | Concern |
| --- | --- |
| Student, faculty and administrator accounts | Credential theft, session hijack, privilege escalation |
| College website availability | Volumetric or application-layer denial of service |
| Origin server | Direct-to-origin traffic bypassing the edge |
| `security_events` and incident records | Evidence integrity, tampering, exfiltration |
| Response actions (`firewall_actions`) | Unauthorised or mistaken blocking of legitimate users |
| Provider credentials (`SF_CLOUDFLARE_API_TOKEN`, Wazuh API user) | Leakage leading to control-plane takeover |
| Backups | Ransomware, deletion, unverified restore |

## 2. Threats and controls

### T1. Direct-to-origin bypass

- **Scenario:** An attacker resolves or guesses the origin IP and sends traffic
  around Cloudflare.
- **What exists:** `dns_proxy_state` reports proxiable records that are not
  proxied, naming up to five. `infraAddresses.js` tracks infrastructure addresses
  and origin protection status.
- **What does not exist:** Proof that the origin firewall drops non-edge traffic.
  The adapter's own limitation text says proxied DNS is intent, not proof.
- **Residual risk:** High until origin ingress is restricted and verified out of
  band. This repository does not configure host firewalls.

### T2. Credential compromise of a provider token

- **Scenario:** The Cloudflare token leaks.
- **Control:** The adapter requests only read scopes (`Zone:Read`, `Zone WAF:Read`,
  `DNS:Read`). A token with write scope would be a deployment mistake; the adapter
  never writes, so a leaked token cannot be used through SecureFlow to change DNS
  or rulesets.
- **Residual risk:** The token itself may grant more than the adapter uses. Scope
  it at creation time. SecureFlow does not verify the token's scope beyond what a
  403 reveals.

### T3. WAF misconfiguration mistaken for protection

- **Scenario:** The ruleset exists but is not in blocking mode, or a rule was
  disabled.
- **What exists:** `waf_rulesets` reports ruleset count and phases.
- **What does not exist:** Rule action inspection (block vs log) or a synthetic
  request proving a malicious payload is blocked. The directive forbids exploit
  testing, so no such probe is implemented.
- **Residual risk:** An operator could read `VERIFIED` as "WAF is blocking". The
  capability text and limitation lines say otherwise; copy must keep saying so.

### T4. Telemetry forgery or replay through the collector endpoint

- **Scenario:** A leaked collector token is used to inject events.
- **Control (existing):** Collector tokens are per org, revocable, and events carry
  `source` and `synthetic` flags. `trishieldPolicy.js` excludes synthetic sources
  from automated response. Events are org scoped.
- **Residual risk:** A valid token can still flood `security_events`. Rate limits
  on ingest exist; capacity is an operational concern.

### T5. Sensor silence reported as health

- **Scenario:** The Suricata tailer dies and the dashboard stays green.
- **Control:** `eve_telemetry` requires an event inside the 15 minute window. A
  silent sensor is `BLOCKED`, which makes the integration `DEGRADED`.
- **Residual risk:** The freshness window is a heuristic. A sensor observing
  nothing on a quiet network is indistinguishable from a broken one, and the UI
  should say "no events in window" rather than "sensor down".

### T6. Agent installed but not reporting

- **Scenario:** Wazuh agents are enrolled but stale; the host is assumed covered.
- **Control:** `agent_coverage` counts only agents with status `active` and a
  heartbeat inside 24 h; stale agents are named in the detail and never counted
  as covered. Zero enrolled agents is `BLOCKED`.
- **Residual risk:** 24 h is long. A host compromised after its last heartbeat
  counts as covered until the window passes.

### T7. Response action used to block legitimate users

- **Scenario:** An operator or a policy blocks a shared campus NAT address.
- **Control (existing):** `trishieldPolicy.js` is deny-by-default, protected
  addresses are refused in `firewall.js` before any provider call, high-impact
  actions require approval and recent authentication, and `TRISHIELD_AUTO_APPLY`
  gates automation.
- **Residual risk:** Approval fatigue. The action pipeline records the approver
  and reason in the audit log.

### T8. Secret leakage through adapter output

- **Scenario:** A failure message echoes the token or a response body.
- **Control:** `classifyFailure()` returns fixed strings per failure code and
  never includes request, credential or body. Only a provider error message is
  passed through, truncated to 180 characters, and only for the unclassified path.
  The adapter tests assert that a token-shaped string in an error message does not
  appear in the diagnosis.
- **Residual risk:** A provider message could itself contain sensitive content.
  It is truncated but not redacted.

### T9. Cross-tenant probing

- **Scenario:** An organisation probes another organisation's collectors.
- **Control:** The Suricata adapter is built per request with the caller's org id
  and lists only that org's collectors. The probe route requires the admin role.
  The Wazuh and Cloudflare adapters read operator-managed environment
  configuration, not tenant data.
- **Residual risk:** A shared Wazuh manager reports all agents to every tenant
  that can probe. If the manager serves multiple organisations, agent names must be
  filtered per org before this is exposed to non-operators.

### T10. Backup destruction or unverified restore

- **Scenario:** Ransomware deletes backups or restores fail.
- **Control (existing):** `services/backup/*`, `npm run backup:drill`, encryption
  drift guard.
- **Residual risk:** No encrypted backup exists in this environment
  (`BACKUP_DIR=./backups`).

## 3. Out of scope

- Volumetric DDoS mitigation itself (provider responsibility).
- Endpoint malware execution and quarantine (no ClamAV or YARA code).
- Database engine hardening.
- Physical and supply-chain attacks.

## 4. Security claims that must not be made

The following statements are unsupported by the code and must not appear in the
UI, docs or marketing copy:

- "Blocks all attacks" or "100% secure".
- "WAF is blocking" from a ruleset read.
- "IDS is preventing" without a verified inline traffic path.
- "Origin is protected" from proxied DNS alone.
- "Endpoints are covered" from enrolled agent count alone.
