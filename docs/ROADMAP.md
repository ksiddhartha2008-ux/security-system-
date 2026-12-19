# Roadmap

Ordered by what unblocks the most. Each item names the reason it is not done and
what evidence would close it.

## 1. Connect collector telemetry to detection rules

Status: PLANNED.

Suricata, Wazuh and WAF records are normalized and stored in `security_events`
with `source` values `suricata`, `wazuh` and `waf:<provider>`, but
`services/detection.js` has no rule matching `suricata.*`, `wazuh.*` or `waf.*`
event types. Add bounded rules with benign near-miss fixtures, correlate them
into incidents, and document the evidence lineage. Until then the only complete
ingestion to incident chain is the website SDK pipeline.

## 2. Verify one read-only provider connection per provider

Status: BLOCKED (no credentials, manager or sensor in the development
environment).

Requirements:

- Cloudflare API token with `Zone:Read`, `Zone WAF:Read`, `DNS:Read` and
  `SF_CLOUDFLARE_ZONE_NAMES`.
- Wazuh manager reachable over HTTPS with a read-only API user.
- Suricata sensor running with the collector token and the tailer script.

Evidence to record: probe timestamp, capability statuses, evidence detail and
the operator who supplied the credential. Do not mark live verification complete
from fixture tests.

## 3. Verify origin protection

Status: PLANNED, institution infrastructure task.

Restrict origin ingress to Cloudflare egress ranges, test a direct request from
outside the allowed range must fail, record the origin address in the protected
address inventory. Proxied DNS alone does not prove the origin is unreachable.

## 4. Execute and verify one staging response action

Status: BLOCKED (no staging account or approval).

Propose a temporary block for a test address against a staging provider, approve
it as administrator, execute, confirm the read-back matches, then roll back.
Update acceptance criterion 4 only with that evidence.

## 5. Real host and scan integrations

- Wazuh indexer client for file integrity and vulnerability findings (not
  implemented).
- ClamAV in staging with a clean and an infected sample (implementation exists,
  live scanner unverified).
- YARA matcher (configuration surface only today).
- Sysmon and Zeek collectors (configuration surface only today).
- ModSecurity or Coraza CRS audit-log parser for the `waf` collector (normalized
  record shape only today).

## 6. Operator UI for adapter evidence

The API endpoints exist (`GET /api/trishield/integrations` and the admin probe)
but the TriShield page does not yet render adapter evidence or blockers.

## 7. Email delivery and the verified-email gate

Status: BLOCKED on a verified email domain.

Verify a sending domain with Resend, set `EMAIL_FROM`, confirm delivery to a real
inbox. Then the website protection launch gate G1 (verified email before adding a
website) can be reviewed.

## 8. Identity hardening

- WebAuthn security keys and SSO (SAML or OIDC).
- Organization MFA policy enforcement at login.
- Encrypt TOTP secrets at rest with a dedicated key.

## 9. Scale-out

- PostgreSQL runtime path (schema tooling and tests exist; the application still
  uses `node:sqlite`).
- Shared session store.
- Queue for simulation drivers (currently in-process timers).

## 10. Independent security assessment

A local test suite and self-review do not replace a penetration test. Schedule
one before any production claim.

## Deliberately not planned

- AI or machine learning in the decision path. Any future model must be advisory
  only, must not lower a rule severity, must not approve or initiate actions,
  and must not receive secrets, personal data or raw event bodies.
- Automatic destructive response without human approval. The default flags stay
  off; automation remains a staging-only, explicitly enabled state.
