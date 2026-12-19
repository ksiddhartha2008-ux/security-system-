# College Website Onboarding

How a college website gets onboarded so that edge protection, application
telemetry and TriShield detection agree on what is actually deployed. Each step
says who does it and how it is verified. Steps that touch DNS or the Cloudflare
dashboard are performed by the college's operator, not by SecureFlow.

The order matters: edge first (priority 1), then origin (priority 2), then
application visibility (priority 4). Deploying the SDK before the site is proxied
gives you application alerts with no edge context.

## 0. Prerequisites

- A Cloudflare account for the zone and an API token scoped to the zone.
- Access to the origin web server to restrict it to the edge.
- A SecureFlow workspace with an admin user.
- The website's production hostname, for example `www.college.example`.

## 1. Put the zone behind the edge (college operator)

1. Add the site to Cloudflare and complete plan and DNS setup.
2. Confirm the nameservers are delegated to Cloudflare.
3. In the DNS tab set every record that carries HTTP traffic to **Proxied**
   (orange cloud): the apex, `www`, and any API or portal subdomain.
4. Leave non-HTTP records (for example `MX`, `TXT` for mail) unproxied except
   where the mail flow is intentionally proxied.
5. Enable the managed WAF ruleset for the zone and the threat score rules
   available on the plan.

**Verified by:** the SecureFlow adapter probe
`GET /api/v1/trishield/integrations/cloudflare` (admin). `dns_proxy_state` names
the records that are not proxied. `waf_rulesets` shows ruleset count and phases.
If the probe says `NOT_CONFIGURED`, the token and zone list are not set on the
SecureFlow host.

**Nothing here proves blocking.** Proxy state and rulesets show that traffic
should traverse the edge; they do not prove a request was stopped. Do not write
"WAF protected" in the onboarding ticket.

## 2. Protect the origin (college operator and network team)

1. Restrict the origin firewall so that only Cloudflare addresses reach ports 80
   and 443. Cloudflare publishes its egress ranges; use those, not the origin's
   public IP.
2. Move the origin to a private address or a firewall allowlist where possible.
3. Record the origin IP in SecureFlow's infrastructure address inventory so the
   block policy refuses it.

**Verified by:** a direct request to the origin IP from outside the allowed ranges
must fail. That test is run by the network team; SecureFlow does not run scans or
probes against campus hosts.

**If this step is skipped,** the WAF and DDoS protection can be bypassed by
anyone who learns the origin IP. This is the most common gap and the highest
priority after the edge is live.

## 3. Register the website in SecureFlow (admin)

1. In the SecureFlow UI, open Websites and register the domain.
2. SecureFlow generates a DNS TXT verification challenge.
3. Add the TXT record to the zone.
4. Trigger verification: `POST /api/v1/websites/:id/verify`.
5. After verification, issue a site API key (`POST /api/v1/websites/:id/keys`).
   The key is shown once. It is a public ingestion key, not a secret with read
   access.

**Verified by:** `GET /api/v1/websites/:id` shows the verification record and
connection status. An expired challenge can be replaced with
`POST /api/v1/websites/:id/verification/restart`.

## 4. Send application events

Two sources:

- **Node SDK** (`packages/sdk-node`, `npm run test:sdk`): install the package,
  construct it with the site key and the SecureFlow base URL, and forward
  security-relevant request events. It batches and retries.
- **WAF log collector** (optional): send normalized WAF records to
  `POST /api/v1/trishield/ingest/waf` with a `waf` collector token. The record
  shape is in `TELEMETRY_SCHEMA.md`.

**Verified by:** the website detail page shows events arriving, and
`security_events` has rows with `source` = `sdk` or `waf:<provider>` for the org.

## 5. Add network and host visibility (priority 5 and 6)

- **Suricata:** install the sensor, run
  `scripts/trishield-eve-tail.mjs` against the EVE file with a `suricata`
  collector token. The adapter capability `eve_telemetry` becomes `SUPPORTED`
  only after an event arrives inside 15 minutes.
- **Wazuh:** install agents on the web and database hosts, then configure the
  manager's API user in `WAZUH_API_URL` / `WAZUH_API_USER` /
  `WAZUH_API_PASSWORD` on the SecureFlow host. `agent_coverage` counts only
  agents with a heartbeat inside 24 hours.

**Verified by:** `GET /api/v1/trishield/integrations/suricata` and
`GET /api/v1/trishield/integrations/wazuh`.

## 6. Turn on detection

1. Confirm `detection.evaluateRules` has produced alerts for the org.
2. Check the correlation output: an incident should reference the events that
   created it and the risk factors behind the score.
3. Review the `firewall.auto_block` policy. Leave it disabled, or in `approval`
   mode, until a staging provider has been verified.

## 7. Checklist before calling onboarding complete

- [ ] Zone active, both nameservers delegated.
- [ ] All HTTP records proxied; `dns_proxy_state` reports zero unexpected
      unproxied names.
- [ ] Origin rejects traffic that does not come from the edge (tested by the
      network team).
- [ ] Website verified in SecureFlow; API key issued.
- [ ] Events visible from the SDK or WAF collector.
- [ ] Suricata sensor forwarding EVE, freshness inside 15 minutes.
- [ ] Wazuh agents active with fresh heartbeats.
- [ ] Adapter probes return `VERIFIED` or the gap is written down as a known
      limitation.
- [ ] No claim in the onboarding ticket says "blocked" unless a read-back or
      traffic test proves it.

## 8. Common blockers

| Symptom | Cause | Fix |
| --- | --- | --- |
| Probe `NOT_CONFIGURED` | token or zone list missing on the SecureFlow host | set `SF_CLOUDFLARE_API_TOKEN` and `SF_CLOUDFLARE_ZONE_NAMES` |
| `zone_metadata` blocked with 403 | token lacks `Zone:Read` | reissue token with the scopes listed in the adapter |
| `dns_proxy_state` names the apex | record is DNS-only | set the record to proxied in Cloudflare |
| `eve_telemetry` blocked | no event inside 15 minutes | check the tailer process and collector token |
| `agent_coverage` blocked | zero active agents inside 24 hours | check agent service and manager registration |
