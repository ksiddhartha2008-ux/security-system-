# Response Policy

This describes what TriShield is allowed to do to infrastructure, who can approve
it, and what proof is required afterwards. The code is the source of truth:
`services/trishieldPolicy.js`, `services/firewall.js`, `routes/trishield.js`.

## 1. Action vocabulary

Typed, allowlisted actions only. `proposeAction()` in `firewall.js` rejects any
type that is not:

- `block_ip`: temporary block of one address, with an expiry.
- `unblock_ip`: removes a block that SecureFlow created.

There is no generic "call provider API" action and no free-form payload. Adding a
new action type requires a code change, a read-back path and tests.

## 2. Default state: nothing runs by itself

| Control | Default | Effect |
| --- | --- | --- |
| `firewall.auto_block` policy | `enabled = 0`, `mode = 'approval'` | No event is proposed for blocking until an operator enables the policy |
| `TRISHIELD_AUTO_APPLY` | unset | Even in `auto` mode, a policy only proposes; execution requires this flag to be `true` |
| Public source only | enforced | Private, loopback, link-local and reserved addresses are never block targets |
| Protected addresses | enforced | `addressIsProtected()` refuses infrastructure and allowlisted addresses before any provider call |
| Synthetic events | enforced | Events flagged synthetic (demo data) are skipped; they never reach a provider |
| Severity floor | `high` | `info`, `low` and `medium` never trigger the policy |
| Categories | `network`, `application` | `endpoint` does not trigger network blocking |
| Duration | 60 minutes, clamped 5 to 1440 | A block always expires |

## 3. Decision path for an event

`evaluateEventForBlock({ orgId, event })` returns one of:

| Decision | Meaning |
| --- | --- |
| `none` | Policy disabled, below severity, category excluded, non-public source, or protected address; `reason` says which |
| `skipped` | Synthetic event |
| `monitor` | Policy in monitor mode: recorded, no action |
| `awaiting_approval` | An action row exists and waits for a human, or `TRISHIELD_AUTO_APPLY` is not enabled |
| `executed` | Auto mode, flag enabled: approved and executed by the system identity |
| `duplicate` | An action for the same dedupe key already exists |
| `failed` | Execution threw; the action row keeps the error |

Reasons are deterministic strings (`policy_disabled`, `below_severity`,
`category_excluded`, `non_public_source`, `protected_address`, ...) so the audit
trail and the UI agree.

## 4. Approval and execution

The manual path is unchanged from before this work:

1. `proposeAction`: validates type, target, reason, expiry; refuses protected
   addresses; creates a `firewall_actions` row with status `proposed`.
2. `approveAction`: records the approver and timestamp; requires a session with
   recent authentication (see `requireRole` and `isRecentAuth` in the routes).
3. `executeAction`: calls the provider connector, then reads the provider state
   back. The action is `succeeded` only if the read-back matches the intent.
4. `rollbackAction`: only for a successful `block_ip`; issues the corresponding
   unblock and reads back again.

An action that cannot be read back is not reported as enforced. A 200 from the
provider is not sufficient; the read-back is the evidence.

## 5. Role and tenant rules

- Propose, approve, execute, reject and rollback routes require the `admin` role.
- Every query filters `org_id = req.user.orgId`; the request body cannot supply an
  organization id.
- `actionOr404()` returns 404 across tenants, so another org's action id is
  indistinguishable from a missing one.
- Adapter probes (`GET /trishield/integrations/:key`) are admin only and rate
  limited to 12 per minute per caller. The catalog is readable by any
  authenticated role and performs no outbound call.

## 6. AI boundaries

- No model output may propose, approve or execute an action. The policy path is
  deterministic and the approval path is human.
- Adapters do not accept model instructions. Their inputs are the environment,
  the caller's org's collectors and the manager API.
- No raw event body, secret or personal data is sent to a model by this code.
  There is no model call in the TriShield path.

## 7. Adapter layer and actions

The three adapters in `services/integrations/` declare
`supportedActionTypes: []`. They are read only, by design:

- An action adapter must implement `verifyAction()`; `assertAdapter()` rejects
  one that does not.
- Cloudflare changes (DNS, rulesets, rate limits) are not exposed as action types
  in this build. The existing `firewall.js` connector is the only Cloudflare
  write path and it predates this work.
- Suricata and Wazuh adapters never write to the sensor or manager.

So there is exactly one enforcement path in the repository (`firewall.js`) and it
was not changed here.

## 8. What must be true before enabling automation

1. A staging provider connector is configured and its read-back verified.
2. `TRISHIELD_AUTO_APPLY` is set only on that staging deployment.
3. Protected address inventory is populated for the organisation, including
   campus NAT ranges and the origin address.
4. An operator has reviewed the `firewall.auto_block` config (min severity,
   categories, duration).
5. The audit log is being written to a durable destination.

Until then the default configuration (policy disabled, human approval, dry run)
is the safe and intended state.
