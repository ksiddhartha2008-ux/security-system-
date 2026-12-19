# Deployment Runbook

How to run SecureFlow with the TriShield adapter layer, verify it, and roll it
back. The adapter layer is read only, so deploying it cannot change provider
configuration. Every command below is also listed with its expected result.

## 1. What runs where

| Component | Host | Notes |
| --- | --- | --- |
| SecureFlow API | Node 24 process, `:4000` | `npm run dev:api` for local, `node backend/src/index.js` for a deployment |
| Frontend | Static build served by the API | `npm run build` then the API serves `frontend/dist` |
| SQLite database | `SF_DB_PATH` or `backend/data/secureflow.db` | Schema v9; migrations run at start under an exclusive lock |
| Suricata sensor | Campus network tap or SPAN port | Runs `scripts/trishield-eve-tail.mjs` and posts to `/api/v1/trishield/ingest/suricata` |
| Wazuh manager | Host or appliance | Read by the API over HTTPS |
| Cloudflare | Provider | Read by the API over HTTPS, read only |

## 2. Environment variables for this layer

| Variable | Used by | Purpose |
| --- | --- | --- |
| `SF_CLOUDFLARE_API_TOKEN` | Cloudflare adapter | Read token with `Zone:Read`, `Zone WAF:Read`, `DNS:Read` |
| `SF_CLOUDFLARE_ZONE_NAMES` | Cloudflare adapter | Comma separated zone names to probe, up to 20 |
| `SF_CLOUDFLARE_API_BASE` | Cloudflare adapter | Optional override of `https://api.cloudflare.com/client/v4` |
| `SF_SURICATA_MODE` | Suricata adapter | `ids` (default) or `ips` |
| `SF_SURICATA_INLINE_VERIFIED` | Suricata adapter | `true` only after the inline traffic path has been verified out of band |
| `WAZUH_API_URL` | Wazuh adapter | Manager base URL |
| `WAZUH_API_USER`, `WAZUH_API_PASSWORD`, `WAZUH_API_TOKEN` | Wazuh adapter | Read only manager credentials |
| `TRISHIELD_AUTO_APPLY` | Policy | Leave unset. Set `true` only on a staging deployment with verified read-back |
| `TRISHIELD_FIREWALL_APPLY` | Firewall connector | Leave unset unless a staging provider has been verified |
| `TRISHIELD_PROVIDER` | Policy | Connector key, default `nftables` |

An unset variable is a supported state: the adapter reports `NOT_CONFIGURED`.
Never put a token in the repository, the frontend or a database row.

## 3. Deploy

```powershell
npm install
npm run build                 # frontend dist; the API serves it
npm --prefix backend ci       # production dependencies
npm test                      # must be green before a deploy
node backend/src/index.js     # or npm run start
```

At start the API runs migrations under its exclusive lock. If a second process
holds or left a stale lock, the start fails closed; see
`docs/security-hardening/MIGRATION-LOCK-RECOVERY.md`.

## 4. Verify the adapter layer after deploy

All probe routes need an admin session with a recent login.

```powershell
# catalog: static, no outbound call
curl -s -b cookies.txt http://localhost:4000/api/v1/trishield/integrations

# probe one adapter
curl -s -b cookies.txt http://localhost:4000/api/v1/trishield/integrations/cloudflare
curl -s -b cookies.txt http://localhost:4000/api/v1/trishield/integrations/suricata
curl -s -b cookies.txt http://localhost:4000/api/v1/trishield/integrations/wazuh
```

Expected results:

- With no credentials: `state: "NOT_CONFIGURED"`, `capabilities: []` for
  Cloudflare; Suricata `eve_telemetry` blocked; Wazuh both capabilities blocked.
- With valid credentials: each supported capability carries `evidence.observedAt`.
  `state` is `VERIFIED` only when every supported capability has evidence.
- A 403 on one endpoint: that capability is `BLOCKED`, integration `DEGRADED`,
  other capabilities stay `SUPPORTED`.
- Wrong token: `state: "ERROR"`, blocker names the required scopes.
- Provider down: `state: "UNAVAILABLE"`.

Each probe writes one audit event `trishield.integration.probed` with the state.
The route is limited to 12 calls per minute per caller.

## 5. Local development and tests

```powershell
npm run dev:api       # API on :4000
npm run dev:web       # Vite on :5173
npm run test:sdk      # Node SDK tests
npm run typecheck
npm run scan:secrets
npm run check:theme
npm run check:astryx
npm run check:firewall
```

Integration adapter tests are part of `npm test`:

```powershell
cd backend
node --test tests/integration-contract.test.mjs tests/integrations-cloudflare.test.mjs tests/integrations-adapters.test.mjs tests/integrations-api.test.mjs
```

They use fixtures only. A pass means the contract behaves, not that a provider
is reachable.

## 6. Operating the probes

- A probe is an outbound HTTPS call from the API host. Confirm the host can reach
  `api.cloudflare.com` and the Wazuh manager before blaming credentials.
- `describeAll` probes adapters sequentially. With 20 zones and four calls each,
  expect up to 80 requests; the probe route is per adapter, so this only matters
  if a future route probes all adapters.
- Do not add a probe to a page render. The catalog endpoint exists for that.
- If an adapter needs a new capability, add it in the adapter's
  `discoverCapabilities()` with an `evidence()` call, and add a test that fails
  when evidence is missing.

## 7. Rollback

The adapter layer is additive and read only. To roll back:

1. Revert the changes under `backend/src/services/integrations/`, the two routes
   in `backend/src/routes/trishield.js`, and the four test files.
2. No migration was added, so there is no schema rollback.
3. No provider state was changed by this layer, so there is nothing to undo at the
   provider.
4. Restart the API.

The existing `/trishield/health` path and the firewall pipeline are untouched by
the rollback.

## 8. Incident notes

- If a probe reports `ERROR` with `AUTHENTICATION_FAILED`, rotate the token and
  re-probe. The error text never contains the token.
- If jobs start failing and the database is on OneDrive, check for a dehydrated
  file first. Move the database out of the synced folder for any real deployment.
- If `TRISHIELD_AUTO_APPLY=true` is set by mistake, the config check emits a
  warning and automatic blocking falls back to approval unless
  `TRISHIELD_FIREWALL_APPLY=true` is also set.
