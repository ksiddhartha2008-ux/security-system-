# Known Limitations

Honest limits of the current checkout. Each entry says what is missing, the
impact and the mitigation or next step. Detailed control evidence is in
[SECURITY.md](SECURITY.md) and the per-provider matrix is in
[trishield/INTEGRATION_MATRIX.md](trishield/INTEGRATION_MATRIX.md).

## 1. Infrastructure verification

| Limitation | Impact | Status | Mitigation or next step |
| --- | --- | --- | --- |
| Provider adapters tested only against injected fixtures | No evidence that a live Cloudflare zone, Wazuh manager or Suricata sensor answers | BLOCKED (no credentials, manager or sensor) | Supply credentials and run the admin probe; record evidence timestamps |
| No staging firewall action executed | The real write path and read-back are unproven against a provider | BLOCKED | Approved staging account, one temporary block, read-back, rollback |
| nftables enforcement needs a Linux host | Real kernel rule installation is unverified on Windows | BLOCKED | Run `npm run check:firewall` on Linux with `nft` |
| Origin ingress restriction not configured or verified | WAF and DDoS protection can be bypassed by reaching the origin directly | NOT DONE | Restrict origin firewall to Cloudflare egress, test from outside, record proof |
| Suricata inline prevention not deployed | EVE telemetry proves observation, not dropping | UNSUPPORTED | Requires inline traffic path and a documented failure policy |
| Collector events do not trigger detection rules | Suricata, Wazuh and WAF records are stored but produce no detections or incidents | PLANNED | Add rules over `suricata.*`, `wazuh.*`, `waf.*`, with near-miss fixtures |
| No UI for adapter evidence | Operators must call the API to see adapter state | PLANNED | Render the catalog and probe on the TriShield page |

## 2. Detection and response

| Limitation | Impact | Mitigation or next step |
| --- | --- | --- |
| Rules are threshold based and deterministic | Novel behaviour outside the windows is not detected | Expected design; rules are explainable and tested |
| No machine learning model | No anomaly scoring | Deliberate; any model must be advisory only |
| SOAR response actions are recorded as simulated | The workflow module does not isolate hosts or block identities | Use the TriShield firewall path for real blocks; it is approval gated and off by default |
| Wazuh file integrity and vulnerability findings absent | Layer 3 host integrity is not monitored through Wazuh | Add an indexer client |
| YARA, Sysmon, Zeek are configuration surfaces only | No matching or automatic collection | Backlog |

## 3. Identity and access

| Limitation | Impact | Mitigation or next step |
| --- | --- | --- |
| MFA is TOTP only | No hardware key or SSO | Add WebAuthn and SAML or OIDC |
| Organization MFA policy not enforced | An admin can stay password-only | Enrolment gate exists; add policy enforcement at login |
| TOTP secrets stored as plaintext rows | A database read yields working TOTP secrets | Encrypt the column with a dedicated key |
| Session not bound to a device | A stolen cookie works until expiry | Short session cap and revocation exist; consider binding or step-up on all sensitive reads |
| Email verification for websites blocked (gate G1) | A website can be added without a verified account email | Keep `SF_WEBSITE_PROTECTION` off in production until the gate is accepted |

## 4. Data protection

| Limitation | Impact | Mitigation or next step |
| --- | --- | --- |
| SQLite file and WAL are plaintext | A stolen disk exposes data | Volume encryption (BitLocker or LUKS) is required; `npm run db:check` reports the state |
| Host volume encryption is not verified by the application | The report cannot prove the disk is encrypted | Verify on the host and record it |
| Audit atomicity is partial | A crash between a business write and its audit insert can leave a gap | Wrap critical mutations in one transaction |
| Custody records are not hash-chained | Custody rows can be reordered without detection | Chain custody entries |
| No automatic retention for evidence and incident records | Data grows without bound | Website events have a retention job; extend to other tables |
| POSIX mode checks skipped on Windows | File permissions are verified only on Linux | Run the suite on Linux |
| No encrypted backup exists in this checkout | Restore drill has no local artifact to verify | Configure `BACKUP_ENCRYPTION_KEY` and `BACKUP_DIR` and run `npm run backup` then `npm run backup:drill` |

## 5. Application platform

| Limitation | Impact | Mitigation or next step |
| --- | --- | --- |
| Single-node SQLite runtime | No horizontal scaling | PostgreSQL runtime path is not implemented |
| PostgreSQL support is schema tooling and tests only | Application cannot run on PostgreSQL | Move the driver layer |
| Simulation drivers are in-process timers | Runs are tied to one process; restart marks running simulations failed | Move to a queue |
| No browser SDK and no request blocking | Website events arrive only from explicit server-side calls | Documented design; SDK does not block |
| URL scanner fetches one page without JavaScript | A low score is not proof a site is safe | Heuristics plus optional reputation only |
| DNS verification trusts the configured resolver | A spoofed answer could satisfy the challenge | Optional two-resolver corroboration not implemented; daily re-check limits the window |
| Website notifications are in-app only | No email or webhook delivery, suppression recorded | Notifications remain advisory |
| Email delivery depends on a verified sender | Reset and verification mail goes nowhere without a verified domain | Verify domain in Resend and set `EMAIL_FROM` |
| No license file | Default copyright applies; redistribution needs permission | Owner should add a license |

## 6. Verification and operations

| Limitation | Impact | Mitigation or next step |
| --- | --- | --- |
| No production deployment or penetration test | Production readiness is not claimed | Follow DEPLOYMENT.md on a controlled host; schedule an assessment |
| Backend test helper waits 15 seconds for server start | Under CPU contention `admin-mfa` can fail with "Server did not start in time" | Run suite without competing load; increase helper budget in a future change |
| Playwright browser path may differ from installed location | E2E fails at setup when `PLAYWRIGHT_BROWSERS_PATH` is wrong | Point the variable at the installed browser folder for the run |
| Repository is stored in a synced OneDrive folder locally | Dehydration or torn SQLite reads | Move the checkout and database out of the synced folder for real use |
| Git push needs interactive credentials on this machine | Commits can sit locally until an operator signs in | Push from an authenticated shell |
| `node scripts/check-links.mjs` scans only root and top-level `docs/` | Links in subdirectories are not checked | Extend the script to walk subdirectories |
