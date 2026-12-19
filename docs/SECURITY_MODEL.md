# Security Model

This document states what SecureFlow AI protects, where trust boundaries sit,
who the adversaries are and which controls answer each threat. Implementation
detail and test evidence for the controls are in [SECURITY.md](SECURITY.md);
provider-specific threats are in [trishield/THREAT_MODEL.md](trishield/THREAT_MODEL.md).

## 1. Assets

| Asset | Concern |
| --- | --- |
| User accounts and sessions | Credential theft, session hijack, privilege escalation |
| Tenant data (events, detections, incidents, investigations, evidence) | Cross-tenant read or write, tampering, exfiltration |
| Website API keys and collector tokens | Leakage allowing forged telemetry or cross-site ingestion |
| Provider credentials (Cloudflare token, Wazuh API user, backup key) | Leakage leading to control-plane takeover |
| Response actions (`firewall_actions`) | Unauthorised blocking or mistaken block of legitimate users or infrastructure |
| Audit log | Deletion or alteration to hide activity |
| Database and backups | Theft of plaintext data, ransomware, unverified restore |
| Protected infrastructure (college website, origin, hosts) | DDoS, WAF bypass, origin exposure, endpoint compromise |

## 2. Trust boundaries

```mermaid
flowchart LR
  U["Browser or SDK client<br/>(untrusted)"] -->|HTTPS cookie or API key| API["SecureFlow API<br/>(trusted process)"]
  C["Collector<br/>(semi-trusted, token)"] -->|bearer token| API
  API -->|parameterized SQL| DB[("SQLite on disk<br/>(trusted host)")]
  API -->|server-side credentials| P["External providers<br/>Cloudflare, Wazuh, Resend"]
  API -->|approved action only| F["Firewall connector<br/>nftables or Cloudflare"]
  ADM["Administrator<br/>(trusted role)"] --> U
```

- The browser is untrusted. It never receives database credentials, provider
  tokens or another tenant's data, and it never chooses its organization.
- Collectors and the website SDK are semi-trusted. A valid token authenticates
  one collector or one verified website and resolves the organization from the
  stored record. The payload cannot choose an organization or severity.
- External providers are outside the trust boundary. Their responses are parsed
  defensively and reported with evidence; a configured credential is never
  treated as proof of enforcement.
- The host and the database file are trusted only as far as volume encryption
  and OS permissions go. The application does not encrypt the SQLite file.

## 3. Adversaries and threats

### T1. External attacker against the web application

- **Path:** login endpoints, registration, password reset, website ingestion,
  collector ingest, public verification pages.
- **Controls:** scrypt hashing, account and IP rate limits, neutral registration
  and reset responses, CSRF binding, origin check, strict Zod validation,
  request size limits, SSRF-safe URL scanner, security headers.
- **Residual:** no penetration test. Distributed credential stuffing is limited
  by account throttling but not by a bot-management product inside the app.

### T2. Attacker with a stolen session cookie

- **Path:** replay of `sf_session`.
- **Controls:** HttpOnly SameSite=Lax cookie, `Secure` in production, hashed
  token storage, session cap, rotation on password change, revocation on user
  disable, recent-auth gate for sensitive actions.
- **Residual:** the session is not bound to a device fingerprint; a stolen
  cookie works until expiry unless the session is revoked. MFA step-up is not
  required for ordinary reads.

### T3. Malicious or compromised tenant user

- **Path:** horizontal access to another organization's records.
- **Controls:** `org_id` from the session on every query, cross-tenant reads
  return 404, role checks on the server, actor-scoped audit rows.
- **Residual:** SQLite has no row-level security; isolation depends on
  application code and is covered by tests, not by the database engine.

### T4. Forged telemetry through a leaked website key or collector token

- **Path:** POST to ingest endpoints.
- **Controls:** key and token are stored hashed and revocable, bound to one site
  or collector, validated against the path kind, deduplicated, origin labelled,
  and synthetic or demo events never trigger automated response.
- **Residual:** a valid token can flood `security_events` within the rate limit.
  Revocation is immediate but detection of a leaked key depends on operators.

### T5. Insider or compromised administrator

- **Path:** changing roles, approving risky actions, reading other tenants.
- **Controls:** administrator MFA enrolment gate, last-admin protection, audit
  hash chain, approval with recent authentication, protected address refusal,
  default deny policies for automatic blocking.
- **Residual:** an administrator can approve a legitimate-looking block of a
  public address. The evidence trail records the actor and reason.

### T6. Credential leakage from the server

- **Path:** logs, error responses, adapter output, frontend bundle.
- **Controls:** provider tokens are read from the environment only and never
  sent to the client; failure records are fixed strings that exclude requests,
  tokens and bodies; secret scan in CI; `.env` ignored.
- **Residual:** a provider error message can appear truncated in a blocker
  string. Treat provider text as untrusted.

### T7. Response action mistakes

- **Path:** blocking a campus NAT address, the origin or SecureFlow itself.
- **Controls:** typed actions only (`block_ip`, `unblock_ip`), protected and
  management address refusal, public sources only, TTL clamped 5 to 1440
  minutes, approval required, `TRISHIELD_FIREWALL_APPLY` and
  `TRISHIELD_AUTO_APPLY` gates, read-back verification, rollback.
- **Residual:** approval fatigue. Default flags keep automation off.

### T8. Secret or PII sent to an AI model

- **Path:** none. There is no model call, prompt template or agent framework in
  the repository.
- **Rule for future work:** no raw event body, secret or personal data goes to
  a model; no model output may approve or initiate a high-impact action.

### T9. Database theft or corruption

- **Path:** disk theft, partial write, torn migration, failed restore.
- **Controls:** scrypt and SHA-256 for secrets, `secure_delete`, migration lock
  and checksums, encrypted AES-256-GCM backups with verification and restore
  drill, file mode checks on POSIX.
- **Residual:** the database file is plaintext without volume encryption; the
  host volume encryption is not verified by the application.

### T10. Supply chain

- **Path:** dependencies and reference repositories.
- **Controls:** small dependency set (Express, Zod, redis optional, resend
  optional, tldts), no postinstall scripts added by this project, dependency
  report in `docs/SECURITY_DEPENDENCY_REPORT.md`, third-party sources are read
  for reference and not imported into the application.
- **Residual:** no automated Dependabot or lockfile audit workflow is configured.

## 4. Control to verification map

| Control | Automated evidence |
| --- | --- |
| Auth, MFA, session rotation, CSRF, origin check | `auth.test.mjs`, `mfa.test.mjs`, `admin-mfa.test.mjs`, `security.test.mjs` |
| Rate limits (local and Redis) | `ratelimit.test.mjs`, `ratelimit-redis.test.mjs` (Redis test skipped without a server) |
| Tenant isolation | `isolation.test.mjs`, `website-api.test.mjs`, `trishield-api.test.mjs` |
| Password reset and email verification | `password-reset*.test.mjs`, `email-verification*.test.mjs` |
| Audit chain | `security.test.mjs`, `website-api.test.mjs` |
| Firewall approval, expiry, read-back, rollback | `trishield.test.mjs`, `trishield-api.test.mjs` |
| Auto-block policy defaults and gates | `trishield.test.mjs`, `trishield-flag.test.mjs` |
| Adapter contract states and failure matrix | `integration-contract.test.mjs`, `integrations-cloudflare.test.mjs`, `integrations-adapters.test.mjs`, `integrations-api.test.mjs` |
| Migration safety and lock ownership | `migration-safety.test.mjs`, `migration-lock.test.mjs` |
| Encrypted backup and restore | `backup.test.mjs`, `backup-encryption.test.mjs` |
| Database at-rest pragmas and modes | `database-hardening.test.mjs` |
| Secret scan | `npm run scan:secrets` |

## 5. Security claims that must not be made

- "Blocks all attacks" or "100% secure".
- "WAF is blocking" from a ruleset read.
- "IDS is preventing" without a verified inline traffic path.
- "Origin is protected" from proxied DNS alone.
- "Endpoints are covered" from an enrolled agent count alone.
- "Production ready" without a penetration test and a staging verification.

## 6. Reporting and ownership

Use the GitHub repository Security tab to open a private advisory. Do not place
real credentials, customer data or live exploit details in a public issue. The
operator-facing reporting section is in [SECURITY.md](SECURITY.md#reporting-a-vulnerability).
