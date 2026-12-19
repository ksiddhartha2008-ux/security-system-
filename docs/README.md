# Documentation

Start with the [project README](../README.md).

## Architecture and data

- [ARCHITECTURE.md](ARCHITECTURE.md) - components, data model, request flow
- [TRISHIELD_INFRASTRUCTURE.md](TRISHIELD_INFRASTRUCTURE.md) - three-layer defense map and the read-only adapter boundary
- [DATA_FLOW.md](DATA_FLOW.md) - ingestion, detection, correlation, response and audit flow
- [API_DOCUMENTATION.md](API_DOCUMENTATION.md) - endpoint reference
- [DASHBOARD_DATA_DICTIONARY.md](DASHBOARD_DATA_DICTIONARY.md) - every dashboard metric and its query

## Security

- [SECURITY_MODEL.md](SECURITY_MODEL.md) - assets, trust boundaries, threats and controls
- [SECURITY.md](SECURITY.md) - controls, threat model, reporting
- [security-hardening/BASELINE-AUDIT.md](security-hardening/BASELINE-AUDIT.md) - read-only baseline audit with evidence, severity and status
- [security-hardening/REMEDIATION-ROADMAP.md](security-hardening/REMEDIATION-ROADMAP.md) - ordered fixes and dependencies
- [security-hardening/PHASE-1.1-ADMIN-MFA.md](security-hardening/PHASE-1.1-ADMIN-MFA.md) - administrator MFA enforcement, tests and limits
- [security-hardening/PHASE-1.2-REGISTRATION-ENUMERATION.md](security-hardening/PHASE-1.2-REGISTRATION-ENUMERATION.md) - neutral registration responses, session change, concurrency and rate-limit evidence
- [security-hardening/MIGRATION-LOCK-RECOVERY.md](security-hardening/MIGRATION-LOCK-RECOVERY.md) - fail-closed migration lock and recovery
- [SECURITY_AUDIT.md](SECURITY_AUDIT.md) - findings with severity and evidence
- [SECURITY_REMEDIATION_PLAN.md](SECURITY_REMEDIATION_PLAN.md) - phased plan and status
- [SECURITY_TEST_MATRIX.md](SECURITY_TEST_MATRIX.md) - control to test mapping
- [SECURITY_PROGRESS.md](SECURITY_PROGRESS.md) - verified progress and open items
- [SECURITY_DEPENDENCY_REPORT.md](SECURITY_DEPENDENCY_REPORT.md) - dependency audit
- [PRODUCTION_SECURITY_CHECKLIST.md](PRODUCTION_SECURITY_CHECKLIST.md) - pre-deployment gate

## AI and simulation

- [PROMPT_ENGINE_SECURITY_AUDIT.md](PROMPT_ENGINE_SECURITY_AUDIT.md) - confirms no LLM exists
- [PROMPT_ENGINE_ARCHITECTURE.md](PROMPT_ENGINE_ARCHITECTURE.md) - requirements for a future model feature
- [SIMULATION_ENGINE.md](SIMULATION_ENGINE.md) - scenarios, pipeline, idempotency
- [THREAT_SIMULATION_LAB.md](THREAT_SIMULATION_LAB.md) - lab walkthrough

## Demo data

- [DATA_FLOW_AUDIT.md](DATA_FLOW_AUDIT.md) - why a workspace showed zero and what changed
- [DEMO_DATA_GUIDE.md](DEMO_DATA_GUIDE.md) - generate, classify and reset demo data

## TriShield defense

- [trishield/README.md](trishield/README.md) - implemented code versus verified protection, and the status vocabulary
- [trishield/ARCHITECTURE.md](trishield/ARCHITECTURE.md) - three layers, data flow, schema v6 tables, API surface
- [trishield/INTEGRATIONS.md](trishield/INTEGRATIONS.md) - nftables, Cloudflare, Suricata, Wazuh, WAF, ClamAV, YARA, Falco
- [trishield/IP_SHIELD.md](trishield/IP_SHIELD.md) - masking, keyed fingerprints, vault, reveal, origin evidence
- [trishield/SECURITY.md](trishield/SECURITY.md) - threat model, ASVS 5.0 and NIST 800-207 mapping, known gaps
- [trishield/OPERATIONS.md](trishield/OPERATIONS.md) - isolated firewall verification, deployment, rollback, troubleshooting
- [trishield/TEST_EVIDENCE.md](trishield/TEST_EVIDENCE.md) - commands, results and what remains BLOCKED
- [trishield/IMPLEMENTATION_BASELINE.md](trishield/IMPLEMENTATION_BASELINE.md) - baseline before the infrastructure-first pass
- [trishield/TARGET_ARCHITECTURE.md](trishield/TARGET_ARCHITECTURE.md) - three-layer map against actual modules
- [trishield/INTEGRATION_MATRIX.md](trishield/INTEGRATION_MATRIX.md) - provider, capability, credentials, setup, evidence, blockers
- [trishield/THREAT_MODEL.md](trishield/THREAT_MODEL.md) - infrastructure threats and residual risk
- [trishield/TELEMETRY_SCHEMA.md](trishield/TELEMETRY_SCHEMA.md) - normalized event schema and collector record shapes
- [trishield/RESPONSE_POLICY.md](trishield/RESPONSE_POLICY.md) - typed actions, approval, TTL, read-back, rollback
- [trishield/COLLEGE_WEBSITE_ONBOARDING.md](trishield/COLLEGE_WEBSITE_ONBOARDING.md) - onboarding order for a college website
- [trishield/DEPLOYMENT_RUNBOOK.md](trishield/DEPLOYMENT_RUNBOOK.md) - adapter variables, probe commands, rollback
- [trishield/TEST_AND_VERIFICATION_REPORT.md](trishield/TEST_AND_VERIFICATION_REPORT.md) - exact commands, counts, mock versus real
- [trishield/IMPLEMENTATION_STATUS.md](trishield/IMPLEMENTATION_STATUS.md) - acceptance criteria status and open requirements

## Data protection

- [data-protection/README.md](data-protection/README.md) - credential and database monitoring scope, event contract, detection rules, privacy boundary and explicit gaps

## Website protection

- [website/STATUS.md](website/STATUS.md) - workflow, task status, launch gates and verdict
- [website/REUSE_MAP.md](website/REUSE_MAP.md) - what existing code the feature reuses
- [website/DECISIONS.md](website/DECISIONS.md) - binding design decisions and owner defaults
- [website/EVENT_MAPPING.md](website/EVENT_MAPPING.md) - SDK event types to stored events
- [website/HTTP_API.md](website/HTTP_API.md) - raw ingestion API for other languages
- [website/THREAT_MODEL.md](website/THREAT_MODEL.md) - abuse cases and the tests that cover them
- [website/SCALABILITY_PLAN.md](website/SCALABILITY_PLAN.md) - shared rate limiting and the PostgreSQL migration plan
- [website/SECRET_SCANNING.md](website/SECRET_SCANNING.md) - key pattern and scanning commands

## Frontend design system

- [ASTRYX_INTEGRATION.md](ASTRYX_INTEGRATION.md) - packages, versions, CSS layers, CLI and limitations
- [SECUREFLOW_DESIGN_SYSTEM.md](SECUREFLOW_DESIGN_SYSTEM.md) - tokens, severity mapping, components and copy rules
- [FRONTEND_ARCHITECTURE.md](FRONTEND_ARCHITECTURE.md) - provider tree, routing, data flow and performance
- [ACCESSIBILITY.md](ACCESSIBILITY.md) - landmarks, focus, audit results and gaps
- [UI_COMPONENT_MAPPING.md](UI_COMPONENT_MAPPING.md) - Astryx to SecureFlow component map
- [LOGIN_AND_DEMO_ACCESS.md](LOGIN_AND_DEMO_ACCESS.md) - demo login, role mapping and security decisions

## Integrations

- [INTEGRATIONS.md](INTEGRATIONS.md) - integration status, setup and what is not implemented
- [MIROFISH_INTEGRATION.md](MIROFISH_INTEGRATION.md)
- [API_ANYTHING_INTEGRATION.md](API_ANYTHING_INTEGRATION.md)

## Development and operations

- [DEVELOPMENT.md](DEVELOPMENT.md) - setup, conventions and extension points
- [TESTING.md](TESTING.md) - test suites, commands and last results
- [DEPLOYMENT.md](DEPLOYMENT.md) - local, Docker and reverse proxy
- [ROADMAP.md](ROADMAP.md) - prioritised work
- [KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md) - honest limits and blockers
- [PROJECT_STATUS.md](PROJECT_STATUS.md) - module status and evidence
- [IMPLEMENTATION_LOG.md](IMPLEMENTATION_LOG.md) - build history
- [REMAINING_WORK.md](REMAINING_WORK.md) - prioritised backlog
