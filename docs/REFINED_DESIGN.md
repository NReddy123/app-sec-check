# Refined Design: Application Security Intelligence Agent

This document refines the original concept in `application-security-intelligence-agent.md` into an enterprise-ready architecture and working implementation.

## Key Refinements Added Over the Initial Concept

1. **Build-Bound CycloneDX 1.5 SBOM Graph (Zero Re-Scanning on Advisories)**
   - Every CI/CD build produces an immutable CycloneDX 1.5 JSON SBOM stored against `build_id` and indexed into `sbom_components` with normalized Package URLs (`purl`).
   - When a new CVE drops, impact analysis executes in milliseconds against SQLite/PostgreSQL without cloning repositories or hitting external portals.
   - Both direct scanning (`.csproj`, `packages.config`, `packages.lock.json`, `package.json`, `package-lock.json`, `requirements.txt`, `Dockerfile`) and external CycloneDX/SPDX SBOM imports are supported.

2. **Explicit Source-to-Runtime Drift Detection**
   - Git tells you what is *committed*; deployment records and host discovery tell you what is *running*.
   - The correlation engine compares each active production deployment's `build_id` SBOM against the latest scanned Git `build_id` SBOM, surfacing exact package-level deltas (e.g., `Newtonsoft.Json` fixed to `13.0.3` in `main`, while prod IIS still runs `12.0.3` from `build-ccp-412`).

3. **Explainable Composite Risk Scoring (0-100)**
   - Rather than sorting solely by raw CVSS, each finding receives a transparent score combining:
     - Base severity (`CRITICAL` 45, `HIGH` 33, `MEDIUM` 20, `LOW` 10)
     - CVSS contribution (up to 10 pts)
     - Active exploitability (+10) & CISA KEV (+8)
     - Internet exposure (+10)
     - Confirmed presence in an active production build (+9)
     - Application business criticality (`Tier-1 Critical` +18 down to `Tier-4 Low` +2)
   - Automatically maps to SLA tiers (`P0 - Immediate 24h`, `P1 - Urgent 7d`, `P2 - Scheduled 30d`, `P3 - Backlog 90d`) and classifies the exact remediation track (`DEPENDENCY_UPGRADE`, `CODE_CHANGE`, `SERVER_PATCH`, `CONFIG_CHANGE`, `SECRET_ROTATION`).

4. **Provider-Independent Security Normalization Layer**
   - `SecurityProviderAdapter` isolates scanner schemas from the core inventory.
   - Ships with `WizAdapter`, `ArmorCodeAdapter`, and `GenericSecurityAdapter`. Adding Snyk, Trivy, or GitHub Advanced Security requires only a new adapter class with zero schema changes.

5. **Grounded Dual-Mode AI Agent (Zero Hallucinations)**
   - Works 100% offline out-of-the-box via deterministic intent routing and SQL-backed correlation tools.
   - Optionally layers an LLM (`APPSEC_LLM_PROVIDER=openai`) strictly as a response synthesizer over verified JSON evidence returned by the correlation engine.

6. **Secret-Safe Configuration Inventory & Closed-Loop Verification**
   - `app_configurations` enforces automatic redaction on any key resembling passwords, tokens, or secrets.
   - `verify_remediation()` cross-checks three independent signals — latest Git SBOM, active prod build SBOM, and scanner status — to distinguish `VERIFIED_REMEDIATED`, `FIXED_IN_GIT_PENDING_PROD_DEPLOY`, `DEPLOYED_AWAITING_SCANNER_RECHECK`, and `NOT_REMEDIATED`.

## Production Hardening Roadmap

- **Database:** Swap SQLite connection layer to PostgreSQL (schema is standard SQL) for multi-instance horizontal scaling.
- **Automated Collectors:** Schedule AWS Systems Manager (SSM) Inventory + ECS/Lambda Describe APIs + Wiz GraphQL API sync jobs via EventBridge or GitHub Actions.
- **Auth & RBAC:** Place the FastAPI service behind OIDC/SAML SSO (Entra ID / Okta) with read-only vs. triage-action roles.
