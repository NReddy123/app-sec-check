# Application Security Intelligence Agent (`appsec-intel`)

An end-to-end, application-aware security intelligence platform connecting **What we are using** (Git + CycloneDX 1.5 SBOMs), **Where we are using it** (AWS EC2/IIS, ECS, Lambda, deployments, configs, integrations), and **What is vulnerable** (Wiz, ArmorCode, and extensible scanners) behind an interactive web dashboard, REST API, SSE streaming agent, and ownership-routed remediation workflows.

## Quick Start

```bash
npm install
npm run dev
```

The server starts on `http://0.0.0.0:3000` and automatically seeds the bundled enterprise demo inventory (`sample_data/`) on boot.

- **Web Dashboard**: `http://localhost:3000/`
- **OpenAPI Docs**: `http://localhost:3000/docs` (`/openapi.json`)
- **Health Check**: `http://localhost:3000/api/health`

## Core Capabilities

1. **Git Manifest Scanner & CycloneDX 1.5 SBOMs** — Scans `.csproj`, `packages.config`, `packages.lock.json`, `package.json`, `package-lock.json`, `requirements.txt`, and `Dockerfile` manifests; also imports CycloneDX 1.4/1.5 and SPDX 2.3 JSON SBOMs.
2. **3-Inventory Correlation Engine** — Links SBOM components, AWS/IIS/ECS/Lambda assets & active deployments, and Wiz/ArmorCode findings.
3. **Source-to-Runtime Drift Detection** — Flags package-level deltas between latest scanned Git builds and actively deployed production builds.
4. **Explainable 0–100 Composite Risk Scoring** — Combines severity, CVSS, exploitability, CISA KEV, internet exposure, production build presence, and business criticality into SLA tiers (`P0`–`P3`).
5. **Closed-Loop Post-Remediation Verification** — Cross-checks Git SBOM, active production build SBOM, and scanner status (handling both SCA package findings and non-package SAST/Cloud/IaC findings accurately).
6. **Grounded Streaming Security Agent** — 8 grounded inventory tools with deterministic offline mode, SSE streaming (`/api/agent/chat/stream`), and optional OpenAI synthesis.
7. **Ownership-Routed Jira & Teams Alerts** — Generates dry-run or live Jira tickets and Microsoft Teams Adaptive Cards with correlated risk scores.

## Environment Variables

See `.env.example` for optional LLM synthesis (`APPSEC_LLM_PROVIDER`, `APPSEC_LLM_API_KEY`, `APPSEC_LLM_MODEL`) and live Jira/Teams webhook configuration.