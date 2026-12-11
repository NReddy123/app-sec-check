/** Seeds the intelligence database from the bundled realistic enterprise sample_data. */

import fs from "node:fs";
import path from "node:path";
import type { IntelligenceDB } from "./db.ts";
import { ingestInfrastructurePayload } from "./ingestors/infraIngestor.ts";
import { ingestSecurityFindingsFile } from "./ingestors/securityProviders.ts";
import { scanRepository } from "./scanners/gitScanner.ts";
import { buildPurl, generateCycloneDxSbom } from "./scanners/sbom.ts";

export function findSampleDataDir(): string {
  const candidates = [
    path.resolve(process.cwd(), "sample_data"),
    path.resolve(import.meta.dirname, "..", "sample_data"),
  ];
  for (const c of candidates) {
    if (fs.existsSync(c)) {
      return c;
    }
  }
  throw new Error("Could not locate sample_data directory.");
}

export function seedDemoData(db: IntelligenceDB, sampleDir?: string): Record<string, number> {
  const sdir = sampleDir || findSampleDataDir();

  // Reset cleanly so reloading demo data is deterministic and idempotent
  db.reset();

  // 1. Load applications, AWS/IIS/ECS/Lambda infra, configs, and external integrations first
  const infraRaw = JSON.parse(
    fs.readFileSync(path.join(sdir, "infra_inventory.json"), "utf-8"),
  ) as Record<string, unknown>;
  const deploymentsRaw = Array.isArray(infraRaw.deployments) ? infraRaw.deployments : [];
  delete infraRaw.deployments;

  const infraCounts = ingestInfrastructurePayload(db, infraRaw);

  // 2. Scan sample Git repositories and generate CycloneDX 1.5 SBOMs
  const reposDir = path.join(sdir, "repos");

  // App 1: Legacy Check Clearing Portal (.NET Framework 4.7.2 + IIS + React)
  // Build 1 (deployed in prod)
  const b1Prod = scanRepository({
    repoPath: path.join(reposDir, "check-clearing-portal"),
    appId: "app-check-clearing",
    appName: "Check Clearing Portal",
    buildId: "build-ccp-412",
    version: "4.12.0",
    repoUrl: "https://github.com/enterprise/check-clearing-portal",
    branch: "release/4.12",
    commitSha: "a19f4c2",
  });
  b1Prod.scan_date = "2026-11-18T10:15:00+00:00";
  db.saveBuild(b1Prod);

  // Build 2 (newer main branch build with Newtonsoft.Json upgraded to 13.0.3 — demonstrates Git-vs-Prod drift!)
  const b1Latest = scanRepository({
    repoPath: path.join(reposDir, "check-clearing-portal"),
    appId: "app-check-clearing",
    appName: "Check Clearing Portal",
    buildId: "build-ccp-415",
    version: "4.15.0",
    repoUrl: "https://github.com/enterprise/check-clearing-portal",
    branch: "main",
    commitSha: "e72b90a",
  });
  for (const comp of b1Latest.components) {
    if (comp.name.toLowerCase() === "newtonsoft.json") {
      comp.version = "13.0.3";
      comp.purl = buildPurl("nuget", comp.name, "13.0.3");
    }
  }
  b1Latest.sbom_json = generateCycloneDxSbom({
    appId: b1Latest.app_id,
    appName: "Check Clearing Portal",
    buildId: b1Latest.build_id,
    version: b1Latest.version,
    commitSha: b1Latest.commit_sha,
    branch: b1Latest.branch,
    repoUrl: b1Latest.repo_url,
    components: b1Latest.components,
  });
  b1Latest.scan_date = "2026-12-08T14:30:00+00:00";
  db.saveBuild(b1Latest);

  // App 2: Payment Gateway API (.NET 8 + ECS Fargate)
  const b2Prod = scanRepository({
    repoPath: path.join(reposDir, "payment-gateway-api"),
    appId: "app-payment-gateway",
    appName: "Payment Gateway API",
    buildId: "build-pgw-208",
    version: "2.8.1",
    repoUrl: "https://github.com/enterprise/payment-gateway-api",
    branch: "main",
    commitSha: "9c4d11e",
  });
  b2Prod.scan_date = "2026-12-05T09:00:00+00:00";
  db.saveBuild(b2Prod);

  // App 3: Fraud Scoring Service (Python + AWS Lambda)
  const b3Prod = scanRepository({
    repoPath: path.join(reposDir, "fraud-scoring-service"),
    appId: "app-fraud-scoring",
    appName: "Fraud Scoring Service",
    buildId: "build-fss-119",
    version: "1.19.4",
    repoUrl: "https://github.com/enterprise/fraud-scoring-service",
    branch: "main",
    commitSha: "5f8a22c",
  });
  b3Prod.scan_date = "2026-12-09T11:20:00+00:00";
  db.saveBuild(b3Prod);

  // 3. Record active deployments linking builds -> infrastructure assets
  const depCounts = ingestInfrastructurePayload(db, { deployments: deploymentsRaw });

  // 4. Ingest Wiz and ArmorCode security findings
  const wizCount = ingestSecurityFindingsFile(db, "wiz", path.join(sdir, "wiz_findings.json"));
  const armorCount = ingestSecurityFindingsFile(
    db,
    "armorcode",
    path.join(sdir, "armorcode_findings.json"),
  );

  return {
    applications: infraCounts.applications,
    builds_scanned: 4,
    infra_assets: infraCounts.infra_assets,
    deployments: depCounts.deployments,
    configurations: infraCounts.configurations,
    integrations: infraCounts.integrations,
    wiz_findings: wizCount,
    armorcode_findings: armorCount,
  };
}
