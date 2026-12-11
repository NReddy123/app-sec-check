/** Composite risk scoring and remediation action classification. */

import type { ApplicationRecord, SecurityFindingRecord } from "../models.ts";

const SEVERITY_BASE: Record<string, number> = {
  CRITICAL: 45,
  HIGH: 33,
  MEDIUM: 20,
  LOW: 10,
  INFO: 3,
};

const CRITICALITY_BONUS: Record<string, number> = {
  "Tier-1 Critical": 18,
  "Tier-2 High": 12,
  "Tier-3 Medium": 6,
  "Tier-4 Low": 2,
};

export interface RiskScoreResult {
  risk_score: number;
  priority: string;
  factors: {
    severity_base: number;
    cvss_points: number;
    exploitability_points: number;
    exposure_points: number;
    prod_runtime_points: number;
    business_criticality_points: number;
  };
}

export function scoreFinding(params: {
  finding: SecurityFindingRecord;
  app?: ApplicationRecord | null;
  inProdDeployment?: boolean;
  internetExposed?: boolean;
}): RiskScoreResult {
  const { finding, app, inProdDeployment = false, internetExposed = false } = params;
  const severity = String(finding.severity || "MEDIUM").toUpperCase();
  const cvss = Number(finding.cvss_score || 0);
  const exploit = Boolean(finding.exploit_available);
  const kev = Boolean(finding.cisa_kev);
  const criticality = app?.criticality || "Tier-2 High";
  const appInternet = Boolean(app?.internet_facing);

  const base = SEVERITY_BASE[severity] ?? 20;
  const cvssPts = Math.min(10, Math.round(cvss));
  const exploitPts = (exploit ? 10 : 0) + (kev ? 8 : 0);
  const exposurePts = internetExposed || appInternet ? 10 : 0;
  const prodPts = inProdDeployment ? 9 : 0;
  const critPts = CRITICALITY_BONUS[criticality] ?? 8;

  const total = Math.min(100, base + cvssPts + exploitPts + exposurePts + prodPts + critPts);

  let priority = "P3 - Backlog (90d)";
  if (total >= 85) {
    priority = "P0 - Immediate (24h)";
  } else if (total >= 68) {
    priority = "P1 - Urgent (7d)";
  } else if (total >= 45) {
    priority = "P2 - Scheduled (30d)";
  }

  return {
    risk_score: total,
    priority,
    factors: {
      severity_base: base,
      cvss_points: cvssPts,
      exploitability_points: exploitPts,
      exposure_points: exposurePts,
      prod_runtime_points: prodPts,
      business_criticality_points: critPts,
    },
  };
}

export interface RemediationStep {
  finding_id: string;
  app_id: string;
  app_name: string;
  remediation_type: string;
  action: string;
  owner: string;
  support_team: string;
  jira_project: string;
}

export function buildRemediationStep(
  finding: SecurityFindingRecord,
  app?: ApplicationRecord | null,
): RemediationStep {
  const remType = finding.remediation_type || "DEPENDENCY_UPGRADE";
  const pkg = finding.package_name || "";
  const fixed = finding.fixed_version || "";
  const guidance = finding.remediation_guidance || "";
  const appName = app?.name || finding.app_id || "Unknown App";

  let action: string;
  if (remType === "DEPENDENCY_UPGRADE") {
    action =
      pkg && fixed
        ? `Upgrade \`${pkg}\` to \`${fixed}\` in ${appName}, rebuild CycloneDX SBOM, and deploy through CI/CD.`
        : guidance || `Upgrade vulnerable dependency \`${pkg}\` in ${appName}.`;
  } else if (remType === "SERVER_PATCH") {
    action =
      guidance ||
      `Patch OS / runtime / IIS components on servers hosting ${appName} and validate post-patch.`;
  } else if (remType === "CODE_CHANGE") {
    action =
      guidance ||
      `Refactor affected source code in ${appName} to eliminate ${finding.cwe_id || finding.title}.`;
  } else if (remType === "SECRET_ROTATION") {
    action =
      guidance ||
      `Revoke and rotate exposed credentials in ${appName}, move to AWS Secrets Manager, and scrub git history.`;
  } else {
    action = guidance || `Apply hardened configuration / IaC change for ${appName} and verify in Wiz.`;
  }

  return {
    finding_id: finding.finding_id,
    app_id: finding.app_id,
    app_name: appName,
    remediation_type: remType,
    action,
    owner: app?.technical_owner || "Unassigned",
    support_team: app?.support_team || "Unassigned",
    jira_project: app?.jira_project || "SEC",
  };
}
