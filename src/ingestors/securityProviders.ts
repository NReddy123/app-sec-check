/** Provider-independent security findings normalization layer (Wiz, ArmorCode, Generic). */

import fs from "node:fs";
import type { IntelligenceDB } from "../db.ts";
import {
  utcNowIso,
  type FindingCategory,
  type FindingStatus,
  type RemediationType,
  type SecurityFindingRecord,
  type Severity,
} from "../models.ts";

function normSeverity(val: unknown): Severity {
  const v = String(val || "MEDIUM").trim().toUpperCase();
  const mapping: Record<string, Severity> = {
    CRITICAL: "CRITICAL",
    HIGH: "HIGH",
    MEDIUM: "MEDIUM",
    MODERATE: "MEDIUM",
    LOW: "LOW",
    INFO: "INFO",
    INFORMATIONAL: "INFO",
  };
  return mapping[v] || "MEDIUM";
}

function normStatus(val: unknown): FindingStatus {
  const v = String(val || "OPEN").trim().toUpperCase().replace(/\s+/g, "_");
  const mapping: Record<string, FindingStatus> = {
    OPEN: "OPEN",
    ACTIVE: "OPEN",
    NEW: "OPEN",
    IN_PROGRESS: "IN_PROGRESS",
    TRIAGED: "IN_PROGRESS",
    RESOLVED: "RESOLVED",
    CLOSED: "RESOLVED",
    FIXED: "RESOLVED",
    MITIGATED: "RESOLVED",
    RISK_ACCEPTED: "RISK_ACCEPTED",
    SUPPRESSED: "RISK_ACCEPTED",
    FALSE_POSITIVE: "FALSE_POSITIVE",
  };
  return mapping[v] || "OPEN";
}

function inferRemediationType(category: FindingCategory, title: string, packageName: string): RemediationType {
  const t = title.toLowerCase();
  if (category === "SECRET") return "SECRET_ROTATION";
  if (category === "SAST") return "CODE_CHANGE";
  if (category === "CLOUD" || category === "IAC") return "CONFIG_CHANGE";
  if (
    ["windows server", ".net framework", "iis", "os patch", "kb50", "runtime end-of-life"].some((k) =>
      t.includes(k),
    )
  ) {
    return "SERVER_PATCH";
  }
  if (packageName) return "DEPENDENCY_UPGRADE";
  return "CONFIG_CHANGE";
}

export interface SecurityProviderAdapter {
  providerName: string;
  normalize(rawPayload: Record<string, unknown> | Record<string, unknown>[]): SecurityFindingRecord[];
}

export class WizAdapter implements SecurityProviderAdapter {
  public providerName = "wiz";

  public normalize(rawPayload: Record<string, unknown> | Record<string, unknown>[]): SecurityFindingRecord[] {
    const items = Array.isArray(rawPayload)
      ? rawPayload
      : Array.isArray(rawPayload.findings)
        ? (rawPayload.findings as Record<string, unknown>[])
        : [];

    const catMap: Record<string, FindingCategory> = {
      VULNERABILITY: "SCA",
      CLOUD_CONFIGURATION: "CLOUD",
      CONTAINER: "CONTAINER",
      IAC: "IAC",
      SECRET: "SECRET",
      HOST_VULNERABILITY: "RUNTIME",
    };

    return items.map((item) => {
      const rawId = String(item.id || item.wizId || "");
      const rawCat = String(item.type || "VULNERABILITY").toUpperCase();
      const category = catMap[rawCat] || "SCA";
      const pkg = String(item.packageName || "");
      const title = String(item.title || item.name || `Wiz finding ${rawId}`);
      const remType = inferRemediationType(category, title, pkg);

      return {
        finding_id: `wiz:${rawId}`,
        provider: "wiz",
        provider_finding_id: rawId,
        app_id: String(item.appId || ""),
        asset_id: String(item.assetId || ""),
        environment: String(item.environment || ""),
        cve_id: String(item.cve || ""),
        cwe_id: String(item.cwe || ""),
        title,
        description: String(item.description || ""),
        category,
        severity: normSeverity(item.severity),
        cvss_score: Number(item.cvssScore || 0) || 0,
        exploit_available: Boolean(item.hasExploit),
        cisa_kev: Boolean(item.hasCisaKevExploit),
        package_name: pkg,
        affected_version: String(item.detectedVersion || ""),
        fixed_version: String(item.fixedVersion || ""),
        status: normStatus(item.status),
        remediation_type: remType,
        remediation_guidance: String(item.remediation || ""),
        exception_reason: String(item.exceptionReason || ""),
        exception_expires_at: String(item.exceptionExpiresAt || ""),
        first_seen: String(item.firstDetectedAt || utcNowIso()),
        last_seen: String(item.lastDetectedAt || utcNowIso()),
        resolved_at: String(item.resolvedAt || ""),
      };
    });
  }
}

export class ArmorCodeAdapter implements SecurityProviderAdapter {
  public providerName = "armorcode";

  public normalize(rawPayload: Record<string, unknown> | Record<string, unknown>[]): SecurityFindingRecord[] {
    const items = Array.isArray(rawPayload)
      ? rawPayload
      : Array.isArray(rawPayload.alerts)
        ? (rawPayload.alerts as Record<string, unknown>[])
        : Array.isArray(rawPayload.findings)
          ? (rawPayload.findings as Record<string, unknown>[])
          : [];

    const catMap: Record<string, FindingCategory> = {
      SAST: "SAST",
      SCA: "SCA",
      SECRET: "SECRET",
      IAC: "IAC",
      CONTAINER: "CONTAINER",
      CLOUD: "CLOUD",
    };

    return items.map((item) => {
      const rawId = String(item.alertId || item.id || "");
      const rawCat = String(item.scannerCategory || "SAST").toUpperCase();
      const category = catMap[rawCat] || "SAST";
      const pkg = String(item.component || "");
      const title = String(item.title || `ArmorCode alert ${rawId}`);
      const remType = inferRemediationType(category, title, pkg);

      return {
        finding_id: `armorcode:${rawId}`,
        provider: "armorcode",
        provider_finding_id: rawId,
        app_id: String(item.productKey || item.appId || ""),
        asset_id: String(item.assetId || ""),
        environment: String(item.environment || ""),
        cve_id: String(item.cveId || ""),
        cwe_id: String(item.cweId || ""),
        title,
        description: String(item.description || ""),
        category,
        severity: normSeverity(item.severity),
        cvss_score: Number(item.cvss || 0) || 0,
        exploit_available: Boolean(item.exploitAvailable),
        cisa_kev: Boolean(item.cisaKev),
        package_name: pkg,
        affected_version: String(item.componentVersion || ""),
        fixed_version: String(item.fixVersion || ""),
        status: normStatus(item.status),
        remediation_type: remType,
        remediation_guidance: String(item.mitigation || ""),
        exception_reason: String(item.exceptionReason || ""),
        exception_expires_at: String(item.exceptionExpiresAt || ""),
        first_seen: String(item.createdAt || utcNowIso()),
        last_seen: String(item.updatedAt || utcNowIso()),
        resolved_at: String(item.closedAt || ""),
      };
    });
  }
}

export class GenericSecurityAdapter implements SecurityProviderAdapter {
  public providerName = "generic";

  public normalize(rawPayload: Record<string, unknown> | Record<string, unknown>[]): SecurityFindingRecord[] {
    const items = Array.isArray(rawPayload)
      ? rawPayload
      : Array.isArray(rawPayload.findings)
        ? (rawPayload.findings as Record<string, unknown>[])
        : [];
    return items.map((item) => {
      const cat = (String(item.category || "SCA").toUpperCase() as FindingCategory) || "SCA";
      const pkg = String(item.package_name || "");
      const title = String(item.title || "Security finding");
      const rawId = String(item.provider_finding_id || item.finding_id || "");
      const provider = String(item.provider || "generic");
      return {
        finding_id: String(item.finding_id || `${provider}:${rawId}`),
        provider,
        provider_finding_id: rawId,
        app_id: String(item.app_id || ""),
        asset_id: String(item.asset_id || ""),
        environment: String(item.environment || ""),
        cve_id: String(item.cve_id || ""),
        cwe_id: String(item.cwe_id || ""),
        title,
        description: String(item.description || ""),
        category: cat,
        severity: normSeverity(item.severity),
        cvss_score: Number(item.cvss_score || 0) || 0,
        exploit_available: Boolean(item.exploit_available),
        cisa_kev: Boolean(item.cisa_kev),
        package_name: pkg,
        affected_version: String(item.affected_version || ""),
        fixed_version: String(item.fixed_version || ""),
        status: normStatus(item.status),
        remediation_type:
          (item.remediation_type as RemediationType) || inferRemediationType(cat, title, pkg),
        remediation_guidance: String(item.remediation_guidance || ""),
        exception_reason: String(item.exception_reason || ""),
        exception_expires_at: String(item.exception_expires_at || ""),
        first_seen: String(item.first_seen || utcNowIso()),
        last_seen: String(item.last_seen || utcNowIso()),
        resolved_at: String(item.resolved_at || ""),
      };
    });
  }
}

const ADAPTER_REGISTRY: Record<string, () => SecurityProviderAdapter> = {
  wiz: () => new WizAdapter(),
  armorcode: () => new ArmorCodeAdapter(),
  generic: () => new GenericSecurityAdapter(),
};

export function ingestSecurityFindings(
  db: IntelligenceDB,
  provider: string,
  rawPayload: Record<string, unknown> | Record<string, unknown>[],
): number {
  const factory = ADAPTER_REGISTRY[provider.toLowerCase()];
  if (!factory) {
    throw new Error(
      `Unsupported security provider '${provider}'. Supported: ${Object.keys(ADAPTER_REGISTRY).join(", ")}`,
    );
  }
  const adapter = factory();
  const records = adapter.normalize(rawPayload);
  for (const rec of records) {
    db.upsertFinding(rec);
  }
  return records.length;
}

export function ingestSecurityFindingsFile(db: IntelligenceDB, provider: string, filePath: string): number {
  const data = JSON.parse(fs.readFileSync(filePath, "utf-8")) as
    | Record<string, unknown>
    | Record<string, unknown>[];
  return ingestSecurityFindings(db, provider, data);
}
