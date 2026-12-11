/** In-memory Central Application Security Intelligence Repository (Node.js port of SQLite IntelligenceDB). */

import {
  utcNowIso,
  type AppConfigRecord,
  type ApplicationRecord,
  type BuildRecord,
  type BuildSummary,
  type DeploymentRecord,
  type ExternalIntegrationRecord,
  type InfraAssetRecord,
  type RemediationActionRecord,
  type SecurityFindingRecord,
  type StoredComponentRecord,
  type VerificationRunRecord,
} from "./models.ts";

const SECRET_KEY_TOKENS = ["password", "secret", "token", "apikey", "key_value"];

function redactSettings(settings: Record<string, unknown>): Record<string, unknown> {
  const safe: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(settings || {})) {
    const low = k.toLowerCase();
    if (SECRET_KEY_TOKENS.some((tok) => low.includes(tok))) {
      safe[k] = "[REDACTED]";
    } else if (v && typeof v === "object" && !Array.isArray(v)) {
      safe[k] = redactSettings(v as Record<string, unknown>);
    } else {
      safe[k] = v;
    }
  }
  return safe;
}

export class IntelligenceDB {
  private applications = new Map<string, ApplicationRecord>();
  private builds = new Map<string, BuildRecord>();
  private sbomComponents: StoredComponentRecord[] = [];
  private nextComponentId = 1;
  private infraAssets = new Map<string, InfraAssetRecord>();
  private deployments = new Map<string, DeploymentRecord>();
  private configurations = new Map<string, AppConfigRecord>();
  private integrations = new Map<string, ExternalIntegrationRecord>();
  private findings = new Map<string, SecurityFindingRecord>();
  private remediationActions = new Map<string, RemediationActionRecord>();
  private verificationRuns = new Map<string, VerificationRunRecord>();

  public reset(): void {
    this.applications.clear();
    this.builds.clear();
    this.sbomComponents = [];
    this.nextComponentId = 1;
    this.infraAssets.clear();
    this.deployments.clear();
    this.configurations.clear();
    this.integrations.clear();
    this.findings.clear();
    this.remediationActions.clear();
    this.verificationRuns.clear();
  }

  public isEmpty(): boolean {
    return this.applications.size === 0;
  }

  // --- Applications ---
  public upsertApplication(app: ApplicationRecord): void {
    this.applications.set(app.app_id, {
      ...app,
      updated_at: utcNowIso(),
    });
  }

  public listApplications(): ApplicationRecord[] {
    return Array.from(this.applications.values())
      .map((a) => ({ ...a }))
      .sort((a, b) => a.criticality.localeCompare(b.criticality) || a.name.localeCompare(b.name));
  }

  public getApplication(appId: string): ApplicationRecord | null {
    const found = this.applications.get(appId);
    return found ? { ...found } : null;
  }

  // --- Builds & SBOM Components ---
  public saveBuild(build: BuildRecord): void {
    this.builds.set(build.build_id, {
      ...build,
      sbom_json: structuredClone(build.sbom_json || {}),
      components: build.components.map((c) => ({ ...c })),
    });
    this.sbomComponents = this.sbomComponents.filter((c) => c.build_id !== build.build_id);
    for (const c of build.components) {
      this.sbomComponents.push({
        id: this.nextComponentId++,
        build_id: build.build_id,
        app_id: build.app_id,
        name: c.name,
        version: c.version,
        ecosystem: c.ecosystem,
        component_type: c.component_type || "library",
        dependency_scope: c.dependency_scope || "direct",
        purl: c.purl || "",
        source_file: c.source_file || "",
      });
    }
  }

  public listBuilds(appId?: string): BuildSummary[] {
    let items = Array.from(this.builds.values());
    if (appId) {
      items = items.filter((b) => b.app_id === appId);
    }
    return items
      .sort((a, b) => b.scan_date.localeCompare(a.scan_date))
      .map(({ build_id, app_id, repo_url, branch, commit_sha, version, scan_date, sbom_format }) => ({
        build_id,
        app_id,
        repo_url,
        branch,
        commit_sha,
        version,
        scan_date,
        sbom_format,
      }));
  }

  public getBuildSbom(buildId: string): Record<string, unknown> | null {
    const b = this.builds.get(buildId);
    return b ? structuredClone(b.sbom_json) : null;
  }

  public getBuildComponents(buildId: string): StoredComponentRecord[] {
    return this.sbomComponents
      .filter((c) => c.build_id === buildId)
      .map((c) => ({ ...c }))
      .sort((a, b) => a.component_type.localeCompare(b.component_type) || a.name.localeCompare(b.name));
  }

  public getLatestBuild(appId: string): BuildRecord | null {
    const appBuilds = Array.from(this.builds.values())
      .filter((b) => b.app_id === appId)
      .sort((a, b) => b.scan_date.localeCompare(a.scan_date));
    return appBuilds.length > 0 ? { ...appBuilds[0] } : null;
  }

  public searchSbomComponents(queryLower: string): Array<
    StoredComponentRecord & {
      build_version: string;
      branch: string;
      commit_sha: string;
      scan_date: string;
    }
  > {
    const results: Array<
      StoredComponentRecord & {
        build_version: string;
        branch: string;
        commit_sha: string;
        scan_date: string;
      }
    > = [];
    for (const c of this.sbomComponents) {
      const nameLow = c.name.toLowerCase();
      const nameVerLow = `${nameLow} ${c.version.toLowerCase()}`;
      const purlLow = c.purl.toLowerCase();
      if (nameLow.includes(queryLower) || nameVerLow.includes(queryLower) || purlLow.includes(queryLower)) {
        const b = this.builds.get(c.build_id);
        if (!b) continue;
        results.push({
          ...c,
          build_version: b.version,
          branch: b.branch,
          commit_sha: b.commit_sha,
          scan_date: b.scan_date,
        });
      }
    }
    return results.sort((a, b) => b.scan_date.localeCompare(a.scan_date));
  }

  public listDistinctComponentNames(): string[] {
    const names = new Set<string>();
    for (const c of this.sbomComponents) {
      names.add(c.name);
    }
    return Array.from(names).sort((a, b) => b.length - a.length);
  }

  // --- Infrastructure, Deployments, Configs, Integrations ---
  public upsertInfraAsset(asset: InfraAssetRecord): void {
    this.infraAssets.set(asset.asset_id, {
      ...asset,
      environment: asset.environment.toLowerCase(),
      installed_runtimes: [...(asset.installed_runtimes || [])],
      internet_exposed: Boolean(asset.internet_exposed),
    });
  }

  public listInfraAssets(appId?: string, environment?: string): InfraAssetRecord[] {
    let items = Array.from(this.infraAssets.values());
    if (appId) {
      items = items.filter((a) => a.app_id === appId);
    }
    if (environment) {
      const envLow = environment.toLowerCase();
      items = items.filter((a) => a.environment.toLowerCase() === envLow);
    }
    return items
      .map((a) => ({ ...a, installed_runtimes: [...a.installed_runtimes] }))
      .sort(
        (a, b) =>
          a.environment.localeCompare(b.environment) ||
          a.app_id.localeCompare(b.app_id) ||
          a.hostname.localeCompare(b.hostname),
      );
  }

  public recordDeployment(dep: DeploymentRecord): void {
    if (dep.is_active) {
      for (const existing of this.deployments.values()) {
        if (existing.app_id === dep.app_id && existing.asset_id === dep.asset_id && existing.is_active) {
          existing.is_active = false;
        }
      }
    }
    this.deployments.set(dep.deployment_id, {
      ...dep,
      environment: dep.environment.toLowerCase(),
      is_active: Boolean(dep.is_active),
    });
  }

  public listDeployments(appId?: string, activeOnly = false): DeploymentRecord[] {
    let items = Array.from(this.deployments.values());
    if (appId) {
      items = items.filter((d) => d.app_id === appId);
    }
    if (activeOnly) {
      items = items.filter((d) => d.is_active);
    }
    return items
      .map((d) => ({ ...d }))
      .sort((a, b) => b.deployed_at.localeCompare(a.deployed_at));
  }

  public upsertConfiguration(cfg: AppConfigRecord): void {
    this.configurations.set(cfg.config_id, {
      ...cfg,
      environment: cfg.environment.toLowerCase(),
      settings: redactSettings(cfg.settings || {}),
    });
  }

  public listConfigurations(appId?: string): AppConfigRecord[] {
    let items = Array.from(this.configurations.values());
    if (appId) {
      items = items.filter((c) => c.app_id === appId);
    }
    return items.map((c) => ({ ...c, settings: structuredClone(c.settings) }));
  }

  public upsertIntegration(integ: ExternalIntegrationRecord): void {
    this.integrations.set(integ.integration_id, {
      ...integ,
      environment: integ.environment.toLowerCase(),
    });
  }

  public listIntegrations(appId?: string): ExternalIntegrationRecord[] {
    let items = Array.from(this.integrations.values());
    if (appId) {
      items = items.filter((i) => i.app_id === appId);
    }
    return items.map((i) => ({ ...i }));
  }

  // --- Security Findings ---
  public upsertFinding(finding: SecurityFindingRecord): void {
    this.findings.set(finding.finding_id, {
      ...finding,
      environment: finding.environment ? finding.environment.toLowerCase() : "",
      cve_id: finding.cve_id ? finding.cve_id.toUpperCase() : "",
      exploit_available: Boolean(finding.exploit_available),
      cisa_kev: Boolean(finding.cisa_kev),
    });
  }

  public listFindings(filters?: {
    appId?: string;
    status?: string;
    provider?: string;
    cveId?: string;
  }): SecurityFindingRecord[] {
    let items = Array.from(this.findings.values());
    if (filters?.appId) {
      items = items.filter((f) => f.app_id === filters.appId);
    }
    if (filters?.status) {
      const st = filters.status.toUpperCase();
      items = items.filter((f) => f.status.toUpperCase() === st);
    }
    if (filters?.provider) {
      const prov = filters.provider.toLowerCase();
      items = items.filter((f) => f.provider.toLowerCase() === prov);
    }
    if (filters?.cveId) {
      const cve = filters.cveId.toUpperCase();
      items = items.filter((f) => f.cve_id.toUpperCase() === cve);
    }
    return items
      .map((f) => ({ ...f }))
      .sort((a, b) => b.cvss_score - a.cvss_score || b.last_seen.localeCompare(a.last_seen));
  }

  public getFinding(findingId: string): SecurityFindingRecord | null {
    const f = this.findings.get(findingId);
    return f ? { ...f } : null;
  }

  public recordRemediationAction(record: Omit<RemediationActionRecord, "created_at">): void {
    this.remediationActions.set(record.action_id, {
      ...record,
      payload: structuredClone(record.payload),
      created_at: utcNowIso(),
    });
  }

  public listRemediationActions(findingId?: string): RemediationActionRecord[] {
    let items = Array.from(this.remediationActions.values());
    if (findingId) {
      items = items.filter((a) => a.finding_id === findingId);
    }
    return items.sort((a, b) => b.created_at.localeCompare(a.created_at));
  }

  public recordVerificationRun(record: Omit<VerificationRunRecord, "checked_at">): void {
    this.verificationRuns.set(record.run_id, {
      ...record,
      details: structuredClone(record.details),
      checked_at: utcNowIso(),
    });
  }
}
