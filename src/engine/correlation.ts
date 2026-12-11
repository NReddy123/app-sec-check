/** 3-Inventory Correlation Engine: What we use <-> Where it runs <-> What is vulnerable. */

import crypto from "node:crypto";
import type { IntelligenceDB } from "../db.ts";
import type { DeploymentRecord, InfraAssetRecord, SecurityFindingRecord } from "../models.ts";
import { buildRemediationStep, scoreFinding } from "./riskScorer.ts";

export interface DashboardSummary {
  total_applications: number;
  total_infra_assets: number;
  prod_infra_assets: number;
  total_findings: number;
  open_findings: number;
  critical_high_open: number;
  resolved_findings: number;
  drift_alerts: number;
}

export class CorrelationEngine {
  private db: IntelligenceDB;

  constructor(db: IntelligenceDB) {
    this.db = db;
  }

  public getDashboardSummary(): DashboardSummary {
    const apps = this.db.listApplications();
    const assets = this.db.listInfraAssets();
    const findings = this.db.listFindings();
    const openFindings = findings.filter((f) => f.status === "OPEN" || f.status === "IN_PROGRESS");
    const critHigh = openFindings.filter((f) => f.severity === "CRITICAL" || f.severity === "HIGH");
    const prodAssets = assets.filter((a) => a.environment === "prod");
    const drift = this.detectSourceRuntimeDrift();
    const resolvedFindings = findings.filter((f) => f.status === "RESOLVED");

    return {
      total_applications: apps.length,
      total_infra_assets: assets.length,
      prod_infra_assets: prodAssets.length,
      total_findings: findings.length,
      open_findings: openFindings.length,
      critical_high_open: critHigh.length,
      resolved_findings: resolvedFindings.length,
      drift_alerts: drift.length,
    };
  }

  public isFindingPresentInProdBuild(
    finding: SecurityFindingRecord,
    prodDeps: DeploymentRecord[],
  ): boolean {
    if (prodDeps.length === 0) return false;
    if (finding.package_name) {
      const pkgLow = finding.package_name.toLowerCase();
      for (const dep of prodDeps) {
        const comps = this.db.getBuildComponents(dep.build_id);
        if (
          comps.some(
            (c) =>
              c.name.toLowerCase() === pkgLow &&
              (!finding.affected_version || c.version === finding.affected_version),
          )
        ) {
          return true;
        }
      }
      return false;
    }
    return ["CLOUD", "RUNTIME", "SECRET", "SAST", "IAC", "CONTAINER"].includes(finding.category);
  }

  public findComponentOrRuntime(
    queryTerm: string,
    environment?: string | null,
  ): Record<string, unknown>[] {
    const q = queryTerm.trim().toLowerCase();
    if (!q) return [];
    const appsById = new Map(this.db.listApplications().map((a) => [a.app_id, a]));
    const activeDeployments = this.db.listDeployments(undefined, true);
    const assetsById = new Map(this.db.listInfraAssets().map((a) => [a.asset_id, a]));

    const depsByApp = new Map<string, DeploymentRecord[]>();
    for (const dep of activeDeployments) {
      if (environment && dep.environment.toLowerCase() !== environment.toLowerCase()) continue;
      const list = depsByApp.get(dep.app_id) || [];
      list.push(dep);
      depsByApp.set(dep.app_id, list);
    }

    const matches: Record<string, unknown>[] = [];
    const seenKeys = new Set<string>();

    // 1. Search SBOM components across latest and deployed builds
    const rows = this.db.searchSbomComponents(q);
    for (const r of rows) {
      const appId = r.app_id;
      const app = appsById.get(appId);
      const appDeps = depsByApp.get(appId) || [];
      const deployedInBuild = appDeps.filter((d) => d.build_id === r.build_id);
      if (environment && deployedInBuild.length === 0) continue;

      const key = `${appId}::${r.build_id}::${r.name.toLowerCase()}::${r.version}`;
      if (seenKeys.has(key)) continue;
      seenKeys.add(key);

      const hosts = deployedInBuild.map((d) => {
        const asset = assetsById.get(d.asset_id);
        return {
          environment: d.environment,
          hostname: asset?.hostname || asset?.ecs_service || asset?.lambda_function || d.asset_id,
          ec2_instance_id: asset?.ec2_instance_id || "",
          iis_site: asset?.iis_site || "",
          aws_account_id: asset?.aws_account_id || "",
          aws_region: asset?.aws_region || "",
          deployed_version: d.deployed_version,
        };
      });

      matches.push({
        source: "SBOM",
        app_id: appId,
        app_name: app?.name || appId,
        criticality: app?.criticality || "",
        technical_owner: app?.technical_owner || "",
        business_owner: app?.business_owner || "",
        component_name: r.name,
        component_version: r.version,
        ecosystem: r.ecosystem,
        dependency_scope: r.dependency_scope,
        build_id: r.build_id,
        source_file: r.source_file,
        present_in_deployed_build: deployedInBuild.length > 0,
        deployed_hosts: hosts,
      });
    }

    // 2. Also search installed runtimes on Infrastructure Assets
    for (const asset of this.db.listInfraAssets(undefined, environment || undefined)) {
      for (const rt of asset.installed_runtimes || []) {
        if (rt.toLowerCase().includes(q) || (asset.os_version || "").toLowerCase().includes(q)) {
          const app = appsById.get(asset.app_id);
          const key = `${asset.app_id}::${asset.asset_id}::${rt.toLowerCase()}::runtime`;
          if (seenKeys.has(key)) continue;
          seenKeys.add(key);
          matches.push({
            source: "INFRA_RUNTIME",
            app_id: asset.app_id,
            app_name: app?.name || asset.app_id,
            criticality: app?.criticality || "",
            technical_owner: app?.technical_owner || "",
            business_owner: app?.business_owner || "",
            component_name: rt,
            component_version: asset.os_version || "",
            ecosystem: "server-runtime",
            dependency_scope: "installed",
            build_id: "",
            source_file: `${asset.hostname || asset.asset_id} (${asset.environment})`,
            present_in_deployed_build: true,
            deployed_hosts: [
              {
                environment: asset.environment,
                hostname: asset.hostname || asset.ecs_service || asset.lambda_function,
                ec2_instance_id: asset.ec2_instance_id || "",
                iis_site: asset.iis_site || "",
                aws_account_id: asset.aws_account_id || "",
                aws_region: asset.aws_region || "",
                deployed_version: "host-installed",
              },
            ],
          });
        }
      }
    }

    return matches;
  }

  public analyzeCveOrAdvisory(identifier: string): Record<string, unknown> {
    const ident = identifier.trim();
    const identUpper = ident.toUpperCase();
    const identLower = ident.toLowerCase();
    const appsById = new Map(this.db.listApplications().map((a) => [a.app_id, a]));
    const assetsById = new Map(this.db.listInfraAssets().map((a) => [a.asset_id, a]));
    const activeDeps = this.db.listDeployments(undefined, true);

    const allFindings = this.db.listFindings();
    const matchedFindings = allFindings.filter(
      (f) =>
        (f.cve_id || "").toUpperCase() === identUpper ||
        (ident.length >= 3 && (f.package_name || "").toLowerCase().includes(identLower)) ||
        (ident.length >= 4 && (f.title || "").toLowerCase().includes(identLower)),
    );

    const targetPackages = new Set<string>(
      matchedFindings.map((f) => f.package_name).filter((p): p is string => Boolean(p)),
    );
    if (!identUpper.startsWith("CVE-")) {
      targetPackages.add(ident);
    }

    const sbomHits: Record<string, unknown>[] = [];
    for (const pkg of targetPackages) {
      sbomHits.push(...this.findComponentOrRuntime(pkg));
    }

    const impactedApps = new Map<string, Record<string, unknown>>();
    const remediationPlan: Record<string, unknown>[] = [];

    for (const f of matchedFindings) {
      const appId = f.app_id;
      const app = appsById.get(appId) || null;
      const prodDeps = activeDeps.filter((d) => d.app_id === appId && d.environment === "prod");
      const presentInProdBuild = this.isFindingPresentInProdBuild(f, prodDeps);
      const asset: InfraAssetRecord | undefined = assetsById.get(f.asset_id || "");

      const risk = scoreFinding({
        finding: f,
        app,
        inProdDeployment: presentInProdBuild,
        internetExposed: Boolean(asset?.internet_exposed),
      });

      let entry = impactedApps.get(appId);
      if (!entry) {
        entry = {
          app_id: appId,
          app_name: app?.name || appId,
          criticality: app?.criticality || "",
          business_owner: app?.business_owner || "",
          technical_owner: app?.technical_owner || "",
          support_team: app?.support_team || "",
          jira_project: app?.jira_project || "SEC",
          teams_channel: app?.teams_channel || "",
          max_risk_score: 0,
          priority: "",
          present_in_prod_build: false,
          prod_hosts: [] as Record<string, unknown>[],
          findings: [] as Record<string, unknown>[],
        };
        impactedApps.set(appId, entry);
      }

      entry.present_in_prod_build = Boolean(entry.present_in_prod_build) || presentInProdBuild;
      if (risk.risk_score >= Number(entry.max_risk_score || 0)) {
        entry.max_risk_score = risk.risk_score;
        entry.priority = risk.priority;
      }

      const prodHosts = entry.prod_hosts as Record<string, unknown>[];
      for (const d of prodDeps) {
        const a = assetsById.get(d.asset_id);
        const hostInfo = {
          asset_id: d.asset_id,
          hostname: a?.hostname || a?.ecs_service || a?.lambda_function || d.asset_id,
          ec2_instance_id: a?.ec2_instance_id || "",
          iis_site: a?.iis_site || "",
          aws_account_id: a?.aws_account_id || "",
          aws_region: a?.aws_region || "",
          deployed_build_id: d.build_id,
          deployed_version: d.deployed_version,
        };
        if (!prodHosts.some((h) => h.asset_id === hostInfo.asset_id && h.deployed_build_id === hostInfo.deployed_build_id)) {
          prodHosts.push(hostInfo);
        }
      }

      (entry.findings as Record<string, unknown>[]).push({ ...f, ...risk });
      if (f.status === "OPEN" || f.status === "IN_PROGRESS") {
        remediationPlan.push({
          ...buildRemediationStep(f, app),
          risk_score: risk.risk_score,
          priority: risk.priority,
        });
      }
    }

    remediationPlan.sort((a, b) => Number(b.risk_score) - Number(a.risk_score));
    const rankedApps = Array.from(impactedApps.values()).sort(
      (a, b) => Number(b.max_risk_score) - Number(a.max_risk_score),
    );

    return {
      query: ident,
      matched_finding_count: matchedFindings.length,
      impacted_application_count: rankedApps.length,
      impacted_applications: rankedApps,
      sbom_matches: sbomHits,
      remediation_plan: remediationPlan,
    };
  }

  public getPrioritizedRiskQueue(
    environment?: string | null,
    status = "OPEN",
  ): Record<string, unknown>[] {
    const appsById = new Map(this.db.listApplications().map((a) => [a.app_id, a]));
    const assetsById = new Map(this.db.listInfraAssets().map((a) => [a.asset_id, a]));
    const activeDeps = this.db.listDeployments(undefined, true);

    let findings = this.db.listFindings();
    const stUpper = (status || "ALL").toUpperCase();
    if (stUpper === "OPEN") {
      // Refined: include both OPEN and IN_PROGRESS so active open counts match KPIs
      findings = findings.filter((f) => f.status === "OPEN" || f.status === "IN_PROGRESS");
    } else if (stUpper !== "ALL") {
      findings = findings.filter((f) => f.status.toUpperCase() === stUpper);
    }

    if (environment) {
      const envLow = environment.toLowerCase();
      findings = findings.filter((f) => !f.environment || f.environment.toLowerCase() === envLow);
    }

    const ranked = findings.map((f) => {
      const app = appsById.get(f.app_id) || null;
      const asset = assetsById.get(f.asset_id || "");
      const prodDeps = activeDeps.filter((d) => d.app_id === f.app_id && d.environment === "prod");
      const presentInProd = this.isFindingPresentInProdBuild(f, prodDeps);

      const risk = scoreFinding({
        finding: f,
        app,
        inProdDeployment: presentInProd,
        internetExposed: Boolean(asset?.internet_exposed),
      });

      return {
        ...f,
        app_name: app?.name || f.app_id,
        criticality: app?.criticality || "",
        technical_owner: app?.technical_owner || "",
        business_owner: app?.business_owner || "",
        support_team: app?.support_team || "",
        present_in_prod_build: presentInProd,
        hostname: asset?.hostname || asset?.ecs_service || asset?.lambda_function || "",
        ...risk,
        recommended_action: buildRemediationStep(f, app).action,
      };
    });

    return ranked.sort((a, b) => b.risk_score - a.risk_score);
  }

  public detectSourceRuntimeDrift(): Record<string, unknown>[] {
    const apps = this.db.listApplications();
    const assetsById = new Map(this.db.listInfraAssets().map((a) => [a.asset_id, a]));
    const activeDeps = this.db.listDeployments(undefined, true);
    const drifts: Record<string, unknown>[] = [];

    for (const app of apps) {
      const latest = this.db.getLatestBuild(app.app_id);
      if (!latest) continue;
      const latestComps = new Map<string, string>();
      for (const c of this.db.getBuildComponents(latest.build_id)) {
        latestComps.set(`${c.ecosystem}::${c.name.toLowerCase()}`, c.version);
      }

      for (const dep of activeDeps.filter((d) => d.app_id === app.app_id)) {
        if (dep.build_id === latest.build_id) continue;
        const deployedComps = new Map<string, string>();
        for (const c of this.db.getBuildComponents(dep.build_id)) {
          deployedComps.set(`${c.ecosystem}::${c.name.toLowerCase()}`, c.version);
        }

        const changedPkgs: Record<string, string>[] = [];
        for (const [key, depVer] of deployedComps.entries()) {
          const gitVer = latestComps.get(key);
          if (gitVer && gitVer !== depVer) {
            const [ecosystem, pkg] = key.split("::");
            changedPkgs.push({
              ecosystem,
              package: pkg,
              deployed_version: depVer,
              latest_git_version: gitVer,
            });
          }
        }

        const asset = assetsById.get(dep.asset_id);
        drifts.push({
          app_id: app.app_id,
          app_name: app.name,
          environment: dep.environment,
          hostname: asset?.hostname || asset?.ecs_service || asset?.lambda_function || dep.asset_id,
          deployed_build_id: dep.build_id,
          deployed_version: dep.deployed_version,
          latest_git_build_id: latest.build_id,
          latest_git_version: latest.version,
          package_deltas: changedPkgs,
          technical_owner: app.technical_owner || "",
        });
      }
    }

    return drifts;
  }

  public verifyRemediation(findingId: string): Record<string, unknown> {
    const finding = this.db.getFinding(findingId);
    if (!finding) {
      throw new Error(`Finding not found: ${findingId}`);
    }

    const appId = finding.app_id;
    const app = this.db.getApplication(appId);
    const latestBuild = this.db.getLatestBuild(appId);
    const prodDeps = this.db
      .listDeployments(appId, true)
      .filter((d) => d.environment === "prod");

    const pkg = finding.package_name || "";
    const affVer = finding.affected_version || "";
    const prodBuildsChecked = prodDeps.map((d) => d.build_id);
    const providerResolved = finding.status === "RESOLVED";

    let inLatestGit = false;
    let inProdBuild = false;
    let verified = false;
    let statusLabel = "NOT_REMEDIATED";
    let summary = "";

    if (!pkg) {
      // Refined: Non-package findings (CLOUD, SAST, IAC, SECRET, RUNTIME) cannot be verified by SBOM component absence
      inProdBuild = !providerResolved && prodDeps.length > 0;
      if (providerResolved) {
        verified = true;
        statusLabel = "VERIFIED_REMEDIATED";
        summary = `Confirmed RESOLVED by ${finding.provider} for ${finding.category} finding on ${app?.name || appId}.`;
      } else {
        verified = false;
        statusLabel = "NOT_REMEDIATED";
        summary = `Non-SBOM ${finding.category} finding remains active in ${finding.provider} (status: \`${finding.status}\`); apply ${finding.remediation_type} and await scanner re-verification.`;
      }
    } else {
      const pkgLow = pkg.toLowerCase();
      if (latestBuild) {
        inLatestGit = this.db
          .getBuildComponents(latestBuild.build_id)
          .some((c) => c.name.toLowerCase() === pkgLow && (!affVer || c.version === affVer));
      }

      for (const d of prodDeps) {
        if (
          this.db
            .getBuildComponents(d.build_id)
            .some((c) => c.name.toLowerCase() === pkgLow && (!affVer || c.version === affVer))
        ) {
          inProdBuild = true;
        }
      }

      if (providerResolved && !inProdBuild && !inLatestGit) {
        verified = true;
        statusLabel = "VERIFIED_REMEDIATED";
        summary = `Confirmed fixed in Git, removed from production builds (${prodBuildsChecked.join(", ") || "N/A"}), and marked RESOLVED by ${finding.provider}.`;
      } else if (!inLatestGit && inProdBuild) {
        verified = false;
        statusLabel = "FIXED_IN_GIT_PENDING_PROD_DEPLOY";
        summary = `Fixed in latest Git build (${latestBuild ? latestBuild.build_id : "N/A"}), but vulnerable version \`${pkg}@${affVer}\` is still running in production (${prodBuildsChecked.join(", ")}).`;
      } else if (!inProdBuild && !providerResolved) {
        verified = false;
        statusLabel = "DEPLOYED_AWAITING_SCANNER_RECHECK";
        summary = `Vulnerable component is no longer in production build, but ${finding.provider} still reports status \`${finding.status}\`.`;
      } else {
        verified = false;
        statusLabel = "NOT_REMEDIATED";
        summary = `Vulnerability remains active (provider status: \`${finding.status}\`, present in prod build: ${inProdBuild}).`;
      }
    }

    const details: Record<string, unknown> = {
      finding_id: findingId,
      app_id: appId,
      app_name: app?.name || appId,
      provider: finding.provider,
      provider_status: finding.status,
      package_name: pkg,
      affected_version: affVer,
      fixed_version: finding.fixed_version || "",
      present_in_latest_git: inLatestGit,
      present_in_prod_build: inProdBuild,
      prod_builds_checked: prodBuildsChecked,
      verified,
      status_label: statusLabel,
      summary,
    };

    this.db.recordVerificationRun({
      run_id: `ver-${crypto.randomBytes(5).toString("hex")}`,
      finding_id: findingId,
      app_id: appId,
      verified,
      status_label: statusLabel,
      details,
    });

    return details;
  }
}
