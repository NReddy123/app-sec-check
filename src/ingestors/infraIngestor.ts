/** Infrastructure, deployment, configuration, and external integration ingestor. */

import fs from "node:fs";
import type { IntelligenceDB } from "../db.ts";
import {
  utcNowIso,
  type AppConfigRecord,
  type ApplicationRecord,
  type Criticality,
  type DeploymentRecord,
  type ExternalIntegrationRecord,
  type InfraAssetRecord,
} from "../models.ts";

export interface InfraIngestCounts {
  applications: number;
  infra_assets: number;
  deployments: number;
  configurations: number;
  integrations: number;
}

export function ingestInfrastructurePayload(
  db: IntelligenceDB,
  payload: Record<string, unknown>,
): InfraIngestCounts {
  const counts: InfraIngestCounts = {
    applications: 0,
    infra_assets: 0,
    deployments: 0,
    configurations: 0,
    integrations: 0,
  };

  const apps = Array.isArray(payload.applications) ? payload.applications : [];
  for (const raw of apps) {
    const item = raw as Record<string, unknown>;
    const app: ApplicationRecord = {
      app_id: String(item.app_id || ""),
      name: String(item.name || item.app_id || ""),
      repo_url: String(item.repo_url || ""),
      default_branch: String(item.default_branch || "main"),
      business_owner: String(item.business_owner || ""),
      technical_owner: String(item.technical_owner || ""),
      support_team: String(item.support_team || ""),
      jira_project: String(item.jira_project || "SEC"),
      teams_channel: String(item.teams_channel || "#appsec-alerts"),
      criticality: (item.criticality as Criticality) || "Tier-2 High",
      internet_facing: Boolean(item.internet_facing),
      description: String(item.description || ""),
    };
    db.upsertApplication(app);
    counts.applications += 1;
  }

  const assets = Array.isArray(payload.infra_assets) ? payload.infra_assets : [];
  for (const raw of assets) {
    const item = raw as Record<string, unknown>;
    const asset: InfraAssetRecord = {
      asset_id: String(item.asset_id || ""),
      app_id: String(item.app_id || ""),
      environment: String(item.environment || "prod"),
      asset_type: String(item.asset_type || "ec2"),
      aws_account_id: String(item.aws_account_id || ""),
      aws_region: String(item.aws_region || ""),
      ec2_instance_id: String(item.ec2_instance_id || ""),
      hostname: String(item.hostname || ""),
      iis_site: String(item.iis_site || ""),
      iis_app_pool: String(item.iis_app_pool || ""),
      os_version: String(item.os_version || ""),
      installed_runtimes: Array.isArray(item.installed_runtimes)
        ? item.installed_runtimes.map(String)
        : [],
      ecs_cluster: String(item.ecs_cluster || ""),
      ecs_service: String(item.ecs_service || ""),
      lambda_function: String(item.lambda_function || ""),
      internet_exposed: Boolean(item.internet_exposed),
    };
    db.upsertInfraAsset(asset);
    counts.infra_assets += 1;
  }

  const deps = Array.isArray(payload.deployments) ? payload.deployments : [];
  for (const raw of deps) {
    const item = raw as Record<string, unknown>;
    const dep: DeploymentRecord = {
      deployment_id: String(item.deployment_id || ""),
      app_id: String(item.app_id || ""),
      environment: String(item.environment || "prod"),
      asset_id: String(item.asset_id || ""),
      build_id: String(item.build_id || ""),
      deployed_version: String(item.deployed_version || "0.0.0"),
      commit_sha: String(item.commit_sha || ""),
      deployed_at: String(item.deployed_at || utcNowIso()),
      is_active: item.is_active === undefined ? true : Boolean(item.is_active),
    };
    db.recordDeployment(dep);
    counts.deployments += 1;
  }

  const configs = Array.isArray(payload.configurations) ? payload.configurations : [];
  for (const raw of configs) {
    const item = raw as Record<string, unknown>;
    const cfg: AppConfigRecord = {
      config_id: String(item.config_id || ""),
      app_id: String(item.app_id || ""),
      environment: String(item.environment || "prod"),
      config_type: String(item.config_type || "runtime_settings"),
      config_version: String(item.config_version || "1.0"),
      settings: (item.settings as Record<string, unknown>) || {},
    };
    db.upsertConfiguration(cfg);
    counts.configurations += 1;
  }

  const integs = Array.isArray(payload.external_integrations) ? payload.external_integrations : [];
  for (const raw of integs) {
    const item = raw as Record<string, unknown>;
    const integ: ExternalIntegrationRecord = {
      integration_id: String(item.integration_id || ""),
      app_id: String(item.app_id || ""),
      environment: String(item.environment || "prod"),
      integration_type: String(item.integration_type || "api"),
      name: String(item.name || ""),
      endpoint: String(item.endpoint || ""),
      direction: String(item.direction || "outbound"),
      data_classification: String(item.data_classification || "internal"),
    };
    db.upsertIntegration(integ);
    counts.integrations += 1;
  }

  return counts;
}

export function ingestInfrastructureFile(db: IntelligenceDB, filePath: string): InfraIngestCounts {
  const data = JSON.parse(fs.readFileSync(filePath, "utf-8")) as Record<string, unknown>;
  return ingestInfrastructurePayload(db, data);
}
