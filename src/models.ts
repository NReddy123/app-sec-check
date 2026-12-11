/** Canonical data models for the three core inventories and agent outputs. */

export function utcNowIso(): string {
  return new Date().toISOString().replace(/\.\d{3}Z$/, "+00:00");
}

export type Criticality =
  | "Tier-1 Critical"
  | "Tier-2 High"
  | "Tier-3 Medium"
  | "Tier-4 Low";

export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";

export type FindingCategory =
  | "SCA"
  | "SAST"
  | "CLOUD"
  | "CONTAINER"
  | "IAC"
  | "SECRET"
  | "RUNTIME";

export type FindingStatus =
  | "OPEN"
  | "IN_PROGRESS"
  | "RESOLVED"
  | "RISK_ACCEPTED"
  | "FALSE_POSITIVE";

export type RemediationType =
  | "DEPENDENCY_UPGRADE"
  | "CODE_CHANGE"
  | "SERVER_PATCH"
  | "CONFIG_CHANGE"
  | "SECRET_ROTATION";

export interface ApplicationRecord {
  app_id: string;
  name: string;
  repo_url: string;
  default_branch: string;
  business_owner: string;
  technical_owner: string;
  support_team: string;
  jira_project: string;
  teams_channel: string;
  criticality: Criticality;
  internet_facing: boolean;
  description: string;
  updated_at?: string;
}

export interface ComponentRecord {
  name: string;
  version: string;
  ecosystem: string; // nuget, npm, pypi, dotnet-runtime, docker, runtime
  component_type: string; // library, framework, runtime, container, build-tool
  dependency_scope: string; // direct, transitive, build
  purl: string;
  source_file: string;
}

export interface StoredComponentRecord extends ComponentRecord {
  id: number;
  build_id: string;
  app_id: string;
}

export interface BuildRecord {
  build_id: string;
  app_id: string;
  repo_url: string;
  branch: string;
  commit_sha: string;
  version: string;
  scan_date: string;
  sbom_format: string;
  sbom_json: Record<string, unknown>;
  components: ComponentRecord[];
}

export interface BuildSummary {
  build_id: string;
  app_id: string;
  repo_url: string;
  branch: string;
  commit_sha: string;
  version: string;
  scan_date: string;
  sbom_format: string;
}

export interface InfraAssetRecord {
  asset_id: string;
  app_id: string;
  environment: string; // prod, staging, uat, dev
  asset_type: string; // ec2, ecs_service, lambda, rds
  aws_account_id: string;
  aws_region: string;
  ec2_instance_id: string;
  hostname: string;
  iis_site: string;
  iis_app_pool: string;
  os_version: string;
  installed_runtimes: string[];
  ecs_cluster: string;
  ecs_service: string;
  lambda_function: string;
  internet_exposed: boolean;
}

export interface DeploymentRecord {
  deployment_id: string;
  app_id: string;
  environment: string;
  asset_id: string;
  build_id: string;
  deployed_version: string;
  commit_sha: string;
  deployed_at: string;
  is_active: boolean;
}

export interface AppConfigRecord {
  config_id: string;
  app_id: string;
  environment: string;
  config_type: string; // iis, security_headers, tls, runtime_settings
  config_version: string;
  settings: Record<string, unknown>;
}

export interface ExternalIntegrationRecord {
  integration_id: string;
  app_id: string;
  environment: string;
  integration_type: string; // database, api, sftp_mft, queue, third_party
  name: string;
  endpoint: string;
  direction: string; // inbound, outbound, bidirectional
  data_classification: string;
}

export interface SecurityFindingRecord {
  finding_id: string;
  provider: string; // wiz, armorcode, trivy, etc.
  provider_finding_id: string;
  app_id: string;
  asset_id: string;
  environment: string;
  cve_id: string;
  cwe_id: string;
  title: string;
  description: string;
  category: FindingCategory;
  severity: Severity;
  cvss_score: number;
  exploit_available: boolean;
  cisa_kev: boolean;
  package_name: string;
  affected_version: string;
  fixed_version: string;
  status: FindingStatus;
  remediation_type: RemediationType;
  remediation_guidance: string;
  exception_reason: string;
  exception_expires_at: string;
  first_seen: string;
  last_seen: string;
  resolved_at: string;
}

export interface RemediationActionRecord {
  action_id: string;
  finding_id: string;
  app_id: string;
  target_system: string;
  external_key: string;
  status: string;
  payload: Record<string, unknown>;
  created_at: string;
}

export interface VerificationRunRecord {
  run_id: string;
  finding_id: string;
  app_id: string;
  verified: boolean;
  status_label: string;
  details: Record<string, unknown>;
  checked_at: string;
}

export interface AgentQueryResponse {
  question: string;
  intent: string;
  summary: string;
  answer_markdown: string;
  evidence: Record<string, unknown>[];
  remediation_plan: Record<string, unknown>[];
  affected_owners: Record<string, unknown>[];
  mode: string;
  tool_calls?: Array<{ tool: string; arguments: Record<string, unknown>; output_preview?: string }>;
}
