/** Natural-language Application Security Intelligence Agent (offline deterministic + optional LLM). */

import { loadSettingsFromEnv, type Settings } from "../config.ts";
import type { IntelligenceDB } from "../db.ts";
import type { AgentQueryResponse } from "../models.ts";
import { CorrelationEngine } from "./correlation.ts";

const CVE_PATTERN = /(CVE-\d{4}-\d{4,7})/i;
const DOTNET_PATTERN = /(\.net(?:\s+framework|\s+core)?\s*\d+(?:\.\d+)*)/i;

export class SecurityIntelligenceAgent {
  private db: IntelligenceDB;
  private engine: CorrelationEngine;
  private settings: Settings;

  constructor(db: IntelligenceDB, settings?: Settings) {
    this.db = db;
    this.engine = new CorrelationEngine(db);
    this.settings = settings || loadSettingsFromEnv();
  }

  public async ask(question: string, environment?: string | null): Promise<AgentQueryResponse> {
    const q = question.trim();
    const qLow = q.toLowerCase();
    let envFilter = environment || null;
    if (!envFilter && (qLow.includes("production") || ` ${qLow} `.includes(" prod "))) {
      envFilter = "prod";
    }

    // 1. CVE Impact Analysis
    const cveMatch = q.match(CVE_PATTERN);
    if (cveMatch) {
      const cveId = cveMatch[1].toUpperCase();
      return this.handleCveImpact(q, cveId);
    }

    // 2. Post-remediation verification
    if (
      ["verified", "remediation been deployed", "has the fix", "post-remediation", "verify"].some(
        (k) => qLow.includes(k),
      )
    ) {
      return this.handleVerificationQuery(q);
    }

    // 3. Source-vs-Runtime drift
    if (["drift", "out of sync", "differ", "git vs", "deployed vs"].some((k) => qLow.includes(k))) {
      return this.handleDriftQuery(q);
    }

    // 4. Ownership query
    if (["who owns", "owner", "support team", "contact for"].some((k) => qLow.includes(k))) {
      return this.handleOwnerQuery(q);
    }

    // 5. Runtime / .NET Framework query
    const dotnetMatch = q.match(DOTNET_PATTERN);
    if (dotnetMatch) {
      return this.handleComponentQuery(q, dotnetMatch[1], envFilter);
    }

    // 6. Production servers hosting affected / vulnerable apps
    if (
      ["production server", "which server", "ec2", "iis", "where is", "where are"].some((k) =>
        qLow.includes(k),
      )
    ) {
      return this.handleServerExposureQuery(q, envFilter || "prod");
    }

    // 7. Package / library lookup (match against known components in DB)
    const matchedPkg = this.extractKnownPackage(q);
    if (matchedPkg) {
      return this.handleComponentQuery(q, matchedPkg, envFilter);
    }

    // 8. Risk queue / vulnerable overview fallback
    return this.handleRiskQueueQuery(q, envFilter);
  }

  private extractKnownPackage(question: string): string | null {
    const qLow = question.toLowerCase();
    const names = this.db.listDistinctComponentNames();
    for (const name of names) {
      if (name.length >= 3 && qLow.includes(name.toLowerCase())) {
        return name;
      }
    }
    return null;
  }

  private async maybeSynthesizeLlm(
    question: string,
    structuredData: Record<string, unknown>,
    fallbackMd: string,
  ): Promise<{ text: string; mode: string }> {
    if (this.settings.llmProvider === "openai" && this.settings.llmApiKey) {
      try {
        const model = this.settings.llmModel || "gpt-4o-mini";
        const resp = await fetch("https://api.openai.com/v1/chat/completions", {
          method: "POST",
          headers: {
            Authorization: `Bearer ${this.settings.llmApiKey}`,
            "Content-Type": "application/json",
          },
          body: JSON.stringify({
            model,
            temperature: 0.1,
            messages: [
              {
                role: "system",
                content:
                  "You are an Application Security Intelligence Agent. Answer concisely using ONLY the JSON facts provided. Never invent versions, hosts, or owners.",
              },
              {
                role: "user",
                content: `Question: ${question}\n\nFacts:\n${JSON.stringify(structuredData)}`,
              },
            ],
          }),
          signal: AbortSignal.timeout(15000),
        });
        if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
        const json = (await resp.json()) as {
          choices?: Array<{ message?: { content?: string } }>;
        };
        const text = json.choices?.[0]?.message?.content;
        if (text) {
          return { text, mode: `llm:${this.settings.llmProvider}` };
        }
      } catch {
        return { text: fallbackMd, mode: "deterministic-fallback" };
      }
    }
    return { text: fallbackMd, mode: "deterministic" };
  }

  private async handleCveImpact(question: string, cveId: string): Promise<AgentQueryResponse> {
    const impact = this.engine.analyzeCveOrAdvisory(cveId);
    const apps = (impact.impacted_applications as Record<string, unknown>[]) || [];
    const remPlan = (impact.remediation_plan as Record<string, unknown>[]) || [];
    const toolCalls = [{ tool: "analyze_cve_or_advisory", arguments: { identifier: cveId } }];

    if (apps.length === 0) {
      const md = `No applications or findings currently match **${cveId}** in the central inventory.`;
      return {
        question,
        intent: "cve_impact_analysis",
        summary: md,
        answer_markdown: md,
        evidence: [],
        remediation_plan: [],
        affected_owners: [],
        mode: "deterministic",
        tool_calls: toolCalls,
      };
    }

    const lines: string[] = [
      `### Impact Assessment: ${cveId}`,
      `- **Impacted Applications:** ${apps.length} | **Matched Findings:** ${impact.matched_finding_count}`,
      "",
    ];
    const owners: Record<string, unknown>[] = [];

    for (const a of apps) {
      const prodHosts = (a.prod_hosts as Record<string, unknown>[]) || [];
      const hosts =
        prodHosts
          .map((h) => `\`${h.hostname}\` (${h.ec2_instance_id || h.asset_id})`)
          .join(", ") || "No active prod hosts";
      const deployedFlag = a.present_in_prod_build
        ? "YES — confirmed in active prod build"
        : "NO — not in active prod build";

      lines.push(
        `- **${a.app_name}** (\`${a.criticality}\`) — Risk **${a.max_risk_score}/100** (${a.priority})\n` +
          `  - Deployed in Prod: ${deployedFlag}\n` +
          `  - Prod Hosts: ${hosts}\n` +
          `  - Owners: Tech \`${a.technical_owner}\` | Biz \`${a.business_owner}\` | Team \`${a.support_team}\``,
      );
      owners.push({
        app_id: a.app_id,
        app_name: a.app_name,
        technical_owner: a.technical_owner,
        business_owner: a.business_owner,
        support_team: a.support_team,
        jira_project: a.jira_project,
        teams_channel: a.teams_channel,
      });
    }

    if (remPlan.length > 0) {
      lines.push("\n### Recommended Remediation Plan");
      for (const step of remPlan) {
        lines.push(`- **[${step.remediation_type}]** ${step.action} *(Owner: ${step.owner})*`);
      }
    }

    const fallbackMd = lines.join("\n");
    const { text: answerMd, mode } = await this.maybeSynthesizeLlm(question, impact, fallbackMd);
    const summary = `${cveId} affects ${apps.length} application(s); top risk score is ${apps[0].max_risk_score}/100 (${apps[0].app_name}).`;

    return {
      question,
      intent: "cve_impact_analysis",
      summary,
      answer_markdown: answerMd,
      evidence: apps,
      remediation_plan: remPlan,
      affected_owners: owners,
      mode,
      tool_calls: toolCalls,
    };
  }

  private async handleComponentQuery(
    question: string,
    term: string,
    envFilter: string | null,
  ): Promise<AgentQueryResponse> {
    const matches = this.engine.findComponentOrRuntime(term, envFilter);
    const toolCalls = [
      {
        tool: "search_component_or_runtime",
        arguments: { query_term: term, environment: envFilter },
      },
    ];

    if (matches.length === 0) {
      const md =
        `No applications or infrastructure assets matched **${term}**` +
        (envFilter ? ` in \`${envFilter}\`.` : ".");
      return {
        question,
        intent: "component_usage_lookup",
        summary: md,
        answer_markdown: md,
        evidence: [],
        remediation_plan: [],
        affected_owners: [],
        mode: "deterministic",
        tool_calls: toolCalls,
      };
    }

    const termLow = term.toLowerCase();
    const relatedFindings = this.db
      .listFindings()
      .filter(
        (f) =>
          (f.package_name || "").toLowerCase().includes(termLow) ||
          (f.title || "").toLowerCase().includes(termLow),
      );

    const lines: string[] = [`### Inventory Matches for \`${term}\` (${matches.length} match(es))`];
    const owners: Record<string, unknown>[] = [];
    const seenOwners = new Set<string>();

    for (const m of matches) {
      const deployedHosts = (m.deployed_hosts as Record<string, unknown>[]) || [];
      const hostStr =
        deployedHosts.map((h) => `\`${h.hostname}\` (${h.environment})`).join(", ") ||
        "Not actively deployed";
      const deployedTxt = m.present_in_deployed_build
        ? "Yes (in active deployed build)"
        : "No (Git/SBOM only)";
      lines.push(
        `- **${m.app_name}** (\`${m.criticality}\`) — \`${m.component_name} ${m.component_version}\` ` +
          `[${m.ecosystem}, ${m.dependency_scope}] via \`${m.source_file}\`\n` +
          `  - Active Deployment: ${deployedTxt} | Hosts: ${hostStr}\n` +
          `  - Technical Owner: \`${m.technical_owner}\``,
      );
      const appId = String(m.app_id);
      if (!seenOwners.has(appId)) {
        seenOwners.add(appId);
        owners.push({
          app_id: appId,
          app_name: m.app_name,
          technical_owner: m.technical_owner,
          business_owner: m.business_owner,
        });
      }
    }

    if (relatedFindings.length > 0) {
      lines.push(`\n### Correlated Security Findings (${relatedFindings.length})`);
      for (const f of relatedFindings) {
        lines.push(
          `- **${f.severity}** \`${f.cve_id || f.finding_id}\` (${f.provider}, ${f.status}): ${f.title}`,
        );
      }
    }

    const fallbackMd = lines.join("\n");
    const { text: answerMd, mode } = await this.maybeSynthesizeLlm(
      question,
      { matches, findings: relatedFindings },
      fallbackMd,
    );
    const uniqueApps = Array.from(new Set(matches.map((m) => String(m.app_name)))).sort();
    const summary = `Found \`${term}\` in ${uniqueApps.length} application(s): ${uniqueApps.join(", ")}.`;

    return {
      question,
      intent: "component_usage_lookup",
      summary,
      answer_markdown: answerMd,
      evidence: matches,
      remediation_plan: [],
      affected_owners: owners,
      mode,
      tool_calls: toolCalls,
    };
  }

  private async handleServerExposureQuery(
    question: string,
    envFilter: string,
  ): Promise<AgentQueryResponse> {
    const queue = this.engine.getPrioritizedRiskQueue(envFilter, "OPEN");
    const assets = this.db.listInfraAssets(undefined, envFilter);
    const activeDeps = this.db.listDeployments(undefined, true);
    const affectedAppIds = new Set(queue.map((q) => String(q.app_id)));
    const toolCalls = [
      {
        tool: "get_prioritized_risk_queue",
        arguments: { environment: envFilter, status: "OPEN" },
      },
    ];

    const exposedHosts: Record<string, unknown>[] = [];
    for (const asset of assets) {
      if (affectedAppIds.has(asset.app_id)) {
        const dep = activeDeps.find((d) => d.asset_id === asset.asset_id);
        const appFindings = queue.filter((f) => f.app_id === asset.app_id);
        const topRisk = appFindings.reduce(
          (mx, f) => Math.max(mx, Number(f.risk_score || 0)),
          0,
        );
        exposedHosts.push({
          app_id: asset.app_id,
          app_name: appFindings[0]?.app_name || asset.app_id,
          environment: asset.environment,
          hostname: asset.hostname || asset.ecs_service || asset.lambda_function,
          asset_type: asset.asset_type,
          ec2_instance_id: asset.ec2_instance_id || "",
          iis_site: asset.iis_site || "",
          os_version: asset.os_version || "",
          aws_account_id: asset.aws_account_id || "",
          aws_region: asset.aws_region || "",
          deployed_version: dep?.deployed_version || "unknown",
          open_finding_count: appFindings.length,
          top_risk_score: topRisk,
        });
      }
    }

    exposedHosts.sort((a, b) => Number(b.top_risk_score) - Number(a.top_risk_score));
    const lines: string[] = [
      `### Affected ${envFilter.toUpperCase()} Infrastructure (${exposedHosts.length} host(s)/service(s))`,
    ];
    for (const h of exposedHosts) {
      lines.push(
        `- **${h.hostname}** (\`${h.asset_type}\`, \`${h.ec2_instance_id || "managed"}\`) hosting **${h.app_name}** v\`${h.deployed_version}\`\n` +
          `  - AWS \`${h.aws_account_id}\` / \`${h.aws_region}\` | IIS: \`${h.iis_site || "N/A"}\` | OS: \`${h.os_version || "managed"}\`\n` +
          `  - Open Findings: **${h.open_finding_count}** (Top Risk: **${h.top_risk_score}/100**)`,
      );
    }

    const fallbackMd =
      exposedHosts.length > 0 ? lines.join("\n") : `No affected hosts found in \`${envFilter}\`.`;
    const { text: answerMd, mode } = await this.maybeSynthesizeLlm(
      question,
      { hosts: exposedHosts },
      fallbackMd,
    );

    return {
      question,
      intent: "infrastructure_exposure",
      summary: `${exposedHosts.length} ${envFilter} host(s)/service(s) currently host applications with open findings.`,
      answer_markdown: answerMd,
      evidence: exposedHosts,
      remediation_plan: [],
      affected_owners: [],
      mode,
      tool_calls: toolCalls,
    };
  }

  private async handleOwnerQuery(question: string): Promise<AgentQueryResponse> {
    const qLow = question.toLowerCase();
    const apps = this.db.listApplications();
    let matched = apps.filter(
      (a) => qLow.includes(a.name.toLowerCase()) || qLow.includes(a.app_id.toLowerCase()),
    );
    if (matched.length === 0) {
      const openApps = new Set(
        this.db
          .listFindings()
          .filter((f) => f.status === "OPEN" || f.status === "IN_PROGRESS")
          .map((f) => f.app_id),
      );
      matched = apps.filter((a) => openApps.has(a.app_id));
      if (matched.length === 0) matched = apps;
    }

    const lines = ["### Application Ownership & Routing"];
    for (const a of matched) {
      lines.push(
        `- **${a.name}** (\`${a.criticality}\`)\n` +
          `  - Technical Owner: \`${a.technical_owner}\` | Business Owner: \`${a.business_owner}\`\n` +
          `  - Support Team: \`${a.support_team}\` | Jira: \`${a.jira_project}\` | Teams: \`${a.teams_channel}\``,
      );
    }

    const fallbackMd = lines.join("\n");
    const { text: answerMd, mode } = await this.maybeSynthesizeLlm(
      question,
      { applications: matched },
      fallbackMd,
    );

    const matchedRecords = matched.map((a) => ({ ...a }));
    return {
      question,
      intent: "ownership_lookup",
      summary: `Retrieved ownership and routing metadata for ${matched.length} application(s).`,
      answer_markdown: answerMd,
      evidence: matchedRecords,
      remediation_plan: [],
      affected_owners: matchedRecords,
      mode,
      tool_calls: [{ tool: "get_application_details", arguments: { count: matched.length } }],
    };
  }

  private async handleDriftQuery(question: string): Promise<AgentQueryResponse> {
    const drifts = this.engine.detectSourceRuntimeDrift();
    const toolCalls = [{ tool: "detect_source_runtime_drift", arguments: {} }];

    if (drifts.length === 0) {
      const md =
        "All actively deployed builds match their latest scanned Git builds — no source-to-runtime drift detected.";
      return {
        question,
        intent: "drift_detection",
        summary: md,
        answer_markdown: md,
        evidence: [],
        remediation_plan: [],
        affected_owners: [],
        mode: "deterministic",
        tool_calls: toolCalls,
      };
    }

    const lines = [`### Source-to-Runtime Drift Report (${drifts.length} drifted deployment(s))`];
    for (const d of drifts) {
      const pkgDeltas = (d.package_deltas as Record<string, string>[]) || [];
      const deltas =
        pkgDeltas
          .map((p) => `\`${p.package}\`: prod \`${p.deployed_version}\` vs git \`${p.latest_git_version}\``)
          .join(", ") || "Build version differs";
      lines.push(
        `- **${d.app_name}** on \`${d.hostname}\` (\`${d.environment}\`)\n` +
          `  - Deployed: \`${d.deployed_build_id}\` (v${d.deployed_version}) vs Latest Git: \`${d.latest_git_build_id}\` (v${d.latest_git_version})\n` +
          `  - Package Deltas: ${deltas}`,
      );
    }

    const fallbackMd = lines.join("\n");
    const { text: answerMd, mode } = await this.maybeSynthesizeLlm(
      question,
      { drifts },
      fallbackMd,
    );

    return {
      question,
      intent: "drift_detection",
      summary: `Detected ${drifts.length} deployment(s) running older builds than latest Git.`,
      answer_markdown: answerMd,
      evidence: drifts,
      remediation_plan: [],
      affected_owners: [],
      mode,
      tool_calls: toolCalls,
    };
  }

  private async handleVerificationQuery(question: string): Promise<AgentQueryResponse> {
    const findings = this.db.listFindings();
    const results = findings.map((f) => this.engine.verifyRemediation(f.finding_id));
    const lines = ["### Post-Remediation Verification Status"];
    for (const r of results) {
      const badge = r.verified ? "VERIFIED" : String(r.status_label);
      lines.push(`- **${r.finding_id}** (${r.app_name}) -> \`${badge}\`: ${r.summary}`);
    }
    const verifiedCnt = results.filter((r) => Boolean(r.verified)).length;
    const pendingCnt = results.length - verifiedCnt;
    const fallbackMd = lines.join("\n");
    const { text: answerMd, mode } = await this.maybeSynthesizeLlm(
      question,
      { verifications: results },
      fallbackMd,
    );

    return {
      question,
      intent: "remediation_verification",
      summary: `${verifiedCnt} finding(s) verified remediated; ${pendingCnt} require deployment, patching, or scanner re-check.`,
      answer_markdown: answerMd,
      evidence: results,
      remediation_plan: [],
      affected_owners: [],
      mode,
      tool_calls: [{ tool: "verify_remediation_status", arguments: { checked: results.length } }],
    };
  }

  private async handleRiskQueueQuery(
    question: string,
    envFilter: string | null,
  ): Promise<AgentQueryResponse> {
    const queue = this.engine.getPrioritizedRiskQueue(envFilter, "OPEN");
    const top = queue.slice(0, 10);
    const lines = [`### Prioritized Open Security Risk Queue (${queue.length} finding(s))`];
    const remPlan: Record<string, unknown>[] = [];

    for (const item of top) {
      lines.push(
        `- **Risk ${item.risk_score}/100 (${item.priority})** — **${item.app_name}**: ` +
          `\`${item.cve_id || item.finding_id}\` (${item.severity}, ${item.provider}) — ${item.title}\n` +
          `  - Action [${item.remediation_type}]: ${item.recommended_action}`,
      );
      remPlan.push({
        finding_id: item.finding_id,
        app_name: item.app_name,
        remediation_type: item.remediation_type,
        action: item.recommended_action,
        owner: item.technical_owner,
        risk_score: item.risk_score,
      });
    }

    const fallbackMd = lines.join("\n");
    const { text: answerMd, mode } = await this.maybeSynthesizeLlm(
      question,
      { queue: top },
      fallbackMd,
    );

    return {
      question,
      intent: "prioritized_risk_queue",
      summary: `${queue.length} open finding(s) prioritized across the application inventory.`,
      answer_markdown: answerMd,
      evidence: top,
      remediation_plan: remPlan,
      affected_owners: [],
      mode,
      tool_calls: [
        {
          tool: "get_prioritized_risk_queue",
          arguments: { environment: envFilter, status: "OPEN" },
        },
      ],
    };
  }
}
