/** Agentic AppSec tool registry (8 grounded tools) and streaming multi-turn chat orchestration. */

import crypto from "node:crypto";
import { loadSettingsFromEnv, type Settings } from "../config.ts";
import type { IntelligenceDB } from "../db.ts";
import { NotificationDispatcher } from "../workflows/notifications.ts";
import { SecurityIntelligenceAgent } from "./agent.ts";
import { CorrelationEngine } from "./correlation.ts";

export interface ToolSpec {
  name: string;
  description: string;
  handler: (params: Record<string, unknown>) => Promise<string> | string;
}

export class AppSecToolRegistry {
  private db: IntelligenceDB;
  private engine: CorrelationEngine;
  private dispatcher: NotificationDispatcher;

  constructor(db: IntelligenceDB, settings?: Settings) {
    this.db = db;
    this.engine = new CorrelationEngine(db);
    this.dispatcher = new NotificationDispatcher(db, settings);
  }

  public toolSpecs(): ToolSpec[] {
    return [
      {
        name: "get_inventory_summary",
        description:
          "Get high-level KPIs: application count, production assets, open/critical findings, drift alerts, and resolved count.",
        handler: () => JSON.stringify(this.engine.getDashboardSummary(), null, 2),
      },
      {
        name: "search_component_or_runtime",
        description:
          "Search Git SBOMs and installed server runtimes for a framework (.NET Framework 4.7.2, .NET 8), library (Newtonsoft.Json, lodash), or Docker image.",
        handler: (params) =>
          JSON.stringify(
            this.engine.findComponentOrRuntime(
              String(params.query_term || ""),
              params.environment ? String(params.environment) : null,
            ),
            null,
            2,
          ),
      },
      {
        name: "analyze_cve_or_advisory",
        description:
          "Run full end-to-end impact analysis for a CVE or vulnerable package across apps, deployed prod builds, AWS/IIS hosts, risk scores, and owners.",
        handler: (params) =>
          JSON.stringify(this.engine.analyzeCveOrAdvisory(String(params.identifier || "")), null, 2),
      },
      {
        name: "get_prioritized_risk_queue",
        description:
          "Retrieve security findings from Wiz and ArmorCode ranked by 0-100 composite risk score with remediation recommendations.",
        handler: (params) =>
          JSON.stringify(
            this.engine
              .getPrioritizedRiskQueue(
                params.environment ? String(params.environment) : null,
                String(params.status || "OPEN"),
              )
              .slice(0, 15),
            null,
            2,
          ),
      },
      {
        name: "detect_source_runtime_drift",
        description:
          "Detect drift between latest Git build SBOMs and builds actively deployed in production.",
        handler: () => JSON.stringify(this.engine.detectSourceRuntimeDrift(), null, 2),
      },
      {
        name: "get_application_details",
        description:
          "Retrieve full details for an application: ownership, builds, SBOM components, AWS/IIS assets, non-secret configs, external integrations, and findings.",
        handler: (params) => {
          const appId = String(params.app_id || "");
          const app = this.db.getApplication(appId);
          if (!app) return JSON.stringify({ error: `Application '${appId}' not found.` });
          const builds = this.db.listBuilds(appId);
          const latestComps = builds.length > 0 ? this.db.getBuildComponents(builds[0].build_id) : [];
          return JSON.stringify(
            {
              application: app,
              builds,
              latest_components: latestComps,
              infra_assets: this.db.listInfraAssets(appId),
              deployments: this.db.listDeployments(appId),
              configurations: this.db.listConfigurations(appId),
              external_integrations: this.db.listIntegrations(appId),
              findings: this.db.listFindings({ appId }),
            },
            null,
            2,
          );
        },
      },
      {
        name: "verify_remediation_status",
        description:
          "Run closed-loop post-remediation verification checking Git SBOM, active prod build SBOM, and Wiz/ArmorCode status.",
        handler: (params) => {
          try {
            return JSON.stringify(
              this.engine.verifyRemediation(String(params.finding_id || "")),
              null,
              2,
            );
          } catch (err) {
            return JSON.stringify({ error: err instanceof Error ? err.message : String(err) });
          }
        },
      },
      {
        name: "route_remediation_alert",
        description:
          "Build or dispatch an ownership-routed Jira ticket or Microsoft Teams Adaptive Card for a specific finding.",
        handler: async (params) => {
          try {
            const target = String(params.target || "").toLowerCase();
            const findingId = String(params.finding_id || "");
            const dryRun = params.dry_run === undefined ? true : Boolean(params.dry_run);
            if (target === "jira") {
              return JSON.stringify(await this.dispatcher.dispatchJira(findingId, dryRun), null, 2);
            }
            if (target === "teams") {
              return JSON.stringify(
                await this.dispatcher.dispatchTeams(findingId, dryRun),
                null,
                2,
              );
            }
            return JSON.stringify({ error: "target must be 'jira' or 'teams'" });
          } catch (err) {
            return JSON.stringify({ error: err instanceof Error ? err.message : String(err) });
          }
        },
      },
    ];
  }
}

export interface StreamEvent {
  event: "meta" | "tool_call" | "delta" | "done" | "notice";
  data: unknown;
}

export class CopilotSecurityAgent {
  private settings: Settings;
  private toolsRegistry: AppSecToolRegistry;
  private fallbackAgent: SecurityIntelligenceAgent;
  private sessions = new Map<string, Array<{ role: string; content: string }>>();

  constructor(db: IntelligenceDB, settings?: Settings) {
    this.settings = settings || loadSettingsFromEnv();
    this.toolsRegistry = new AppSecToolRegistry(db, this.settings);
    this.fallbackAgent = new SecurityIntelligenceAgent(db, this.settings);
  }

  public getStatus(): Record<string, unknown> {
    return {
      sdk_installed: false,
      configured_backend: this.settings.agentBackend,
      active_mode: "deterministic",
      copilot_model: this.settings.copilotModel,
      has_github_token: Boolean(this.settings.copilotGithubToken),
      registered_tools: this.toolsRegistry.toolSpecs().map((t) => t.name),
    };
  }

  public async chat(params: {
    question: string;
    sessionId?: string | null;
    environment?: string | null;
    backend?: string | null;
  }): Promise<Record<string, unknown>> {
    const sid = params.sessionId || `sess-${crypto.randomBytes(5).toString("hex")}`;
    const history = this.sessions.get(sid) || [];
    history.push({ role: "user", content: params.question });
    this.sessions.set(sid, history);

    const fb = await this.fallbackAgent.ask(params.question, params.environment);
    const chosenBackend = (params.backend || this.settings.agentBackend || "auto").toLowerCase();
    const mode =
      chosenBackend === "copilot"
        ? "deterministic-fallback (copilot SDK unavailable in runtime)"
        : fb.mode;

    history.push({ role: "assistant", content: fb.answer_markdown });
    return {
      ...fb,
      session_id: sid,
      mode,
      tool_calls: fb.tool_calls || [],
    };
  }

  public async *streamChat(params: {
    question: string;
    sessionId?: string | null;
    environment?: string | null;
    backend?: string | null;
  }): AsyncGenerator<StreamEvent> {
    const sid = params.sessionId || `sess-${crypto.randomBytes(5).toString("hex")}`;
    const chosenBackend = (params.backend || this.settings.agentBackend || "auto").toLowerCase();

    if (chosenBackend === "copilot") {
      yield {
        event: "notice",
        data: "Copilot SDK runtime unavailable in container; using deterministic grounded engine.",
      };
    }

    const fb = await this.fallbackAgent.ask(params.question, params.environment);
    const history = this.sessions.get(sid) || [];
    history.push({ role: "user", content: params.question });
    history.push({ role: "assistant", content: fb.answer_markdown });
    this.sessions.set(sid, history);

    yield {
      event: "meta",
      data: {
        session_id: sid,
        mode: fb.mode,
        intent: fb.intent,
      },
    };

    for (const tc of fb.tool_calls || []) {
      yield { event: "tool_call", data: tc };
    }

    const text = fb.answer_markdown;
    const chunkSize = 64;
    for (let idx = 0; idx < text.length; idx += chunkSize) {
      yield { event: "delta", data: text.slice(idx, idx + chunkSize) };
      await new Promise((resolve) => setTimeout(resolve, 6));
    }

    yield {
      event: "done",
      data: {
        session_id: sid,
        mode: fb.mode,
        intent: fb.intent,
        summary: fb.summary,
        answer_markdown: text,
        tool_calls: fb.tool_calls || [],
        evidence: fb.evidence,
        remediation_plan: fb.remediation_plan,
      },
    };
  }
}
