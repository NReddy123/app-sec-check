/** Ownership-based routing for Jira tickets and Microsoft Teams Adaptive Cards. */

import crypto from "node:crypto";
import { loadSettingsFromEnv, type Settings } from "../config.ts";
import type { IntelligenceDB } from "../db.ts";
import { CorrelationEngine } from "../engine/correlation.ts";
import { buildRemediationStep, scoreFinding } from "../engine/riskScorer.ts";

export class NotificationDispatcher {
  private db: IntelligenceDB;
  private engine: CorrelationEngine;
  private settings: Settings;

  constructor(db: IntelligenceDB, settings?: Settings) {
    this.db = db;
    this.engine = new CorrelationEngine(db);
    this.settings = settings || loadSettingsFromEnv();
  }

  private getCorrelatedContext(findingId: string) {
    const finding = this.db.getFinding(findingId);
    if (!finding) {
      throw new Error(`Finding not found: ${findingId}`);
    }
    const app = this.db.getApplication(finding.app_id);
    const prodDeps = this.db
      .listDeployments(finding.app_id, true)
      .filter((d) => d.environment === "prod");
    const asset = this.db
      .listInfraAssets(finding.app_id)
      .find((a) => a.asset_id === finding.asset_id);

    // Refined: match CorrelationEngine prod-presence + internet-exposure scoring
    const presentInProd = this.engine.isFindingPresentInProdBuild(finding, prodDeps);
    const risk = scoreFinding({
      finding,
      app,
      inProdDeployment: presentInProd,
      internetExposed: Boolean(asset?.internet_exposed),
    });
    const rem = buildRemediationStep(finding, app);
    return { finding, app, risk, rem };
  }

  public buildJiraPayload(findingId: string): Record<string, unknown> {
    const { finding, app, risk, rem } = this.getCorrelatedContext(findingId);

    const summary = `[${finding.severity}][${finding.cve_id || finding.finding_id}] ${app?.name || finding.app_id}: ${finding.title}`;
    const description = [
      `Application: ${app?.name || finding.app_id} (${app?.criticality || "Unknown"})`,
      `Technical Owner: ${app?.technical_owner || "Unassigned"}`,
      `Support Team: ${app?.support_team || "Unassigned"}`,
      `Provider: ${finding.provider} (${finding.provider_finding_id})`,
      `Composite Risk Score: ${risk.risk_score}/100 (${risk.priority})`,
      `Remediation Type: ${rem.remediation_type}`,
      `Recommended Action: ${rem.action}`,
    ].join("\n");

    return {
      fields: {
        project: { key: app?.jira_project || "SEC" },
        issuetype: { name: "Bug" },
        summary,
        description,
        priority: {
          name: risk.risk_score >= 85 ? "Highest" : risk.risk_score >= 68 ? "High" : "Medium",
        },
        labels: ["appsec-intel", finding.provider, rem.remediation_type.toLowerCase()],
      },
    };
  }

  public buildTeamsCard(findingId: string): Record<string, unknown> {
    const { finding, app, risk, rem } = this.getCorrelatedContext(findingId);

    return {
      type: "message",
      attachments: [
        {
          contentType: "application/vnd.microsoft.card.adaptive",
          content: {
            $schema: "http://adaptivecards.io/schemas/adaptive-card.json",
            type: "AdaptiveCard",
            version: "1.4",
            body: [
              {
                type: "TextBlock",
                size: "Medium",
                weight: "Bolder",
                text: `AppSec Alert: ${finding.cve_id || finding.finding_id} (${finding.severity})`,
                color:
                  finding.severity === "CRITICAL" || finding.severity === "HIGH"
                    ? "Attention"
                    : "Warning",
              },
              {
                type: "FactSet",
                facts: [
                  {
                    title: "Application",
                    value: `${app?.name || finding.app_id} (${app?.criticality || ""})`,
                  },
                  {
                    title: "Risk Score",
                    value: `${risk.risk_score}/100 (${risk.priority})`,
                  },
                  {
                    title: "Owner / Team",
                    value: `${app?.technical_owner || "Unassigned"} / ${app?.support_team || ""}`,
                  },
                  {
                    title: "Teams Channel",
                    value: app?.teams_channel || "#appsec-alerts",
                  },
                  {
                    title: "Remediation",
                    value: `[${rem.remediation_type}] ${rem.action}`,
                  },
                ],
              },
            ],
          },
        },
      ],
    };
  }

  public async dispatchJira(findingId: string, dryRun = true): Promise<Record<string, unknown>> {
    const finding = this.db.getFinding(findingId);
    if (!finding) {
      throw new Error(`Finding not found: ${findingId}`);
    }
    const payload = this.buildJiraPayload(findingId);
    const actionId = `act-${crypto.randomBytes(5).toString("hex")}`;
    const fields = payload.fields as { project: { key: string } };
    const projectKey = fields.project.key;

    let issueKey: string;
    let status: string;

    if (!dryRun && this.settings.jiraBaseUrl && this.settings.jiraApiToken) {
      const auth = Buffer.from(
        `${this.settings.jiraUserEmail}:${this.settings.jiraApiToken}`,
      ).toString("base64");
      const resp = await fetch(`${this.settings.jiraBaseUrl}/rest/api/3/issue`, {
        method: "POST",
        headers: {
          Authorization: `Basic ${auth}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify(payload),
        signal: AbortSignal.timeout(15000),
      });
      if (!resp.ok) {
        throw new Error(`Jira API returned ${resp.status}`);
      }
      const data = (await resp.json()) as { key?: string };
      issueKey = data.key || `${projectKey}-LIVE`;
      status = "CREATED_LIVE";
    } else {
      const num = (crypto.randomInt(1000, 9999));
      issueKey = `${projectKey}-${num}`;
      status = "DRY_RUN_READY";
    }

    this.db.recordRemediationAction({
      action_id: actionId,
      finding_id: findingId,
      app_id: finding.app_id,
      target_system: "jira",
      external_key: issueKey,
      status,
      payload,
    });

    return {
      action_id: actionId,
      target: "jira",
      external_key: issueKey,
      status,
      payload,
    };
  }

  public async dispatchTeams(findingId: string, dryRun = true): Promise<Record<string, unknown>> {
    const finding = this.db.getFinding(findingId);
    if (!finding) {
      throw new Error(`Finding not found: ${findingId}`);
    }
    const card = this.buildTeamsCard(findingId);
    const actionId = `act-${crypto.randomBytes(5).toString("hex")}`;

    let status: string;
    if (!dryRun && this.settings.teamsWebhookUrl) {
      const resp = await fetch(this.settings.teamsWebhookUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(card),
        signal: AbortSignal.timeout(15000),
      });
      if (!resp.ok) {
        throw new Error(`Teams webhook returned ${resp.status}`);
      }
      status = "SENT_LIVE";
    } else {
      status = "DRY_RUN_READY";
    }

    this.db.recordRemediationAction({
      action_id: actionId,
      finding_id: findingId,
      app_id: finding.app_id,
      target_system: "teams",
      external_key: actionId,
      status,
      payload: card,
    });

    return {
      action_id: actionId,
      target: "teams",
      status,
      payload: card,
    };
  }
}
