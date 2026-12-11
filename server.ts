/** Express REST API, SSE Streaming, and Web Console server for Application Security Intelligence Agent. */

import fs from "node:fs";
import path from "node:path";
import express, { type Request, type Response } from "express";
import { loadSettingsFromEnv } from "./src/config.ts";
import { IntelligenceDB } from "./src/db.ts";
import { seedDemoData } from "./src/demoLoader.ts";
import { SecurityIntelligenceAgent } from "./src/engine/agent.ts";
import { CopilotSecurityAgent } from "./src/engine/copilotAgent.ts";
import { CorrelationEngine } from "./src/engine/correlation.ts";
import { ingestInfrastructurePayload } from "./src/ingestors/infraIngestor.ts";
import { ingestSecurityFindings } from "./src/ingestors/securityProviders.ts";
import { OPENAPI_SPEC, renderDocsHtml } from "./src/openapi.ts";
import { parseSbomJson } from "./src/scanners/sbom.ts";
import { NotificationDispatcher } from "./src/workflows/notifications.ts";

export function createApp() {
  const settings = loadSettingsFromEnv();
  const db = new IntelligenceDB();
  const engine = new CorrelationEngine(db);
  const agent = new SecurityIntelligenceAgent(db, settings);
  const cpAgent = new CopilotSecurityAgent(db, settings);
  const dispatcher = new NotificationDispatcher(db, settings);

  // Auto-seed realistic enterprise sample data on boot so the dashboard is immediately populated
  try {
    seedDemoData(db);
  } catch (err) {
    console.warn("[appsec-intel] Failed to auto-seed sample_data:", err);
  }

  const app = express();
  app.use(express.json({ limit: "10mb" }));

  const webIndexPath = path.resolve(import.meta.dirname, "web", "index.html");

  app.get("/", (_req: Request, res: Response) => {
    if (!fs.existsSync(webIndexPath)) {
      res.type("html").send("<h1>AppSec Intelligence Agent API</h1><p>Visit <a href='/docs'>/docs</a></p>");
      return;
    }
    res.type("html").send(fs.readFileSync(webIndexPath, "utf-8"));
  });

  app.get("/docs", (_req: Request, res: Response) => {
    res.type("html").send(renderDocsHtml());
  });

  app.get("/openapi.json", (_req: Request, res: Response) => {
    res.json(OPENAPI_SPEC);
  });

  app.get("/api/health", (_req: Request, res: Response) => {
    res.json({ status: "ok", version: "1.1.0" });
  });

  app.get("/api/summary", (_req: Request, res: Response) => {
    res.json(engine.getDashboardSummary());
  });

  app.post("/api/demo/seed", (_req: Request, res: Response) => {
    try {
      res.json(seedDemoData(db));
    } catch (err) {
      res.status(500).json({ detail: err instanceof Error ? err.message : String(err) });
    }
  });

  // --- Inventory 1: Applications, Builds & SBOMs ---
  app.get("/api/applications", (_req: Request, res: Response) => {
    const apps = db.listApplications().map((a) => {
      const latest = db.getLatestBuild(a.app_id);
      const openFindings = db
        .listFindings({ appId: a.app_id })
        .filter((f) => f.status === "OPEN" || f.status === "IN_PROGRESS");
      return {
        ...a,
        latest_build_id: latest ? latest.build_id : "",
        latest_version: latest ? latest.version : "",
        component_count: latest ? db.getBuildComponents(latest.build_id).length : 0,
        open_finding_count: openFindings.length,
      };
    });
    res.json(apps);
  });

  app.get("/api/applications/:app_id", (req: Request, res: Response) => {
    const appId = String(req.params.app_id);
    const appRec = db.getApplication(appId);
    if (!appRec) {
      res.status(404).json({ detail: "Application not found" });
      return;
    }
    const builds = db.listBuilds(appId);
    const latestComps = builds.length > 0 ? db.getBuildComponents(builds[0].build_id) : [];
    res.json({
      application: appRec,
      builds,
      latest_components: latestComps,
      infra_assets: db.listInfraAssets(appId),
      deployments: db.listDeployments(appId),
      configurations: db.listConfigurations(appId),
      external_integrations: db.listIntegrations(appId),
      findings: db.listFindings({ appId }),
    });
  });

  app.get("/api/builds/:build_id/sbom", (req: Request, res: Response) => {
    const buildId = String(req.params.build_id);
    const sbom = db.getBuildSbom(buildId);
    if (!sbom) {
      res.status(404).json({ detail: "Build SBOM not found" });
      return;
    }
    res.json(sbom);
  });

  app.post("/api/ingest/sbom", (req: Request, res: Response) => {
    try {
      const body = req.body as Record<string, unknown>;
      if (!body.app_id || !body.build_id || !body.sbom || typeof body.sbom !== "object") {
        res.status(400).json({ detail: "Required fields: app_id, build_id, sbom" });
        return;
      }
      const build = parseSbomJson({
        sbomData: body.sbom as Record<string, unknown>,
        appId: String(body.app_id),
        buildId: String(body.build_id),
        version: body.version ? String(body.version) : "1.0.0",
        branch: body.branch ? String(body.branch) : "main",
        commitSha: body.commit_sha ? String(body.commit_sha) : "",
        repoUrl: body.repo_url ? String(body.repo_url) : "",
      });
      db.saveBuild(build);
      res.json({
        build_id: build.build_id,
        components_ingested: build.components.length,
        format: build.sbom_format,
      });
    } catch (err) {
      res.status(400).json({ detail: err instanceof Error ? err.message : String(err) });
    }
  });

  // --- Inventory 2: Infrastructure, Deployments & Drift ---
  app.get("/api/infrastructure", (req: Request, res: Response) => {
    const env = typeof req.query.environment === "string" ? req.query.environment : undefined;
    const assets = db.listInfraAssets(undefined, env);
    const deps = new Map(db.listDeployments(undefined, true).map((d) => [d.asset_id, d]));
    const apps = new Map(db.listApplications().map((a) => [a.app_id, a.name]));
    const enriched = assets.map((a) => {
      const dep = deps.get(a.asset_id);
      return {
        ...a,
        app_name: apps.get(a.app_id) || a.app_id,
        deployed_build_id: dep ? dep.build_id : "",
        deployed_version: dep ? dep.deployed_version : "",
        deployed_at: dep ? dep.deployed_at : "",
      };
    });
    res.json(enriched);
  });

  app.post("/api/ingest/infrastructure", (req: Request, res: Response) => {
    try {
      const counts = ingestInfrastructurePayload(db, (req.body || {}) as Record<string, unknown>);
      res.json(counts);
    } catch (err) {
      res.status(400).json({ detail: err instanceof Error ? err.message : String(err) });
    }
  });

  app.get("/api/drift", (_req: Request, res: Response) => {
    res.json(engine.detectSourceRuntimeDrift());
  });

  // --- Inventory 3: Security Findings & Risk Queue ---
  app.get("/api/findings", (req: Request, res: Response) => {
    const status = typeof req.query.status === "string" ? req.query.status : "ALL";
    const environment = typeof req.query.environment === "string" ? req.query.environment : null;
    res.json(engine.getPrioritizedRiskQueue(environment, status));
  });

  app.post("/api/ingest/findings", (req: Request, res: Response) => {
    try {
      const body = req.body as Record<string, unknown>;
      const provider = String(body.provider || "");
      const payload = body.payload as Record<string, unknown> | Record<string, unknown>[];
      if (!provider || !payload) {
        res.status(400).json({ detail: "Required fields: provider, payload" });
        return;
      }
      const count = ingestSecurityFindings(db, provider, payload);
      res.json({ provider, ingested: count });
    } catch (err) {
      res.status(400).json({ detail: err instanceof Error ? err.message : String(err) });
    }
  });

  // --- Intelligence, Impact Analysis, Agent & Workflows ---
  app.get("/api/search/component", (req: Request, res: Response) => {
    const q = typeof req.query.q === "string" ? req.query.q : "";
    const env = typeof req.query.environment === "string" ? req.query.environment : null;
    res.json(engine.findComponentOrRuntime(q, env));
  });

  app.get("/api/impact/:identifier", (req: Request, res: Response) => {
    const identifier = String(req.params.identifier);
    res.json(engine.analyzeCveOrAdvisory(identifier));
  });

  app.get("/api/agent/status", (_req: Request, res: Response) => {
    res.json(cpAgent.getStatus());
  });

  app.post("/api/agent/query", async (req: Request, res: Response) => {
    const body = (req.body || {}) as Record<string, unknown>;
    const question = String(body.question || "").trim();
    if (!question) {
      res.status(400).json({ detail: "question is required" });
      return;
    }
    const environment = body.environment ? String(body.environment) : null;
    res.json(await agent.ask(question, environment));
  });

  app.post("/api/agent/chat", async (req: Request, res: Response) => {
    const body = (req.body || {}) as Record<string, unknown>;
    const question = String(body.question || "").trim();
    if (!question) {
      res.status(400).json({ detail: "question is required" });
      return;
    }
    const result = await cpAgent.chat({
      question,
      sessionId: body.session_id ? String(body.session_id) : null,
      environment: body.environment ? String(body.environment) : null,
      backend: body.backend ? String(body.backend) : null,
    });
    res.json(result);
  });

  app.post("/api/agent/chat/stream", async (req: Request, res: Response) => {
    const body = (req.body || {}) as Record<string, unknown>;
    const question = String(body.question || "").trim();
    if (!question) {
      res.status(400).json({ detail: "question is required" });
      return;
    }

    res.setHeader("Content-Type", "text/event-stream");
    res.setHeader("Cache-Control", "no-cache");
    res.setHeader("Connection", "keep-alive");
    res.flushHeaders?.();

    try {
      for await (const evt of cpAgent.streamChat({
        question,
        sessionId: body.session_id ? String(body.session_id) : null,
        environment: body.environment ? String(body.environment) : null,
        backend: body.backend ? String(body.backend) : null,
      })) {
        res.write(`event: ${evt.event}\ndata: ${JSON.stringify(evt.data)}\n\n`);
      }
    } catch (err) {
      res.write(
        `event: notice\ndata: ${JSON.stringify(err instanceof Error ? err.message : String(err))}\n\n`,
      );
    } finally {
      res.end();
    }
  });

  app.post("/api/findings/:finding_id/verify", (req: Request, res: Response) => {
    try {
      const findingId = String(req.params.finding_id);
      res.json(engine.verifyRemediation(findingId));
    } catch (err) {
      res.status(404).json({ detail: err instanceof Error ? err.message : String(err) });
    }
  });

  app.post("/api/findings/:finding_id/notify/jira", async (req: Request, res: Response) => {
    try {
      const findingId = String(req.params.finding_id);
      const dryRun = req.query.dry_run === undefined ? true : req.query.dry_run !== "false";
      res.json(await dispatcher.dispatchJira(findingId, dryRun));
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      res.status(msg.includes("not found") ? 404 : 500).json({ detail: msg });
    }
  });

  app.post("/api/findings/:finding_id/notify/teams", async (req: Request, res: Response) => {
    try {
      const findingId = String(req.params.finding_id);
      const dryRun = req.query.dry_run === undefined ? true : req.query.dry_run !== "false";
      res.json(await dispatcher.dispatchTeams(findingId, dryRun));
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      res.status(msg.includes("not found") ? 404 : 500).json({ detail: msg });
    }
  });

  return app;
}

const isDirectRun =
  process.argv[1] &&
  path.resolve(process.argv[1]) === path.resolve(import.meta.filename);

if (isDirectRun) {
  const settings = loadSettingsFromEnv();
  const app = createApp();
  app.listen(settings.port, "0.0.0.0", () => {
    console.log(`Application Security Intelligence Agent running on http://0.0.0.0:${settings.port}`);
  });
}
