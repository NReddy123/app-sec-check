/** OpenAPI 3.0.3 schema and lightweight documentation page for /docs and /openapi.json. */

export const OPENAPI_SPEC = {
  openapi: "3.0.3",
  info: {
    title: "Application Security Intelligence Agent",
    version: "1.1.0",
    description:
      "Unified Git/SBOM, AWS/IIS Infrastructure, and Wiz/ArmorCode Security Intelligence API with grounded Agentic NLP and SSE streaming.",
  },
  paths: {
    "/api/health": { get: { summary: "Health check" } },
    "/api/summary": { get: { summary: "Executive posture KPIs across all 3 inventories" } },
    "/api/demo/seed": { post: { summary: "Reload bundled enterprise sample data" } },
    "/api/applications": { get: { summary: "List applications with latest build, SBOM component count, and open findings" } },
    "/api/applications/{app_id}": { get: { summary: "Get full application profile (builds, SBOM, infra, configs, integrations, findings)" } },
    "/api/builds/{build_id}/sbom": { get: { summary: "Retrieve CycloneDX 1.5 JSON SBOM for a build" } },
    "/api/ingest/sbom": { post: { summary: "Ingest CycloneDX or SPDX JSON SBOM for an application build" } },
    "/api/infrastructure": { get: { summary: "List AWS EC2/IIS, ECS, and Lambda assets with active deployments" } },
    "/api/ingest/infrastructure": { post: { summary: "Ingest applications, infra assets, deployments, configs, and integrations" } },
    "/api/drift": { get: { summary: "Detect source-to-production SBOM package drift" } },
    "/api/findings": { get: { summary: "Get composite risk-ranked security findings from Wiz & ArmorCode" } },
    "/api/ingest/findings": { post: { summary: "Ingest normalized findings from wiz, armorcode, or generic providers" } },
    "/api/search/component": { get: { summary: "Search SBOM components and server runtimes across applications" } },
    "/api/impact/{identifier}": { get: { summary: "Run full CVE or package impact analysis across apps and prod hosts" } },
    "/api/agent/status": { get: { summary: "Inspect agent runtime status and registered grounded tools" } },
    "/api/agent/query": { post: { summary: "Single-shot deterministic/LLM natural-language security query" } },
    "/api/agent/chat": { post: { summary: "Multi-turn agentic security chat" } },
    "/api/agent/chat/stream": { post: { summary: "Server-Sent Events (SSE) streaming security chat" } },
    "/api/findings/{finding_id}/verify": { post: { summary: "Run closed-loop post-remediation verification" } },
    "/api/findings/{finding_id}/notify/jira": { post: { summary: "Generate or dispatch ownership-routed Jira ticket" } },
    "/api/findings/{finding_id}/notify/teams": { post: { summary: "Generate or dispatch Microsoft Teams Adaptive Card" } },
  },
};

export function renderDocsHtml(): string {
  const rows = Object.entries(OPENAPI_SPEC.paths)
    .flatMap(([route, methods]) =>
      Object.entries(methods).map(
        ([method, meta]) =>
          `<tr><td><span class="m m-${method}">${method.toUpperCase()}</span></td><td><code>${route}</code></td><td>${meta.summary}</td></tr>`,
      ),
    )
    .join("");

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>OpenAPI Docs — Application Security Intelligence Agent</title>
  <style>
    body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0b1020; color: #e6ecf8; line-height: 1.5; }
    main { max-width: 1020px; margin: 0 auto; padding: 32px 24px; }
    h1 { margin: 0 0 8px; font-size: 22px; }
    p { color: #93a4c8; margin: 0 0 20px; }
    a { color: #60a5fa; text-decoration: none; }
    table { width: 100%; border-collapse: collapse; background: #131b31; border: 1px solid #27355e; border-radius: 10px; overflow: hidden; }
    th, td { padding: 10px 14px; border-bottom: 1px solid #27355e; text-align: left; font-size: 13px; }
    th { color: #93a4c8; font-size: 11px; text-transform: uppercase; letter-spacing: 0.5px; }
    code { background: rgba(255,255,255,0.06); padding: 2px 6px; border-radius: 4px; }
    .m { display: inline-block; padding: 2px 8px; border-radius: 6px; font-weight: 700; font-size: 11px; }
    .m-get { background: rgba(59,130,246,.2); color: #93c5fd; }
    .m-post { background: rgba(34,197,94,.2); color: #86efac; }
  </style>
</head>
<body>
  <main>
    <h1>${OPENAPI_SPEC.info.title} — OpenAPI ${OPENAPI_SPEC.info.version}</h1>
    <p>${OPENAPI_SPEC.info.description} &bull; <a href="/openapi.json">Download openapi.json</a> &bull; <a href="/">&larr; Back to Dashboard</a></p>
    <table>
      <thead><tr><th>Method</th><th>Endpoint</th><th>Description</th></tr></thead>
      <tbody>${rows}</tbody>
    </table>
  </main>
</body>
</html>`;
}
