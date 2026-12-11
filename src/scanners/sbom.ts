/** CycloneDX 1.5 SBOM generator and CycloneDX/SPDX importer. */

import crypto from "node:crypto";
import { utcNowIso, type BuildRecord, type ComponentRecord } from "../models.ts";

export function buildPurl(ecosystem: string, name: string, version: string): string {
  const eco = ecosystem.toLowerCase();
  if (eco === "nuget") return `pkg:nuget/${name}@${version}`;
  if (eco === "npm") return `pkg:npm/${name}@${version}`;
  if (eco === "pypi") return `pkg:pypi/${name}@${version}`;
  if (eco === "docker") return `pkg:oci/${name}@${version}`;
  return `pkg:generic/${eco}/${name}@${version}`;
}

export function generateCycloneDxSbom(params: {
  appId: string;
  appName: string;
  buildId: string;
  version: string;
  commitSha: string;
  branch: string;
  repoUrl: string;
  components: ComponentRecord[];
}): Record<string, unknown> {
  const cdxComponents = params.components.map((comp) => {
    const purl = comp.purl || buildPurl(comp.ecosystem, comp.name, comp.version);
    const cdxType =
      comp.component_type === "container"
        ? "container"
        : comp.component_type === "framework" || comp.component_type === "runtime"
          ? "framework"
          : "library";
    return {
      type: cdxType,
      "bom-ref": `${comp.ecosystem}:${comp.name}@${comp.version}`,
      name: comp.name,
      version: comp.version,
      purl,
      scope: "required",
      properties: [
        { name: "appsec:ecosystem", value: comp.ecosystem },
        { name: "appsec:dependency_scope", value: comp.dependency_scope },
        { name: "appsec:source_file", value: comp.source_file },
      ],
    };
  });

  return {
    bomFormat: "CycloneDX",
    specVersion: "1.5",
    serialNumber: `urn:uuid:${crypto.randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: utcNowIso(),
      tools: [{ vendor: "AppSecIntel", name: "appsec-intel-scanner", version: "1.0.0" }],
      component: {
        type: "application",
        "bom-ref": params.appId,
        name: params.appName,
        version: params.version,
        properties: [
          { name: "appsec:build_id", value: params.buildId },
          { name: "appsec:repo_url", value: params.repoUrl },
          { name: "appsec:branch", value: params.branch },
          { name: "appsec:commit_sha", value: params.commitSha },
        ],
      },
    },
    components: cdxComponents,
  };
}

function inferEcosystemFromPurl(purl: string): string {
  if (purl.startsWith("pkg:")) {
    const body = purl.slice(4);
    const slashIdx = body.indexOf("/");
    if (slashIdx > 0) {
      return body.slice(0, slashIdx).toLowerCase();
    }
  }
  return "generic";
}

export function parseSbomJson(params: {
  sbomData: Record<string, unknown>;
  appId: string;
  buildId: string;
  version?: string;
  branch?: string;
  commitSha?: string;
  repoUrl?: string;
}): BuildRecord {
  const { sbomData, appId, buildId } = params;
  const components: ComponentRecord[] = [];
  let bomFormat = "CycloneDX-1.5";

  if (sbomData.bomFormat === "CycloneDX") {
    bomFormat = `CycloneDX-${String(sbomData.specVersion || "1.5")}`;
    const rawComps = Array.isArray(sbomData.components) ? sbomData.components : [];
    for (const raw of rawComps) {
      const item = raw as Record<string, unknown>;
      const rawProps = Array.isArray(item.properties) ? item.properties : [];
      const props: Record<string, string> = {};
      for (const p of rawProps) {
        const po = p as Record<string, unknown>;
        if (typeof po.name === "string" && po.value !== undefined) {
          props[po.name] = String(po.value);
        }
      }
      const purl = typeof item.purl === "string" ? item.purl : "";
      const ecosystem = props["appsec:ecosystem"] || inferEcosystemFromPurl(purl);
      const name = String(item.name || "unknown");
      const ver = String(item.version || "0.0.0");
      components.push({
        name,
        version: ver,
        ecosystem,
        component_type: String(item.type || "library"),
        dependency_scope: props["appsec:dependency_scope"] || "direct",
        purl: purl || buildPurl(ecosystem, name, ver),
        source_file: props["appsec:source_file"] || "sbom-import",
      });
    }
  } else if ("spdxVersion" in sbomData) {
    bomFormat = String(sbomData.spdxVersion || "SPDX-2.3");
    const rawPkgs = Array.isArray(sbomData.packages) ? sbomData.packages : [];
    for (const raw of rawPkgs) {
      const pkg = raw as Record<string, unknown>;
      let purl = "";
      const refs = Array.isArray(pkg.externalRefs) ? pkg.externalRefs : [];
      for (const ref of refs) {
        const r = ref as Record<string, unknown>;
        if (r.referenceType === "purl" && typeof r.referenceLocator === "string") {
          purl = r.referenceLocator;
          break;
        }
      }
      const ecosystem = inferEcosystemFromPurl(purl);
      const name = String(pkg.name || "unknown");
      const ver = String(pkg.versionInfo || "0.0.0");
      components.push({
        name,
        version: ver,
        ecosystem,
        component_type: "library",
        dependency_scope: "direct",
        purl: purl || buildPurl(ecosystem, name, ver),
        source_file: "spdx-import",
      });
    }
  } else {
    throw new Error("Unsupported SBOM format: expected CycloneDX or SPDX JSON");
  }

  return {
    build_id: buildId,
    app_id: appId,
    repo_url: params.repoUrl || "",
    branch: params.branch || "main",
    commit_sha: params.commitSha || "",
    version: params.version || "0.0.0",
    scan_date: utcNowIso(),
    sbom_format: bomFormat,
    sbom_json: sbomData,
    components,
  };
}
