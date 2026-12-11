/** Git repository manifest scanner for .NET, Node.js, Python, and Docker. */

import fs from "node:fs";
import path from "node:path";
import { utcNowIso, type BuildRecord, type ComponentRecord } from "../models.ts";
import { buildPurl, generateCycloneDxSbom } from "./sbom.ts";

const DOTNET_TFM_LABELS: Record<string, string> = {
  net45: ".NET Framework 4.5",
  net452: ".NET Framework 4.5.2",
  net461: ".NET Framework 4.6.1",
  net462: ".NET Framework 4.6.2",
  net47: ".NET Framework 4.7",
  net471: ".NET Framework 4.7.1",
  net472: ".NET Framework 4.7.2",
  net48: ".NET Framework 4.8",
  net481: ".NET Framework 4.8.1",
  "v4.7.2": ".NET Framework 4.7.2",
  "v4.8": ".NET Framework 4.8",
  "netcoreapp3.1": ".NET Core 3.1",
  "net6.0": ".NET 6.0",
  "net7.0": ".NET 7.0",
  "net8.0": ".NET 8.0",
  "net9.0": ".NET 9.0",
};

function normalizeTfm(rawTfm: string): [string, string] {
  const tfm = rawTfm.trim().toLowerCase();
  const label = DOTNET_TFM_LABELS[tfm];
  if (label) {
    const parts = label.split(" ");
    const version = parts[parts.length - 1];
    const name = parts.slice(0, -1).join(" ");
    return [name, version];
  }
  if (tfm.startsWith("v4.")) {
    return [".NET Framework", tfm.replace(/^v+/, "")];
  }
  if (tfm.startsWith("net4")) {
    const digits = tfm.slice(3);
    return [".NET Framework", digits.split("").join(".")];
  }
  if (tfm.startsWith("net")) {
    return [".NET", tfm.slice(3)];
  }
  return [".NET Runtime", rawTfm.trim()];
}

function getAttr(tagAttrs: string, attrName: string): string {
  const re = new RegExp(`\\b${attrName}\\s*=\\s*["']([^"']+)["']`, "i");
  const m = tagAttrs.match(re);
  return m ? m[1].trim() : "";
}

export function parseCsproj(filePath: string, relPath: string): ComponentRecord[] {
  const xml = fs.readFileSync(filePath, "utf-8");
  const components: ComponentRecord[] = [];

  const tfmRegex = /<(?:TargetFrameworks?|TargetFrameworkVersion)\b[^>]*>([^<]+)<\/(?:TargetFrameworks?|TargetFrameworkVersion)>/gi;
  let match: RegExpExecArray | null;
  while ((match = tfmRegex.exec(xml)) !== null) {
    for (const rawTfm of match[1].split(";")) {
      const tfm = rawTfm.trim();
      if (!tfm) continue;
      const [fwName, fwVer] = normalizeTfm(tfm);
      components.push({
        name: fwName,
        version: fwVer,
        ecosystem: "dotnet-runtime",
        component_type: "framework",
        dependency_scope: "direct",
        purl: buildPurl("dotnet-runtime", fwName.replace(/ /g, "-").toLowerCase(), fwVer),
        source_file: relPath,
      });
    }
  }

  // Self-closing or block <PackageReference ... />
  const pkgRefRegex = /<PackageReference\b([^>]*?)(?:\/>|>([\s\S]*?)<\/PackageReference>)/gi;
  while ((match = pkgRefRegex.exec(xml)) !== null) {
    const attrs = match[1] || "";
    const inner = match[2] || "";
    const pkgName = getAttr(attrs, "Include") || getAttr(attrs, "Update");
    let pkgVer = getAttr(attrs, "Version");
    if (!pkgVer && inner) {
      const verMatch = inner.match(/<Version>([^<]+)<\/Version>/i);
      if (verMatch) pkgVer = verMatch[1].trim();
    }
    if (pkgName && pkgVer) {
      components.push({
        name: pkgName,
        version: pkgVer,
        ecosystem: "nuget",
        component_type: "library",
        dependency_scope: "direct",
        purl: buildPurl("nuget", pkgName, pkgVer),
        source_file: relPath,
      });
    }
  }

  return components;
}

export function parsePackagesConfig(filePath: string, relPath: string): ComponentRecord[] {
  const xml = fs.readFileSync(filePath, "utf-8");
  const components: ComponentRecord[] = [];
  const seenTfms = new Set<string>();

  const pkgRegex = /<package\b([^>]*?)\/?>/gi;
  let match: RegExpExecArray | null;
  while ((match = pkgRegex.exec(xml)) !== null) {
    const attrs = match[1] || "";
    const pkgId = getAttr(attrs, "id");
    const ver = getAttr(attrs, "version");
    const tfm = getAttr(attrs, "targetFramework");
    if (pkgId && ver) {
      components.push({
        name: pkgId,
        version: ver,
        ecosystem: "nuget",
        component_type: "library",
        dependency_scope: "direct",
        purl: buildPurl("nuget", pkgId, ver),
        source_file: relPath,
      });
    }
    if (tfm && !seenTfms.has(tfm)) {
      seenTfms.add(tfm);
      const [fwName, fwVer] = normalizeTfm(tfm);
      components.push({
        name: fwName,
        version: fwVer,
        ecosystem: "dotnet-runtime",
        component_type: "framework",
        dependency_scope: "direct",
        purl: buildPurl("dotnet-runtime", fwName.replace(/ /g, "-").toLowerCase(), fwVer),
        source_file: relPath,
      });
    }
  }
  return components;
}

export function parsePackagesLockJson(filePath: string, relPath: string): ComponentRecord[] {
  const data = JSON.parse(fs.readFileSync(filePath, "utf-8")) as Record<string, unknown>;
  const components: ComponentRecord[] = [];
  const depsByTfm = (data.dependencies || {}) as Record<string, unknown>;
  for (const deps of Object.values(depsByTfm)) {
    if (!deps || typeof deps !== "object") continue;
    for (const [pkgName, rawInfo] of Object.entries(deps as Record<string, Record<string, unknown>>)) {
      const ver = String(rawInfo.resolved || rawInfo.requested || "0.0.0");
      const depType = String(rawInfo.type || "Direct").toLowerCase();
      const scope = depType === "direct" ? "direct" : "transitive";
      components.push({
        name: pkgName,
        version: ver,
        ecosystem: "nuget",
        component_type: "library",
        dependency_scope: scope,
        purl: buildPurl("nuget", pkgName, ver),
        source_file: relPath,
      });
    }
  }
  return components;
}

export function parsePackageJson(filePath: string, relPath: string): ComponentRecord[] {
  const data = JSON.parse(fs.readFileSync(filePath, "utf-8")) as Record<string, unknown>;
  const components: ComponentRecord[] = [];
  const engines = (data.engines || {}) as Record<string, unknown>;
  if (engines.node) {
    const nodeVer = String(engines.node).replace(/^[\^~>=<\s]+/, "");
    components.push({
      name: "Node.js",
      version: nodeVer,
      ecosystem: "runtime",
      component_type: "runtime",
      dependency_scope: "direct",
      purl: buildPurl("runtime", "nodejs", nodeVer),
      source_file: relPath,
    });
  }
  const sections: Array<[string, string]> = [
    ["dependencies", "direct"],
    ["devDependencies", "build"],
  ];
  const frameworks = new Set(["react", "next", "@angular/core", "vue", "express"]);
  for (const [section, scope] of sections) {
    const deps = (data[section] || {}) as Record<string, unknown>;
    for (const [name, rawVer] of Object.entries(deps)) {
      const ver = String(rawVer).replace(/^[\^~>=<\s]+/, "");
      const compType = frameworks.has(name.toLowerCase()) ? "framework" : "library";
      components.push({
        name,
        version: ver,
        ecosystem: "npm",
        component_type: compType,
        dependency_scope: scope,
        purl: buildPurl("npm", name, ver),
        source_file: relPath,
      });
    }
  }
  return components;
}

export function parsePackageLockJson(filePath: string, relPath: string): ComponentRecord[] {
  const data = JSON.parse(fs.readFileSync(filePath, "utf-8")) as Record<string, unknown>;
  const components: ComponentRecord[] = [];
  const packages = data.packages as Record<string, Record<string, unknown>> | undefined;
  if (packages && typeof packages === "object") {
    for (const [pkgPath, info] of Object.entries(packages)) {
      if (!pkgPath || !info || typeof info !== "object") continue;
      const parts = pkgPath.split("node_modules/");
      const name = String(info.name || parts[parts.length - 1] || "");
      const ver = info.version ? String(info.version) : "";
      if (name && ver) {
        const scope = parts.length - 1 > 1 ? "transitive" : "direct";
        components.push({
          name,
          version: ver,
          ecosystem: "npm",
          component_type: "library",
          dependency_scope: scope,
          purl: buildPurl("npm", name, ver),
          source_file: relPath,
        });
      }
    }
  }
  return components;
}

export function parseRequirementsTxt(filePath: string, relPath: string): ComponentRecord[] {
  const lines = fs.readFileSync(filePath, "utf-8").split(/\r?\n/);
  const components: ComponentRecord[] = [];
  const pattern = /^([A-Za-z0-9_.-]+)\s*(?:==|>=|~=)\s*([A-Za-z0-9_.\-+]+)/;
  for (const rawLine of lines) {
    const line = rawLine.split("#", 1)[0].trim();
    if (!line || line.startsWith("-")) continue;
    const match = line.match(pattern);
    if (match) {
      const [, name, ver] = match;
      components.push({
        name,
        version: ver,
        ecosystem: "pypi",
        component_type: "library",
        dependency_scope: "direct",
        purl: buildPurl("pypi", name, ver),
        source_file: relPath,
      });
    }
  }
  return components;
}

export function parseDockerfile(filePath: string, relPath: string): ComponentRecord[] {
  const lines = fs.readFileSync(filePath, "utf-8").split(/\r?\n/);
  const components: ComponentRecord[] = [];
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (line.toUpperCase().startsWith("FROM ")) {
      const tokens = line.split(/\s+/);
      // Skip optional --platform=... flag
      const imageSpec = tokens.slice(1).find((t) => !t.startsWith("--")) || "";
      if (!imageSpec) continue;
      const colonIdx = imageSpec.lastIndexOf(":");
      const imgName = colonIdx > 0 ? imageSpec.slice(0, colonIdx) : imageSpec;
      const imgTag = colonIdx > 0 ? imageSpec.slice(colonIdx + 1) : "latest";
      components.push({
        name: imgName,
        version: imgTag,
        ecosystem: "docker",
        component_type: "container",
        dependency_scope: "build",
        purl: buildPurl("docker", imgName, imgTag),
        source_file: relPath,
      });
    }
  }
  return components;
}

const SKIP_DIRS = new Set([".git", "node_modules", "bin", "obj", ".venv", "__pycache__"]);

function walkFiles(dir: string): string[] {
  const out: string[] = [];
  const entries = fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
  for (const entry of entries) {
    if (SKIP_DIRS.has(entry.name)) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...walkFiles(full));
    } else if (entry.isFile()) {
      out.push(full);
    }
  }
  return out;
}

export function scanRepository(params: {
  repoPath: string;
  appId: string;
  appName: string;
  buildId: string;
  version?: string;
  repoUrl?: string;
  branch?: string;
  commitSha?: string;
}): BuildRecord {
  const root = path.resolve(params.repoPath);
  if (!fs.existsSync(root)) {
    throw new Error(`Repository path not found: ${root}`);
  }

  const finalRepoUrl = params.repoUrl || "";
  const finalBranch = params.branch || "main";
  const finalSha = params.commitSha || "local-scan";
  const version = params.version || "1.0.0";

  const collected: ComponentRecord[] = [];
  for (const fullPath of walkFiles(root)) {
    const rel = path.relative(root, fullPath).split(path.sep).join("/");
    const lowerName = path.basename(fullPath).toLowerCase();

    if (lowerName.endsWith(".csproj")) {
      collected.push(...parseCsproj(fullPath, rel));
    } else if (lowerName === "packages.config") {
      collected.push(...parsePackagesConfig(fullPath, rel));
    } else if (lowerName === "packages.lock.json") {
      collected.push(...parsePackagesLockJson(fullPath, rel));
    } else if (lowerName === "package.json") {
      collected.push(...parsePackageJson(fullPath, rel));
    } else if (lowerName === "package-lock.json") {
      collected.push(...parsePackageLockJson(fullPath, rel));
    } else if (lowerName === "requirements.txt") {
      collected.push(...parseRequirementsTxt(fullPath, rel));
    } else if (lowerName === "dockerfile" || lowerName.startsWith("dockerfile.")) {
      collected.push(...parseDockerfile(fullPath, rel));
    }
  }

  // Deduplicate by (ecosystem, lower(name), version), preferring direct over transitive
  const dedup = new Map<string, ComponentRecord>();
  for (const comp of collected) {
    const key = `${comp.ecosystem.toLowerCase()}::${comp.name.toLowerCase()}::${comp.version}`;
    const existing = dedup.get(key);
    if (!existing || (existing.dependency_scope === "transitive" && comp.dependency_scope === "direct")) {
      dedup.set(key, comp);
    }
  }

  const uniqueComponents = Array.from(dedup.values());
  const sbomJson = generateCycloneDxSbom({
    appId: params.appId,
    appName: params.appName,
    buildId: params.buildId,
    version,
    commitSha: finalSha,
    branch: finalBranch,
    repoUrl: finalRepoUrl,
    components: uniqueComponents,
  });

  return {
    build_id: params.buildId,
    app_id: params.appId,
    repo_url: finalRepoUrl,
    branch: finalBranch,
    commit_sha: finalSha,
    version,
    scan_date: utcNowIso(),
    sbom_format: "CycloneDX-1.5",
    sbom_json: sbomJson,
    components: uniqueComponents,
  };
}
