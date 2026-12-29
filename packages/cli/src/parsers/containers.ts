import { readFileSync } from "node:fs";
import { join } from "node:path";

export interface DetectorMarker {
  kind: "zip_basename" | "zip_prefix" | "zip_suffix" | "zip_glob" | "elf_export";
  value: string;
}

export interface Detector {
  id: string;
  label: string;
  markers: DetectorMarker[];
}

export interface DetectorCatalog {
  schema: string;
  version: string;
  detectors: Detector[];
}

export interface ContainerHit {
  id: string;
  label: "inferred";
  matched_markers: string[];
}

export function loadDetectorCatalog(root: string): DetectorCatalog {
  const path = join(root, "policies", "detectors", "containers-frameworks.json");
  const raw = JSON.parse(readFileSync(path, "utf8")) as DetectorCatalog;
  if (!raw || !Array.isArray(raw.detectors)) {
    throw new Error("invalid container detector catalog");
  }
  return raw;
}

function basename(name: string): string {
  const parts = name.split("/");
  return parts[parts.length - 1] ?? name;
}

function globToRegExp(pattern: string): RegExp {
  let out = "^";
  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i]!;
    if (ch === "*") {
      if (pattern[i + 1] === "*") {
        const after = pattern[i + 2];
        if (after === "/") {
          out += "(?:.*/)?";
          i += 2;
        } else {
          out += ".*";
          i += 1;
        }
      } else {
        out += "[^/]*";
      }
    } else if (ch === "?") {
      out += "[^/]";
    } else if ("+.^${}()|[]\\".includes(ch)) {
      out += `\\${ch}`;
    } else {
      out += ch;
    }
  }
  out += "$";
  return new RegExp(out);
}

export function zipGlobMatch(pattern: string, name: string): boolean {
  const re = globToRegExp(pattern);
  if (re.test(name)) {
    return true;
  }
  if (!pattern.includes("/")) {
    return re.test(basename(name));
  }
  return false;
}

export function isPackedNativeContainerName(name: string): boolean {
  const base = basename(name);
  const underNativeTree = name.startsWith("lib/") || name.startsWith("assets/lib/") || name.startsWith("assets/");
  if (!underNativeTree) {
    return false;
  }
  if (base === "libs.so" || base === "libs.spo") {
    return name.startsWith("lib/") || name.startsWith("assets/lib/") || name.startsWith("assets/");
  }
  return base.includes(".spk.") || base.endsWith(".spk");
}

export function detectContainers(
  catalog: DetectorCatalog,
  zipNames: string[],
  elfExports: string[],
): ContainerHit[] {
  const hits: ContainerHit[] = [];
  for (const detector of catalog.detectors) {
    const matched: string[] = [];
    for (const marker of detector.markers) {
      if (marker.kind === "zip_basename") {
        if (zipNames.some((n) => basename(n) === marker.value)) {
          matched.push(`zip_basename:${marker.value}`);
        }
      } else if (marker.kind === "zip_prefix") {
        if (zipNames.some((n) => n.startsWith(marker.value))) {
          matched.push(`zip_prefix:${marker.value}`);
        }
      } else if (marker.kind === "zip_suffix") {
        if (zipNames.some((n) => n.endsWith(marker.value))) {
          matched.push(`zip_suffix:${marker.value}`);
        }
      } else if (marker.kind === "zip_glob") {
        if (zipNames.some((n) => zipGlobMatch(marker.value, n))) {
          matched.push(`zip_glob:${marker.value}`);
        }
      } else if (marker.kind === "elf_export") {
        if (elfExports.includes(marker.value)) {
          matched.push(`elf_export:${marker.value}`);
        }
      }
    }
    if (matched.length > 0) {
      hits.push({ id: detector.id, label: "inferred", matched_markers: matched });
    }
  }
  return hits;
}
