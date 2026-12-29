import { readFileSync } from "node:fs";
import { join } from "node:path";

export interface DetectorMarker {
  kind: "zip_basename" | "zip_prefix" | "zip_suffix" | "elf_export";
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
