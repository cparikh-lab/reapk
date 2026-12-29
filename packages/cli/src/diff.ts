import type { EvidenceV2, Observation } from "../../contract/src/index.js";

export interface ObservationChange {
  metric: string;
  subject_kind: string;
  subject_id: string;
  left: Observation["value"] | undefined;
  right: Observation["value"] | undefined;
}

export interface EvidenceDiff {
  schema: "reapk.evidence-diff/1.0";
  left_sha256: string;
  right_sha256: string;
  added: ObservationChange[];
  removed: ObservationChange[];
  changed: ObservationChange[];
}

function keyOf(obs: Observation): string {
  return `${obs.metric}\0${obs.subject.kind}\0${obs.subject.id}`;
}

function sameValue(a: Observation["value"], b: Observation["value"]): boolean {
  return JSON.stringify(a) === JSON.stringify(b);
}

export function diffEvidence(left: EvidenceV2, right: EvidenceV2, leftHash: string, rightHash: string): EvidenceDiff {
  const leftMap = new Map(left.observations.map((o) => [keyOf(o), o]));
  const rightMap = new Map(right.observations.map((o) => [keyOf(o), o]));
  const added: ObservationChange[] = [];
  const removed: ObservationChange[] = [];
  const changed: ObservationChange[] = [];

  for (const [key, obs] of rightMap) {
    const prev = leftMap.get(key);
    if (!prev) {
      added.push({
        metric: obs.metric,
        subject_kind: obs.subject.kind,
        subject_id: obs.subject.id,
        left: undefined,
        right: obs.value,
      });
    } else if (!sameValue(prev.value, obs.value)) {
      changed.push({
        metric: obs.metric,
        subject_kind: obs.subject.kind,
        subject_id: obs.subject.id,
        left: prev.value,
        right: obs.value,
      });
    }
    void key;
  }
  for (const [key, obs] of leftMap) {
    if (!rightMap.has(key)) {
      removed.push({
        metric: obs.metric,
        subject_kind: obs.subject.kind,
        subject_id: obs.subject.id,
        left: obs.value,
        right: undefined,
      });
    }
    void key;
  }

  const sortFn = (a: ObservationChange, b: ObservationChange) =>
    `${a.metric}:${a.subject_id}`.localeCompare(`${b.metric}:${b.subject_id}`);
  added.sort(sortFn);
  removed.sort(sortFn);
  changed.sort(sortFn);

  return {
    schema: "reapk.evidence-diff/1.0",
    left_sha256: leftHash,
    right_sha256: rightHash,
    added,
    removed,
    changed,
  };
}
