import { createHash } from "node:crypto";

/** About 30% test, the rest train. Stable for a given id. */
export function splitOf(id) {
  const byte = createHash("sha256").update(id).digest()[0];
  return byte % 10 < 3 ? "test" : "train";
}

function round(value) {
  if (value === null || Number.isNaN(value)) return null;
  return Math.round(value * 1000) / 1000;
}

/**
 * Flagged means suspicious or high. A known-good item that is flagged is a
 * false positive. Skipped items are left out of precision, recall, and FPR.
 */
export function binaryCounts(rows, predict) {
  let tp = 0;
  let fp = 0;
  let tn = 0;
  let fn = 0;
  let skipped = 0;
  for (const row of rows) {
    if (row.status !== "scored") {
      skipped += 1;
      continue;
    }
    const bad = row.label === "bad";
    const flagged = predict(row);
    if (bad && flagged) tp += 1;
    else if (bad && !flagged) fn += 1;
    else if (!bad && flagged) fp += 1;
    else tn += 1;
  }
  const precision = tp + fp === 0 ? null : tp / (tp + fp);
  const recall = tp + fn === 0 ? null : tp / (tp + fn);
  const fpr = fp + tn === 0 ? null : fp / (fp + tn);
  const f1 = precision === null || recall === null || precision + recall === 0 ? null : (2 * precision * recall) / (precision + recall);
  return {
    tp,
    fp,
    tn,
    fn,
    skipped,
    scored: tp + fp + tn + fn,
    precision: round(precision),
    recall: round(recall),
    fpr: round(fpr),
    f1: round(f1),
  };
}

export function flagged(row) {
  return row.verdict === "suspicious" || row.verdict === "high";
}

export function blocked(row) {
  return row.verdict === "high";
}

/** A flag that is more than "the registry has no such package". */
export function substantive(row) {
  return row.substantive === true && flagged(row);
}

function confusion(rows) {
  const matrix = {
    bad: { legit: 0, suspicious: 0, high: 0, skipped: 0 },
    good: { legit: 0, suspicious: 0, high: 0, skipped: 0 },
  };
  for (const row of rows) {
    const side = matrix[row.label];
    if (!side) continue;
    if (row.status !== "scored") side.skipped += 1;
    else side[row.verdict] += 1;
  }
  return matrix;
}

function skipReasons(rows) {
  const counts = {};
  for (const row of rows) {
    if (row.status === "scored") continue;
    const key = row.skipReason || "unknown";
    counts[key] = (counts[key] ?? 0) + 1;
  }
  return counts;
}

function examples(rows, take, predicate) {
  return rows
    .filter(predicate)
    .sort((a, b) => (b.risk ?? 0) - (a.risk ?? 0) || a.target.localeCompare(b.target))
    .slice(0, take)
    .map((row) => ({
      target: row.target,
      category: row.category,
      ecosystem: row.ecosystem,
      split: row.split,
      verdict: row.verdict,
      risk: row.risk,
      signals: row.signals,
    }));
}

export function summarize(rows) {
  const bySplit = {
    all: rows,
    train: rows.filter((row) => row.split === "train"),
    test: rows.filter((row) => row.split === "test"),
  };
  const metrics = {};
  for (const [splitName, splitRows] of Object.entries(bySplit)) {
    metrics[splitName] = {};
    for (const groupName of ["all", "repo", "package", "url"]) {
      const scoped = groupName === "all" ? splitRows : splitRows.filter((row) => row.category === groupName);
      metrics[splitName][groupName] = {
        flagged: binaryCounts(scoped, flagged),
        high: binaryCounts(scoped, blocked),
        substantive: binaryCounts(scoped, substantive),
        confusion: confusion(scoped),
        skipReasons: skipReasons(scoped),
      };
    }
  }
  return {
    metrics,
    falsePositives: examples(rows, 25, (row) => row.status === "scored" && row.label === "good" && flagged(row)),
    falseNegatives: examples(rows, 25, (row) => row.status === "scored" && row.label === "bad" && row.verdict === "legit"),
    highFalsePositives: examples(rows, 25, (row) => row.status === "scored" && row.label === "good" && blocked(row)),
  };
}
