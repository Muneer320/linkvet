import { describe, expect, it } from "vitest";

import { binaryCounts, blocked, flagged, splitOf, substantive, summarize } from "../bench/metrics.mjs";

describe("benchmark metrics", () => {
  it("keeps the holdout split stable and near 30 percent", () => {
    const ids = Array.from({ length: 500 }, (_, index) => `bad:package:npm:npm install pkg-${index}`);
    const testCount = ids.filter((id) => splitOf(id) === "test").length;
    expect(splitOf(ids[0])).toBe(splitOf(ids[0]));
    expect(testCount).toBeGreaterThan(100);
    expect(testCount).toBeLessThan(200);
  });

  it("counts a flagged known-good row as a false positive and ignores skips", () => {
    const rows = [
      { status: "scored", label: "bad", verdict: "high", substantive: true },
      { status: "scored", label: "bad", verdict: "legit", substantive: false },
      { status: "scored", label: "good", verdict: "suspicious", substantive: true },
      { status: "scored", label: "good", verdict: "legit", substantive: false },
      { status: "skipped", label: "bad", verdict: undefined, substantive: false },
    ];
    const alert = binaryCounts(rows, flagged);
    expect(alert).toMatchObject({ tp: 1, fn: 1, fp: 1, tn: 1, skipped: 1, precision: 0.5, recall: 0.5, fpr: 0.5 });
    expect(binaryCounts(rows, blocked).fp).toBe(0);
    expect(binaryCounts(rows, substantive).tp).toBe(1);
  });

  it("builds a confusion matrix from scored verdicts", () => {
    const summary = summarize([
      { id: "1", split: "test", status: "scored", label: "good", category: "url", target: "https://example.com", verdict: "legit", risk: 0, substantive: false, signals: [] },
      { id: "2", split: "test", status: "scored", label: "bad", category: "package", target: "npm install evil", verdict: "high", risk: 75, substantive: true, signals: [{ id: "package.typosquat", weight: 50 }] },
    ]);
    expect(summary.metrics.test.url.confusion.good.legit).toBe(1);
    expect(summary.metrics.test.package.confusion.bad.high).toBe(1);
    expect(summary.falsePositives).toHaveLength(0);
    expect(summary.falseNegatives).toHaveLength(0);
  });
});
