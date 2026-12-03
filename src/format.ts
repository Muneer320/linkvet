import { PRODUCT_NAME } from "./brand.js";
import type { Report } from "./types.js";

export function formatReport(report: Report, color: boolean): string {
  const paint = (text: string, code: string) => (color ? `\u001b[${code}m${text}\u001b[0m` : text);
  const tone = report.verdict === "high" ? "31" : report.verdict === "suspicious" ? "33" : "32";
  const lines = [
    `${paint(PRODUCT_NAME, "1")} ${report.version}`,
    "",
    `${pad("Target")} ${report.target.url ?? report.input}`,
    `${pad("Kind")} ${report.target.kind}`,
    `${pad("Verdict")} ${paint(report.verdictLabel, tone)} ${paint(`(${report.risk}/100)`, "2")}`,
    "",
    paint("Summary", "1"),
    wrap(report.summary),
    "",
    paint("Evidence", "1"),
  ];
  if (report.evidence.length === 0) lines.push("  No evidence collected.");
  for (const item of report.evidence) {
    const tag = item.level === "risk" ? paint(`risk ${item.weight ?? 0}`, "31") : paint("info", "2");
    lines.push(`  [${tag}] ${item.title}`);
    lines.push(`         ${item.detail}`);
    if (item.url) lines.push(`         ${item.url}`);
  }
  if (report.components && report.components.length > 1) {
    lines.push("", paint("Components", "1"));
    for (const component of report.components) {
      lines.push(`  - ${component.label}: ${component.verdict} (${component.risk}/100)`);
    }
  }
  if (report.notes.length > 0) {
    lines.push("", paint("Notes", "1"));
    for (const note of report.notes) lines.push(`  - ${note}`);
  }
  lines.push("", paint("Heuristic only. Not a guarantee. Not legal advice. The target was not executed.", "2"));
  return lines.join("\n");
}

function pad(label: string): string {
  return `${label.padEnd(8)}`;
}

function wrap(text: string): string {
  return `  ${text}`;
}
