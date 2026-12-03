import { PRODUCT_NAME, REPO_URL } from "./brand.js";
import { VERSION } from "./version.js";

export const USER_AGENT = `${PRODUCT_NAME}/${VERSION} (+${REPO_URL})`;

export const BASE_LIMITATIONS = [
  `Static analysis only. ${PRODUCT_NAME} does not clone, install, or execute the target.`,
  "A score is a heuristic, not a guarantee of safety and not proof of malice.",
  "This is not legal advice and not an accusation by itself.",
];

export function ageDays(iso: string | undefined, now: Date): number | undefined {
  if (!iso) return undefined;
  const time = Date.parse(iso);
  if (Number.isNaN(time)) return undefined;
  return Math.max(0, Math.floor((now.getTime() - time) / 86_400_000));
}

export function asRecord(value: unknown): Record<string, unknown> | null {
  if (typeof value === "object" && value !== null && !Array.isArray(value)) {
    return value as Record<string, unknown>;
  }
  return null;
}

export function asArray(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [];
}

export function asString(value: unknown): string | undefined {
  return typeof value === "string" ? value : undefined;
}

export function asNumber(value: unknown): number | undefined {
  return typeof value === "number" && Number.isFinite(value) ? value : undefined;
}

export function asBool(value: unknown): boolean | undefined {
  return typeof value === "boolean" ? value : undefined;
}

export function unique(values: string[]): string[] {
  return [...new Set(values.filter((value) => value.length > 0))];
}

export function redact(value: string): string {
  return value
    .replace(/(https:\/\/discord\.com\/api\/webhooks\/\d+\/)[\w-]+/gi, "$1…")
    .replace(/(https:\/\/api\.telegram\.org\/bot\d+:)[\w-]+/gi, "$1…");
}

export function snippetAround(text: string, index: number, length: number): string {
  const start = Math.max(0, index - 48);
  const end = Math.min(text.length, index + Math.max(length, 1) + 48);
  const slice = redact(text.slice(start, end).replace(/\s+/g, " ")).slice(0, 180);
  return `${start > 0 ? "…" : ""}${slice}${end < text.length ? "…" : ""}`;
}

export function htmlToText(html: string): string {
  const hrefs = [...html.matchAll(/href\s*=\s*["']([^"']+)["']/gi)].map((match) => match[1] ?? "").slice(0, 40);
  const visible = html
    .replace(/<script[\s\S]*?<\/script>/gi, " ")
    .replace(/<style[\s\S]*?<\/style>/gi, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/&nbsp;/gi, " ")
    .replace(/&amp;/gi, "&")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/\s+/g, " ")
    .trim();
  return `${visible}\n${hrefs.join("\n")}`.trim();
}

export function extractHttpUrls(text: string): string[] {
  const found: string[] = [];
  for (const match of text.matchAll(/https?:\/\/[^\s<>"'`)\]]+/gi)) {
    const candidate = match[0].replace(/[.,;:!?]+$/, "");
    try {
      const url = new URL(candidate);
      if (url.protocol === "http:" || url.protocol === "https:") found.push(url.toString());
    } catch {
      // Ignore text that only looks a bit like a URL.
    }
  }
  return unique(found);
}

export function buildCorpus(texts: Record<string, string>): string {
  return ["readme", "description", "pageText", "files", "packageScripts", "fileNames"]
    .map((key) => texts[key] ?? "")
    .filter((part) => part.length > 0)
    .join("\n\n")
    .slice(0, 200_000);
}

/** Why an install script is more than a normal native-addon build. */
export function networkScriptReason(script: string): string | null {
  // A mention of PowerShell or curl in a sentence is not an invocation.
  if (/(?:^|[&|;`\n]|&&|\|\|)\s*(?:curl|wget|busybox)\b/i.test(script)) return "downloads via a shell tool";
  if (/\b(?:curl|wget)\s+[^\n;]*https?:\/\//i.test(script)) return "downloads via a shell tool";
  if (/\bpowershell(?:\.exe)?\s+-/i.test(script) || /\binvoke-webrequest\b/i.test(script)) return "downloads via a shell tool";
  if (/https?:\/\//i.test(script)) return "contains a URL";
  if (/base64\s+-d|\batob\s*\(|\beval\s*\(|child_process|bash\s+-c|sh\s+-c/i.test(script)) {
    return "decodes or evaluates a payload";
  }
  return null;
}

export function bytesToText(bytes: Uint8Array): string {
  return new TextDecoder("utf-8", { fatal: false }).decode(bytes);
}

export function looksBinary(bytes: Uint8Array): boolean {
  const sample = bytes.subarray(0, 4000);
  for (const byte of sample) {
    if (byte === 0) return true;
  }
  return false;
}
