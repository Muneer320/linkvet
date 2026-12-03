import { createHash } from "node:crypto";
import { appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { checkLink } from "../src/engine.ts";
import { CheckError } from "../src/errors.ts";
import { redact } from "../src/text.ts";
import { splitOf, summarize } from "./metrics.mjs";

const root = path.dirname(fileURLToPath(import.meta.url));
const cacheDir = path.join(root, "cache");
const itemsPath = path.join(root, "datasets", "items.jsonl");

const WEAK_ONLY = new Set(["package.not-found"]);

function arg(name, fallback) {
  const index = process.argv.indexOf(name);
  if (index === -1) return fallback;
  return process.argv[index + 1] ?? fallback;
}

function loadItems() {
  return readFileSync(itemsPath, "utf8")
    .split("\n")
    .filter((line) => line.trim())
    .map((line) => JSON.parse(line));
}

function loadDone(outPath) {
  if (!existsSync(outPath)) return new Set();
  const done = new Set();
  for (const line of readFileSync(outPath, "utf8").split("\n")) {
    if (!line.trim()) continue;
    try {
      done.add(JSON.parse(line).id);
    } catch {
      // A torn last line is ignored so the run can resume.
    }
  }
  return done;
}

function cacheKey(url, accept) {
  return createHash("sha256").update(`GET\n${url}\n${accept}`).digest("hex");
}

function truncatedRegistryBody(url, status, bytes) {
  if (status !== 200) return false;
  let host = "";
  try {
    host = new URL(url).hostname;
  } catch {
    return false;
  }
  if (host !== "registry.npmjs.org" && host !== "pypi.org") return false;
  if (bytes.length >= 200_000 && bytes.length < 1_500_000) {
    try {
      JSON.parse(bytes.toString("utf8"));
      return false;
    } catch {
      return true;
    }
  }
  return false;
}

function isGithubRateLimit(url, status, headers, text) {
  let host = "";
  try {
    host = new URL(String(url)).hostname;
  } catch {
    return false;
  }
  if (host !== "api.github.com") return false;
  if (status === 429) return true;
  if (status !== 403) return false;
  if (headers.get("x-ratelimit-remaining") === "0") return true;
  return /rate limit/i.test(text);
}

function cachingFetch(state) {
  mkdirSync(cacheDir, { recursive: true });
  return async (url, init = {}) => {
    const method = String(init.method ?? "GET").toUpperCase();
    const headers = new Headers(init.headers ?? {});
    const accept = headers.get("accept") ?? "";
    const key = cacheKey(String(url), accept);
    const file = path.join(cacheDir, key.slice(0, 2), `${key}.json`);
    if (method === "GET" && existsSync(file)) {
      const stored = JSON.parse(readFileSync(file, "utf8"));
      const storedBytes = Buffer.from(stored.body, "base64");
      if (!truncatedRegistryBody(String(url), stored.status, storedBytes)) {
        state.cacheHits += 1;
        const storedText = storedBytes.toString("utf8");
        if (isGithubRateLimit(url, stored.status, new Headers(stored.headers), storedText)) state.rateLimited = true;
        return new Response(storedBytes, { status: stored.status, headers: stored.headers });
      }
    }
    const response = await globalThis.fetch(url, init);
    const bytes = Buffer.from(await response.arrayBuffer());
    const text = bytes.toString("utf8");
    const rateLimited = isGithubRateLimit(url, response.status, response.headers, text);
    if (rateLimited) state.rateLimited = true;
    if (method === "GET" && !rateLimited && response.status !== 408) {
      mkdirSync(path.dirname(file), { recursive: true });
      const storedHeaders = {};
      response.headers.forEach((value, keyName) => {
        storedHeaders[keyName] = value;
      });
      writeFileSync(file, JSON.stringify({ status: response.status, headers: storedHeaders, body: bytes.toString("base64") }));
    }
    state.cacheMisses += 1;
    return new Response(bytes, { status: response.status, headers: response.headers });
  };
}

function signalsOf(report) {
  return (report.signals ?? report.evidence ?? [])
    .filter((item) => item.level === "risk")
    .map((item) => ({
      id: item.id,
      weight: item.weight ?? 0,
      title: item.title,
      detail: redact(String(item.detail ?? "")).slice(0, 180),
    }));
}

async function scoreOne(item) {
  const state = { rateLimited: false, cacheHits: 0, cacheMisses: 0 };
  const started = Date.now();
  try {
    const report = await checkLink(item.target, {
      fetch: cachingFetch(state),
      env: {},
      timeoutMs: 20_000,
    });
    if (state.rateLimited) {
      return { status: "skipped", skipReason: "github-rate-limit", ms: Date.now() - started, cache: state };
    }
    const signals = signalsOf(report);
    const substantive = signals.some((signal) => !WEAK_ONLY.has(signal.id) && signal.weight > 0);
    return {
      status: "scored",
      verdict: report.verdict,
      risk: report.risk,
      substantive,
      signals,
      notes: (report.notes ?? []).slice(0, 6).map((note) => redact(note).slice(0, 180)),
      ms: Date.now() - started,
      cache: { hits: state.cacheHits, misses: state.cacheMisses },
    };
  } catch (err) {
    const code = err instanceof CheckError ? err.code : "network";
    let skipReason = code;
    if (state.rateLimited || code === "rate-limit") skipReason = "github-rate-limit";
    else if (code === "not-found") skipReason = "not-found";
    else if (code === "upstream") skipReason = "upstream";
    else if (code === "usage") skipReason = "usage";
    else skipReason = "network";
    return {
      status: "skipped",
      skipReason,
      error: redact(err instanceof Error ? err.message : String(err)).slice(0, 240),
      ms: Date.now() - started,
    };
  }
}

async function pool(items, width, worker) {
  let cursor = 0;
  async function run() {
    for (;;) {
      const index = cursor;
      cursor += 1;
      if (index >= items.length) return;
      await worker(items[index], index);
    }
  }
  await Promise.all(Array.from({ length: width }, () => run()));
}

async function runPhase(items, width, outPath, done, githubStop) {
  let finished = 0;
  await pool(items, width, async (item) => {
    if (done.has(item.id)) return;
    if (item.category === "repo" && githubStop.blocked) {
      append(outPath, { ...base(item), status: "skipped", skipReason: "github-rate-limit", ms: 0 });
      done.add(item.id);
      return;
    }
    const result = await scoreOne(item);
    if (item.category === "repo" && result.skipReason === "github-rate-limit") githubStop.blocked = true;
    append(outPath, { ...base(item), ...result });
    done.add(item.id);
    finished += 1;
    if (finished % 20 === 0) {
      process.stdout.write(`  ${item.category} ${finished}/${items.length} ${item.target.slice(0, 72)}\n`);
    }
  });
}

function base(item) {
  return {
    id: item.id,
    split: splitOf(item.id),
    label: item.label,
    category: item.category,
    ecosystem: item.ecosystem,
    target: item.target,
    source: item.source,
  };
}

function append(outPath, row) {
  appendFileSync(outPath, JSON.stringify(row) + "\n");
}

function readRows(outPath) {
  return readFileSync(outPath, "utf8")
    .split("\n")
    .filter((line) => line.trim())
    .map((line) => JSON.parse(line));
}

async function main() {
  const outPath = path.resolve(arg("--out", path.join(root, "results", "before.jsonl")));
  mkdirSync(path.dirname(outPath), { recursive: true });
  const items = loadItems();
  const done = loadDone(outPath);
  const githubStop = { blocked: false };
  const phases = [
    { name: "package", width: 8, items: items.filter((item) => item.category === "package") },
    { name: "url", width: 5, items: items.filter((item) => item.category === "url") },
    { name: "repo", width: 1, items: items.filter((item) => item.category === "repo") },
  ];
  for (const phase of phases) {
    const pending = phase.items.filter((item) => !done.has(item.id)).length;
    process.stdout.write(`${phase.name}: ${pending} pending of ${phase.items.length}\n`);
    await runPhase(phase.items, phase.width, outPath, done, githubStop);
  }
  const rows = readRows(outPath);
  const summary = summarize(rows);
  const summaryPath = outPath.replace(/\.jsonl$/, ".summary.json");
  writeFileSync(summaryPath, JSON.stringify(summary, null, 2) + "\n");
  const test = summary.metrics.test;
  process.stdout.write(
    `test flagged precision=${test.all.flagged.precision} recall=${test.all.flagged.recall} fpr=${test.all.flagged.fpr}\n`,
  );
  process.stdout.write(`wrote ${summaryPath}\n`);
}

await main();
