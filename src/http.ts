import type { Deps } from "./deps.js";
import { bytesToText, USER_AGENT } from "./text.js";

export interface LimitedResponse {
  status: number;
  headers: Headers;
  bytes: Uint8Array;
  text: string;
  url: string;
}

const MAX_BODY = 200_000;

export async function fetchLimited(
  url: string,
  deps: Deps,
  init: RequestInit & { headers?: Record<string, string>; maxBytes?: number } = {},
): Promise<LimitedResponse> {
  const { maxBytes = MAX_BODY, ...rest } = init;
  const headers = new Headers(rest.headers);
  if (!headers.has("user-agent")) headers.set("user-agent", USER_AGENT);
  if (!headers.has("accept")) headers.set("accept", "application/json, text/plain, text/html;q=0.9, */*;q=0.1");
  const response = await deps.fetch(url, {
    ...rest,
    headers,
    redirect: rest.redirect ?? "manual",
    signal: rest.signal ?? AbortSignal.timeout(deps.timeoutMs),
  });
  const bytes = await readLimited(response, maxBytes);
  return {
    status: response.status,
    headers: response.headers,
    bytes,
    text: bytesToText(bytes),
    url,
  };
}

async function readLimited(response: Response, max: number): Promise<Uint8Array> {
  const reader = response.body?.getReader();
  if (!reader) return new Uint8Array();
  const chunks: Uint8Array[] = [];
  let total = 0;
  while (total < max) {
    const { done, value } = await reader.read();
    if (done || !value) break;
    const slice = value.byteLength + total > max ? value.slice(0, max - total) : value;
    chunks.push(slice);
    total += slice.byteLength;
    if (total >= max) {
      await reader.cancel().catch(() => undefined);
      break;
    }
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

export function parseJson(text: string): unknown {
  if (!text.trim()) return null;
  return JSON.parse(text) as unknown;
}
