import tls from "node:tls";
import { fileURLToPath } from "node:url";

import { envVar } from "./brand.js";
import { defaultResolveHost } from "./ssrf.js";

export interface TlsInspection {
  authorized: boolean;
  authorizationError?: string;
  validFrom?: string;
  validTo?: string;
  issuer?: string;
  subjectCn?: string;
  connectError?: boolean;
}

export interface Deps {
  fetch: typeof fetch;
  now: () => Date;
  resolveHost: (hostname: string) => Promise<string[]>;
  inspectTls: (hostname: string) => Promise<TlsInspection>;
  env: NodeJS.ProcessEnv;
  rulesDir: string;
  timeoutMs: number;
}

export function defaultRulesDir(): string {
  return fileURLToPath(new URL("../rules", import.meta.url));
}

export function defaultInspectTls(hostname: string, timeoutMs: number): Promise<TlsInspection> {
  return new Promise((resolve) => {
    let settled = false;
    const done = (value: TlsInspection) => {
      if (settled) return;
      settled = true;
      resolve(value);
    };
    const socket = tls.connect({
      host: hostname,
      port: 443,
      servername: hostname,
      rejectUnauthorized: false,
      timeout: timeoutMs,
    });
    socket.once("secureConnect", () => {
      const cert = socket.getPeerCertificate();
      const issuer = cert.issuer?.O;
      const subjectCn = cert.subject?.CN;
      done({
        authorized: socket.authorized,
        authorizationError: socket.authorized ? undefined : String(socket.authorizationError ?? "unauthorized"),
        validFrom: cert.valid_from,
        validTo: cert.valid_to,
        issuer: typeof issuer === "string" ? issuer : undefined,
        subjectCn: typeof subjectCn === "string" ? subjectCn : undefined,
      });
      socket.end();
    });
    socket.once("error", (err) => {
      socket.destroy();
      done({ authorized: false, authorizationError: err.message, connectError: true });
    });
    socket.once("timeout", () => {
      socket.destroy();
      done({ authorized: false, authorizationError: "timeout", connectError: true });
    });
  });
}

export function defaultDeps(overrides: Partial<Deps> = {}): Deps {
  const env = overrides.env ?? process.env;
  const timeoutMs = overrides.timeoutMs ?? 12_000;
  return {
    fetch: overrides.fetch ?? globalThis.fetch,
    now: overrides.now ?? (() => new Date()),
    resolveHost: overrides.resolveHost ?? defaultResolveHost,
    inspectTls: overrides.inspectTls ?? ((host) => defaultInspectTls(host, timeoutMs)),
    env,
    rulesDir: overrides.rulesDir ?? (env[envVar("RULES_DIR")] || defaultRulesDir()),
    timeoutMs,
  };
}
