import { PRODUCT_NAME } from "./brand.js";
import { checkLink } from "./engine.js";
import { CheckError, errorMessage } from "./errors.js";
import { extractTargetsFromShell } from "./shell.js";
import type { Deps } from "./deps.js";

export interface HookOptions {
  deps?: Partial<Deps>;
  stderr?: (chunk: string) => void;
}

/** Claude Code PreToolUse helper. Exit 2 blocks a high-risk clone or install. Transport errors do not block. */
export async function runHook(stdin: string, options: HookOptions = {}): Promise<number> {
  const stderr = options.stderr ?? ((chunk) => process.stderr.write(chunk));
  let command = "";
  try {
    const payload = stdin.trim() ? JSON.parse(stdin) as { tool_input?: { command?: string; cmd?: string } } : {};
    command = payload.tool_input?.command || payload.tool_input?.cmd || "";
  } catch {
    stderr(`${PRODUCT_NAME} hook: could not parse stdin, allowing the command\n`);
    return 0;
  }
  const targets = extractTargetsFromShell(command);
  if (targets.length === 0) return 0;
  let blocked = false;
  for (const target of targets) {
    try {
      const report = await checkLink(target, options.deps);
      if (report.verdict === "high") {
        blocked = true;
        stderr(`${PRODUCT_NAME} blocked a high-risk target (${report.risk}/100): ${report.target.label}\n${report.summary}\n`);
        for (const signal of report.signals.slice(0, 8)) stderr(`- ${signal.id}: ${signal.detail}\n`);
      } else if (report.verdict === "suspicious") {
        stderr(`${PRODUCT_NAME} warning: ${report.target.label} is suspicious (${report.risk}/100). ${report.summary}\n`);
      }
    } catch (err) {
      const message = err instanceof CheckError ? err.message : errorMessage(err);
      stderr(`${PRODUCT_NAME} hook could not check ${target}: ${message}\nAllowing the command because the check did not finish. Re-run \`${PRODUCT_NAME}\` yourself if this should block.\n`);
    }
  }
  return blocked ? 2 : 0;
}
