import { runHook } from "linkvet";

const chunks = [];
for await (const chunk of process.stdin) chunks.push(Buffer.from(chunk));
const code = await runHook(Buffer.concat(chunks).toString("utf8"));
process.exit(code);
