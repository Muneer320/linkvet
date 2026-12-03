import { beforeEach } from "vitest";

beforeEach(() => {
  globalThis.fetch = (async () => {
    throw new Error("unexpected network call; pass deps.fetch");
  }) as typeof fetch;
});
