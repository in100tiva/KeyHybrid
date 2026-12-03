// Guia de validade por provedor (#87). Roda com `pnpm run test`.
// @ts-expect-error sem @types/node, como no vite.config.js
import { test } from "node:test";
// @ts-expect-error sem @types/node
import assert from "node:assert/strict";
import { GUIA_VALIDADE } from "../src/lib/providers.ts";

test("guia cobre os provedores do cadastro, com link https da doc oficial, e deixa o outro de fora", () => {
  for (const p of ["openrouter", "gemini", "anthropic", "groq", "openai", "vercel", "supabase", "github"]) {
    assert.ok(GUIA_VALIDADE[p]?.onde, p);
    assert.match(GUIA_VALIDADE[p].doc, /^https:\/\//, p);
  }
  assert.equal(Object.hasOwn(GUIA_VALIDADE, "outro"), false); // sem fonte conferida, fica fora
});
