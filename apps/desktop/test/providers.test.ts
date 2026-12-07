// Guia de validade por provedor (#87) e autenticação customizada de serviço (#105). Roda com `pnpm run test`.
// @ts-expect-error sem @types/node, como no vite.config.js
import { test } from "node:test";
// @ts-expect-error sem @types/node
import assert from "node:assert/strict";
// @ts-expect-error sem @types/node
import { readFileSync } from "node:fs";
import {
  GUIA_VALIDADE,
  SERVICES,
  authDoProvedor,
  authParaEnviar,
  cabecalhoAuthPermitido,
  detectProvider,
  erroDeAuth,
  prefixoAuthSeguro,
} from "../src/lib/providers.ts";
import { planImport } from "../src/lib/envImport.ts";

test("guia cobre os provedores do cadastro, com link https da doc oficial, e deixa o outro de fora", () => {
  for (const p of ["openrouter", "gemini", "anthropic", "groq", "openai", "vercel", "supabase", "github", "plane"]) {
    assert.ok(GUIA_VALIDADE[p]?.onde, p);
    assert.match(GUIA_VALIDADE[p].doc, /^https:\/\//, p);
  }
  assert.equal(Object.hasOwn(GUIA_VALIDADE, "outro"), false); // sem fonte conferida, fica fora
});

// Autenticação customizada da chave de serviço (#105). Valores de chave falsos e curtos de propósito.
test("o Plane é serviço com X-API-Key e sem prefixo, e a chave plane_api_ é reconhecida", () => {
  assert.deepEqual(SERVICES.plane, {
    baseUrl: "https://api.plane.so",
    envVar: "PLANE_API_KEY",
    authHeader: "X-API-Key",
    authPrefix: "",
  });
  assert.equal(detectProvider("  plane_api_teste-0001 "), "plane");
  assert.deepEqual(authDoProvedor("plane"), { cabecalho: "X-API-Key", prefixo: "" });
  // quem não tem predefinição fica vazio, e vazio é o padrão do gateway
  for (const p of ["github", "outro", "openrouter", "constructor"]) {
    assert.deepEqual(authDoProvedor(p), { cabecalho: "", prefixo: "" }, p);
  }
});

test("o cabeçalho segue a mesma regra do gateway (guard.go, isAllowedAuthHeader)", () => {
  for (const ok of ["X-API-Key", "x-goog-api-key", "Authorization", "apikey", "a".repeat(64)]) {
    assert.equal(cabecalhoAuthPermitido(ok), true, ok);
  }
  const negados = [
    "Host",
    "content-length",
    "Transfer-Encoding",
    "Connection",
    "TE",
    "Trailer",
    "Upgrade",
    "Content-Encoding",
    "Expect",
    "Forwarded",
    "Proxy-Authorization",
    "X-Forwarded-For",
    "X-KeyHybrid-Token",
    "x-keyhybrid-outro",
  ];
  const malformados = ["", "X API Key", "X-API-Key:", "X_API_Key", " X-API-Key", "X-API-Key\n", "chavé", "a".repeat(65)];
  for (const ruim of [...negados, ...malformados]) {
    assert.equal(cabecalhoAuthPermitido(ruim), false, JSON.stringify(ruim));
  }
});

test("o prefixo não leva quebra de linha nem byte nulo", () => {
  for (const ok of ["", "Bearer ", "Token ", "Basic "]) assert.equal(prefixoAuthSeguro(ok), true, JSON.stringify(ok));
  for (const ruim of ["Bearer \n", "a\rb", "a\0b", "Bearer \r\nX-Outro: 1"]) {
    assert.equal(prefixoAuthSeguro(ruim), false, JSON.stringify(ruim));
  }
});

test("a tela recusa o par inválido antes de falar com o gateway", () => {
  assert.equal(erroDeAuth("", ""), ""); // padrão do gateway
  assert.equal(erroDeAuth("X-API-Key", ""), "");
  assert.equal(erroDeAuth("  Authorization  ", "Token "), "");
  for (const ruim of ["Host", "X-KeyHybrid-Token", "Proxy-Authorization", "X-Forwarded-For", "X API Key", "X-API-Key:"]) {
    assert.equal(erroDeAuth(ruim, ""), "Cabeçalho não permitido.", ruim);
  }
  assert.equal(erroDeAuth("X-API-Key", "Bearer \n"), "Prefixo inválido.");
  // o gateway ignoraria o prefixo e salvaria Bearer: a tela avisa em vez de salvar outra coisa
  assert.equal(erroDeAuth("   ", "Token "), "Prefixo pede cabeçalho.");
});

test("cabeçalho vazio não manda nada; preenchido manda o nome aparado e o prefixo intacto", () => {
  const nada = { authHeader: null, authPrefix: null };
  assert.deepEqual(authParaEnviar("github", "", ""), nada);
  assert.deepEqual(authParaEnviar("outro", "   ", "Token "), nada); // o gateway ignoraria o prefixo
  assert.deepEqual(authParaEnviar("plane", " X-API-Key ", ""), { authHeader: "X-API-Key", authPrefix: "" });
  // o espaço final do prefixo vai junto: "Bearer " e "Bearer" não são a mesma coisa
  assert.deepEqual(authParaEnviar("outro", "Authorization", "Token "), { authHeader: "Authorization", authPrefix: "Token " });
  assert.deepEqual(authParaEnviar("outro", "X-Chave", " x "), { authHeader: "X-Chave", authPrefix: " x " });
  // chave de IA não tem cabeçalho próprio
  assert.deepEqual(authParaEnviar("openrouter", "X-API-Key", ""), nada);
});

test("PLANE_API_KEY importada do .env sai com o X-API-Key do cadastro, não com Authorization: Bearer", () => {
  const { rows } = planImport("PLANE_API_KEY=plane_api_teste-0002\nGH_TOKEN=ghp_teste-github-0003", []);
  const plane = rows.find((r) => r.provider === "plane");
  assert.equal(plane?.kind, "service");
  assert.equal(plane?.baseUrl, "https://api.plane.so");
  // é assim que a tela monta o pedido de cada linha importada
  const enviar = (provider: string) => {
    const auth = authDoProvedor(provider);
    return authParaEnviar(provider, auth.cabecalho, auth.prefixo);
  };
  assert.deepEqual(enviar("plane"), { authHeader: "X-API-Key", authPrefix: "" });
  assert.deepEqual(enviar("github"), { authHeader: null, authPrefix: null });
  // o nome da variável basta quando o valor não tem o prefixo plane_api_
  assert.equal(planImport("PLANE_API_KEY=teste-sem-prefixo-0004", []).rows[0]?.provider, "plane");
});

test("os dois pedidos de gravação da tela (cadastro e importação) levam o cabeçalho e o prefixo", () => {
  const src = readFileSync(new URL("../src/routes/+page.svelte", import.meta.url), "utf8");
  // cada invoke("save_vault_key", {...}) vai até o primeiro "});"
  const pedidos = src.split('invoke("save_vault_key"').slice(1).map((resto: string) => resto.slice(0, resto.indexOf("});")));
  assert.equal(pedidos.length, 2);
  for (const pedido of pedidos) assert.match(pedido, /\.\.\.authParaEnviar\(/);
});
