// Provedores conhecidos pelo cofre: valem para o cadastro manual e para a importação de .env.

// Serviços (não-IA): URL base predefinida e variável sugerida para o `kh run`
export const SERVICES: Record<string, { baseUrl: string; envVar?: string }> = {
  // OpenAI é serviço: no /v1 do gateway, provedor sem rota própria cai na OpenRouter (#17)
  openai: { baseUrl: "https://api.openai.com", envVar: "OPENAI_API_KEY" },
  vercel: { baseUrl: "https://api.vercel.com", envVar: "VERCEL_TOKEN" },
  supabase: { baseUrl: "https://api.supabase.com", envVar: "SUPABASE_ACCESS_TOKEN" },
  github: { baseUrl: "https://api.github.com", envVar: "GH_TOKEN" },
  outro: { baseUrl: "" },
};

// shortcut: só prefixos conhecidos; Vercel não tem prefixo fixo, fica manual
const PROVIDER_PREFIXES: [string, string][] = [
  ["sk-or-", "openrouter"],
  ["sk-ant-", "anthropic"],
  ["sk-proj-", "openai"],
  ["sk-svcacct-", "openai"],
  ["gsk_", "groq"],
  ["AIza", "gemini"],
  ["sbp_", "supabase"],
  ["ghp_", "github"],
  ["github_pat_", "github"],
  ["gho_", "github"],
  ["ghu_", "github"],
  ["ghs_", "github"],
  ["ghr_", "github"],
];

export function detectProvider(secret: string): string | null {
  const s = secret.trim();
  return PROVIDER_PREFIXES.find(([prefix]) => s.startsWith(prefix))?.[1] ?? null;
}

// Onde ver, no painel de cada provedor, a validade e o escopo da chave (#87). Conferido nas docs oficiais em 03/12/2026;
// provedor sem fonte conferida fica fora (o "outro" nunca entra).
export const GUIA_VALIDADE: Record<string, { onde: string; doc: string }> = {
  openrouter: {
    onde: "openrouter.ai/settings/security, aba Key safety: a coluna Risk marca a chave sem validade (No expiry) ou sem limite de gasto (No limit). A validade só se escolhe ao criar a chave.",
    doc: "https://openrouter.ai/docs/guides/overview/auth/security-settings",
  },
  anthropic: {
    onde: "platform.claude.com/settings/keys: a tabela mostra a validade de cada chave, que não muda depois de criada. O escopo (um workspace ou a organização) se escolhe ao criar.",
    doc: "https://platform.claude.com/docs/en/manage-claude/api-keys",
  },
  openai: {
    onde: "Configurações da organização › projeto › API Keys › ícone de editar: permissão All, Restricted ou Read only. A doc não fala em validade.",
    doc: "https://help.openai.com/en/articles/8867743-assign-api-key-permissions",
  },
  gemini: {
    onde: "Google AI Studio › API Keys › Add restrictions › Restrict to Gemini API only; a restrição por IP fica no Google Cloud console. A doc não fala em validade.",
    doc: "https://aistudio.google.com/docs/api-key",
  },
  groq: {
    onde: "Console › API Keys, com o projeto escolhido no topo: a chave vale só nesse projeto. A doc não fala em validade nem em permissão por chave.",
    doc: "https://console.groq.com/docs/projects",
  },
  vercel: {
    onde: "vercel.com/account/tokens: o escopo (Full Account, Team ou Project) e a validade se escolhem ao criar o token.",
    doc: "https://vercel.com/docs/accounts/access-tokens",
  },
  supabase: {
    onde: "supabase.com/dashboard/account/tokens: validade de até 1 ano, projetos ou organizações e leitura ou leitura-escrita por capacidade, escolhidos ao criar; não dá para editar depois.",
    doc: "https://supabase.com/changelog/scoped-personal-access-tokens-ga",
  },
  github: {
    onde: "Settings › Developer settings › Personal access tokens › Fine-grained tokens: a validade, os repositórios e as permissões se escolhem ao criar o token.",
    doc: "https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens",
  },
};
