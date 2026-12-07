# Uso — Gateway local

Como usar o KeyHybrid nos seus projetos, agentes e CLIs. Para instalação, veja [INSTALL.md](INSTALL.md).

## Configuração

Depois de salvar uma chave (ex.: `openrouter`) na interface, o KeyHybrid gera o token virtual **`kh-openrouter`**.

- **Base URL:** `http://127.0.0.1:8090/v1`
- **API key:** `kh-openrouter`

Funciona em qualquer SDK compatível com a API da OpenAI — basta trocar a base URL e a chave.

### Autenticação do `/v1/*`

Vale para todas as rotas `/v1` (chat, `/v1/models`, áudio e vídeo):

- **`Authorization: Bearer kh-<alias>`** de uma chave de IA cadastrada passa sem o token local (compatibilidade com clientes OpenAI). `kh-default` usa a chave ativa.
- **`kh-<alias>` que não existe** responde `404` com a lista dos aliases de IA cadastrados: `{"error": "alias <x> não cadastrado no KeyHybrid", "aliases": [...]}`. Nunca cai na chave ativa.
- **Qualquer outro caso** (outro Bearer, sem `Authorization`, só `X-Provider`) exige o token local em `X-KeyHybrid-Token` (ou como Bearer); sem ele, `401`. Com o token, vale a chave ativa ou o `X-Provider`.
- O campo `"alias"` no JSON do chat também precisa existir, senão `404` com a mesma lista.

## Chat / Completions

O endpoint `/v1/chat/completions` suporta **múltiplos provedores** nativamente (`anthropic`, `gemini`, `groq`, `openai`, `openrouter`).

### 1. Seleção de Provedor

Você pode selecionar o provedor de três formas, com a seguinte precedência:
1. **Pelo header `X-Provider`:** ex.: `-H "X-Provider: anthropic"`
2. **Pelo prefixo no model ID:** ex.: `"model": "anthropic/claude-3-5-sonnet"`, `"model": "groq/llama-3.3-70b-versatile"`, `"model": "gemini/gemini-2.0-flash"`
3. **Pelo token virtual de alias:** ex.: `Authorization: Bearer kh-anthropic`
4. **Fallback padrão (default):** Sem prefixo, header nem alias (ou com `kh-default`), o gateway envia para o provedor ativo (`active: true`) no cofre (ex.: OpenRouter). Alias explícito que não existe dá `404`, nunca o provedor ativo.

### 2. Conversando com a Anthropic pelo SDK oficial da OpenAI

O gateway traduz automaticamente o dialeto da OpenAI para a API nativa da Anthropic (`/v1/messages`), incluindo mensagens de sistema, alternância de turnos, contagem de tokens e streaming SSE.

```python
from openai import OpenAI

client = OpenAI(
    base_url="http://127.0.0.1:8090/v1",
    api_key="kh-default", # ou kh-anthropic
)

response = client.chat.completions.create(
    model="anthropic/claude-3-5-sonnet",
    messages=[
        {"role": "system", "content": "Você é um assistente técnico."},
        {"role": "user", "content": "Explique o funcionamento do KeyHybrid."}
    ],
    temperature=0.7,
)

print(response.choices[0].message.content)
```

Ou com streaming em tempo real:

```python
stream = client.chat.completions.create(
    model="anthropic/claude-3-5-sonnet",
    messages=[{"role": "user", "content": "Escreva um poema curto sobre segurança."}],
    stream=True,
)

for chunk in stream:
    if chunk.choices[0].delta.content:
        print(chunk.choices[0].delta.content, end="", flush=True)
```

### 3. Chamada via cURL

```bash
curl http://127.0.0.1:8090/v1/chat/completions \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer kh-openrouter" \
  -d '{
    "model": "anthropic/claude-3-5-sonnet",
    "messages": [
      {"role": "user", "content": "Explique a arquitetura Zero-Knowledge do KeyHybrid."}
    ]
  }'
```

## Listagem de Modelos (`/v1/models`)

O endpoint `GET /v1/models` agrega automaticamente todos os modelos disponíveis nos provedores configurados e habilitados no seu cofre:

```bash
curl http://127.0.0.1:8090/v1/models \
  -H "Authorization: Bearer kh-default"
```

A resposta retorna a lista no padrão OpenAI contendo os IDs prefixados (ex.: `anthropic/claude-3-5-sonnet`, `gemini/gemini-2.0-flash`, `groq/llama-3.3-70b-versatile`) e os modelos do provedor default também sem prefixo.

## Text-to-Speech

```bash
curl http://127.0.0.1:8090/v1/audio/speech \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer kh-openrouter" \
  -d '{
    "model": "elevenlabs/eleven-v4-turbo",
    "input": "Cofre KeyHybrid operacional, chefe.",
    "voice": "alice",
    "response_format": "mp3"
  }' --output resposta.mp3
```

## Geração de vídeo (assíncrona)

```bash
curl http://127.0.0.1:8090/v1/videos \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer kh-openrouter" \
  -d '{
    "model": "heygen/heygen-video-1",
    "prompt": "Apresentador em estúdio futurista falando sobre cibersegurança."
  }'
```

## Chaves de serviço (Vercel, Supabase, GitHub…)

Para APIs que não são de IA, escolha no seletor **Provedor** um item do grupo **Serviços** (na API, `kind: "service"`), informando alias e URL base (`https://`). O segredo não sai do KeyHybrid.

**Proxy:**

```bash
curl -H "X-KeyHybrid-Token: $(cat ~/.keyhybrid/.cli.token)" \
  http://127.0.0.1:8090/proxy/<alias>/v9/projects
```

**`kh run`** injeta a variável só no processo filho, para CLIs que não aceitam trocar a URL da API:

```bash
kh run --env VERCEL_TOKEN=<alias> -- vercel deploy
```

Fora de terminal (agente, pipe, log) o segredo sai mascarado como `****`; em terminal interativo a saída passa direto.

O agente usa só o `~/.keyhybrid/.cli.token` (proxy, `/v1`). O `kh run` lê sozinho o `~/.keyhybrid/.reveal.token`, o único aceito no `/api/keyhybrid/reveal`; nunca passe esse arquivo a um agente nem o use no proxy. Os dois mudam a cada boot do gateway: depois de atualizar o KeyHybrid, reinicie o gateway antes do primeiro `kh run`.

**`kh list`** mostra os aliases cadastrados, para o agente saber o que pode pedir ao `kh run` sem abrir o app:

```bash
kh list          # tabela: ALIAS, TIPO (IA/serviço), PROVEDOR, MODELO PADRÃO, AVISO
kh list --json   # [{"alias":"openrouter","kind":"ai","provider":"openrouter","default_model":"openrouter/auto","dias_sem_uso":3,"expira_em":"2027-01-31","aviso":""}, …]
```

Usa o token local (`~/.keyhybrid/.cli.token`) e o mesmo `KH_GATEWAY` do `kh run`. Nunca mostra segredo, máscara, token virtual, URL base nem cabeçalho de autenticação; em chave de serviço, `default_model` vem vazio.

`dias_sem_uso` conta os períodos inteiros de 24 h desde o último uso registrado da chave pelo gateway ou desde a última gravação dela (cadastro, edição ou rotação), o que for mais recente. O horário gravado é o do primeiro uso de cada dia (UTC), então a conta pode sair um dia acima do tempo real desde a última chamada. Contam como uso a revelação (`kh run` e clientes que guardam o segredo em cache, inclusive a resposta 304) e as chamadas pelo `/v1` e pelo proxy. O `/v1/models` não conta. Revelar um namespace inteiro conta como uso de todas as chaves dele. Nas chaves que já existiam, a contagem começa na atualização para esta versão. No `kh list --json` o campo vem sempre, com `null` quando o gateway é anterior a esta versão ou não aceitou o token. A tabela do `kh list` não mostra a contagem; ela aparece na coluna AVISO a partir de 30 dias.

**Validade e escopo da chave no provedor.** `expira_em` (AAAA-MM-DD) e `escopo_provedor` (até 200 caracteres) descrevem a chave NO PROVEDOR, não o token do KeyHybrid. O KeyHybrid só avisa: não consulta o provedor e não recusa a chave vencida. Não confunda com `scopes`/`expires_at` dos `kh_st_`, que o gateway aplica. O `aviso` aparece quando a chave vence em até 7 dias, já venceu ou está sem uso há 30 dias ou mais, no fuso local do gateway. A edição vai por `POST /api/keyhybrid/keys/<id>/meta` com `{"expira_em":…,"escopo_provedor":…}`, com o token local (ou `kh_st_` com `write`). O corpo substitui os dois campos: campo ausente ou vazio limpa, então mande sempre os dois. O escopo não pode conter a própria chave quando ela tem 16 caracteres ou mais; chave mais curta não é comparada, para a recusa não servir de teste de palpite. A rota aceita até 6 edições por minuto por chave; acima disso responde 429. Girar a chave pelo cadastro não zera a validade: atualize-a. O `kh list` não mostra o escopo. Limite: quem tem o token local (ou um `kh_st_` com `write`) também edita e pode apagar o aviso. Ficam na auditoria como `keys.meta` as edições e as recusas de token, permissão, validação e limite; JSON inválido e chave inexistente não ficam.

No app desktop, o botão **validade** na linha da chave abre a edição dos dois campos sem ativar a chave e mostra onde ver a validade e o escopo no painel de cada provedor conhecido (OpenRouter, Anthropic, OpenAI, Gemini, Groq, Vercel, Supabase, GitHub e Plane), com o link da doc oficial. O `aviso` aparece como ⚠ na linha da chave e no rodapé. Gateway anterior a esta rota responde 404, e o app mostra o erro.

### `kh run --proxy`

Com `--proxy NOME_URL=<alias>[/caminho]`, o comando filho usa a chave de serviço sem receber o segredo. `NOME_URL` recebe `http://127.0.0.1:8090/proxy/<alias>[/caminho]`. A variável da chave (o `-e` ou `--fd` do mesmo alias, obrigatório) recebe um token escopado (`kh_st_…`) só com `proxy`, restrito a esses aliases e ao namespace do `-n`. O token vale 24 h e é revogado quando o comando termina. Exige `KH_GATEWAY` `http://` em loopback (o padrão) e o token local, e só atende chave `kind: "service"`. A chave de IA cadastrada para o `/v1` não serve no `/proxy`: cadastre a mesma chave de novo como serviço, com outro alias.

```bash
kh run --proxy OPENAI_BASE_URL=openai/v1 -e OPENAI_API_KEY=openai -- python app.py
```

**Ordem de preferência para agentes:**

1. `/proxy/<alias>` chamado direto, com o token local (com `--require-scoped-tokens`, com um `kh_st_` de escopo `proxy`): o segredo não entra em processo nenhum.
2. `/v1` com `kh-<alias>`, para chave de IA no dialeto da OpenAI.
3. `kh run --proxy`, para CLI que aceita trocar a URL base (tabela abaixo).
4. `kh run` sem `--proxy`, só para CLI que não aceita: o segredo entra no ambiente do filho.

Sem `--proxy`, o `kh run` avisa no stderr quando entrega ao comando o segredo de uma chave de serviço, com o `--proxy NOME_URL=<alias>` a acrescentar. O aviso não muda o comando nem o código de saída. Ele não aparece para chave de IA ou de segredo, para os provedores `github` e `vercel` (sem URL base, na tabela), nem quando a listagem não aceita o token local (por exemplo, com `KH_TOKEN` ou `KEYHYBRID_TOKEN` definidos), nem com `KH_GATEWAY` `unix://` ou `https://`, que o `--proxy` não aceita.

**Por provedor** (conferido na documentação oficial em 03/12/2026; o que não está aqui não foi conferido):

| CLI ou SDK | Alias de serviço | `--proxy` | Variável da chave → cabeçalho | Fonte |
| --- | --- | --- | --- | --- |
| OpenAI, SDK Python `openai` | `https://api.openai.com`, cabeçalho padrão (`Authorization: Bearer`): o item `openai` do app | `OPENAI_BASE_URL=<alias>/v1` | `OPENAI_API_KEY` → `Authorization: Bearer` | [openai-python](https://github.com/openai/openai-python), [API](https://developers.openai.com/api/reference/overview) |
| Anthropic, CLI `claude` | `https://api.anthropic.com`, `auth_header` `x-api-key` (cadastro abaixo) | `ANTHROPIC_BASE_URL=<alias>` (sem `/v1`) | `ANTHROPIC_AUTH_TOKEN` → `Authorization: Bearer`, ou `ANTHROPIC_API_KEY` → `x-api-key` (no modo interativo a CLI pede aprovação uma vez) | [gateway](https://code.claude.com/docs/en/llm-gateway-connect), [API](https://platform.claude.com/docs/en/api/overview) |
| Anthropic, SDK Python `anthropic` | o mesmo alias | `ANTHROPIC_BASE_URL=<alias>` | `ANTHROPIC_API_KEY` | [SDK Python](https://platform.claude.com/docs/en/cli-sdks-libraries/sdks/python) |
| Gemini CLI `gemini` (chave da API) | `https://generativelanguage.googleapis.com`, `auth_header` `x-goog-api-key` | `GOOGLE_GEMINI_BASE_URL=<alias>` (sem versão: o SDK `@google/genai` acrescenta) | `GEMINI_API_KEY` → `x-goog-api-key` | [configuração](https://geminicli.com/docs/reference/configuration/), [API](https://aistudio.google.com/api-reference), [cabeçalho no SDK](https://github.com/googleapis/js-genai/blob/main/src/node/_node_auth.ts), [versão na URL](https://github.com/googleapis/js-genai/blob/main/src/_api_client.ts) |
| GitHub CLI `gh` | só `kh run`: `GH_HOST` recebe só o nome do host | — | `GH_TOKEN` | [variáveis do gh](https://cli.github.com/manual/gh_help_environment) |
| Vercel CLI `vercel` | só `kh run`: nenhuma opção global troca a URL da API | — | `VERCEL_TOKEN` | [opções globais](https://vercel.com/docs/cli/global-options) |

Com o alias em `x-api-key` ou `x-goog-api-key`, o gateway aceita o `kh_st_` tanto em `Authorization: Bearer` quanto nesse cabeçalho, apaga o `kh_st_` e manda a chave real no cabeçalho do alias. A Gemini CLI só aceita `http://` em `localhost`, `127.0.0.1` ou `[::1]`, e o gateway padrão atende.

**Cadastro de alias com `x-api-key` ou `x-goog-api-key`.** No app, escolha um item do grupo **Serviços** e preencha **Cabeçalho** (ex.: `x-api-key`) e, se a API pedir, **Prefixo**; os dois vazios significam `Authorization: Bearer` ([#105](https://github.com/in100tiva/KeyHybrid/issues/105)). Sem o app, o cadastro é pela API. O segredo é lido sem eco e segue pelo stdin do `curl`, fora da linha de comando e do histórico (bash):

```bash
read -rs -p 'Chave: ' K; echo
printf '{"alias":"anthropic-svc","kind":"service","base_url":"https://api.anthropic.com","auth_header":"x-api-key","auth_prefix":"","secret_key":"%s"}' "$K" |
  curl -sS --noproxy '*' -o /dev/null -w '%{http_code}\n' -X POST http://127.0.0.1:8090/api/keyhybrid/keys \
    -H @<(printf 'X-KeyHybrid-Token: %s\n' "$(cat ~/.keyhybrid/.cli.token)") -H 'Content-Type: application/json' --data-binary @-
unset K
```

O `printf` é builtin do bash, então nem o segredo nem o token local aparecem na lista de processos. Para o Gemini, troque `base_url` por `https://generativelanguage.googleapis.com` e `auth_header` por `x-goog-api-key`. A resposta `200` indica que a chave foi gravada. Se o alias já existe no namespace, a chave dele é substituída sem confirmação: confira antes com `kh list`. Não use esta receita para chave com `"` ou `\`: o JSON pode sair inválido (`400`) ou ser gravado com outro valor.

**Já tem um `kh_st_`?** Se o agente recebeu um `kh_st_` com escopo `proxy` em `KH_TOKEN`, o `kh run --proxy` recusa com saída 2, porque ele emite o token do filho com o token local. Nesse caso, defina você mesmo a URL e a chave: `p="${NO_PROXY:-$no_proxy}" q="${no_proxy:-$NO_PROXY}"; NO_PROXY="${p:+$p,}127.0.0.1,localhost,::1" no_proxy="${q:+$q,}127.0.0.1,localhost,::1" OPENAI_BASE_URL=http://127.0.0.1:8090/proxy/openai/v1 OPENAI_API_KEY="$KH_TOKEN" python app.py`. O `NO_PROXY` (e o `--noproxy '*'` do cadastro) impede que um `http_proxy` da shell receba em claro o token e o corpo da chamada. O comando acrescenta o loopback ao valor que a shell já tinha e, se só uma das duas variáveis existe, copia o valor dela para a outra, como o `kh run --proxy` faz no filho. Se o valor já é `*`, não mexa: o `*` só vale sozinho. O gateway aceita o `kh_st_` em `Authorization: Bearer`, em `X-KeyHybrid-Token` e no cabeçalho de autenticação do alias ([SECURITY.md](../SECURITY.md#token-escopado-no-proxy)).

**Teto:** cada chamada ao `/proxy` dura no máximo 5 minutos, igual ao `/v1`, e uma resposta em streaming mais longa é cortada. Um comando filho que passe de 24 h recebe `401` (token expirado).

## Agentes em VM remota

Para um agente que roda fora da sua máquina (VM de nuvem, Antigravity, CI) usar uma API sem receber a chave dela ([#105](https://github.com/in100tiva/KeyHybrid/issues/105)). O gateway fica numa máquina sua. O agente recebe só a URL do `/proxy` e um token escopado, que você limita a um alias, a verbos e a prefixos de rota, e revoga quando quiser. A chave real nunca vai para a VM. O exemplo usa o [Plane](https://developers.plane.so/api-reference/introduction), que autentica com `X-API-Key`.

**1. Cadastre a chave como serviço.** No app, escolha **plane** no grupo **Serviços**: a URL base (`https://api.plane.so`) e o campo **Cabeçalho** (`X-API-Key`, com **Prefixo** vazio) já vêm preenchidos. Para outra API, escolha um serviço e preencha **Cabeçalho** e **Prefixo** à mão; os dois vazios significam `Authorization: Bearer`. Plane self-hosted: troque a URL base.

**2. Suba o gateway com a superfície remota mínima.** Escolha uma das duas formas:

```bash
# (a) Proxy reverso HTTP na mesma máquina, com o gateway só em loopback
keyhybrid-server serve --http=127.0.0.1:8090 --allowed-hosts=kh.exemplo.com --remote-minimal

# (b) TLS no próprio gateway (Linux/macOS). O Unix socket é por onde você administra: nesta forma nada atende em 127.0.0.1:8090.
#     Acrescente --tls-client-ca=/caminho/ca.pem para exigir certificado de cliente (mTLS)
keyhybrid-server serve --http=0.0.0.0:8443 --tls-cert=/caminho/cert.pem --tls-key=/caminho/chave.pem \
  --unix-socket="$HOME/.keyhybrid/gateway.sock" --allowed-hosts=kh.exemplo.com --remote-minimal
```

As mesmas opções existem como variáveis: `KEYHYBRID_ALLOWED_HOSTS`, `KEYHYBRID_REMOTE_MINIMAL=1`, `KEYHYBRID_UNIX_SOCKET`, `KEYHYBRID_TLS_CERT`, `KEYHYBRID_TLS_KEY`, `KEYHYBRID_TLS_CLIENT_CA`. Na forma (b), os exemplos abaixo valem com a porta: `https://kh.exemplo.com:8443`.

Com `--remote-minimal`, um pedido que não nasce na máquina do gateway:

- só alcança `/proxy/*`, `/v1/*`, `GET /api/keyhybrid/keys` (listagem sem segredo), `/api/health` e `/api/keyhybrid/health`; cadastro, `/reveal`, tokens, auditoria e as demais rotas do gateway (`/api/keyhybrid/*`, `/api/ai/proxy/chat`) respondem `403`, com qualquer token;
- em `/proxy`, `/v1` e na listagem só entra com token escopado `kh_st_…`: o `.cli.token` e o `kh-<alias>` sozinho são recusados com `401`. O health responde sem token, como já fazia.

"Nasce na máquina" quer dizer `Host` de loopback, nenhum cabeçalho de encaminhamento (`Forwarded`, `Via`, `X-Forwarded-*`, `X-Real-IP`, `True-Client-IP`, `CF-Connecting-IP`) e conexão por Unix socket ou por TCP vindo de loopback. Na dúvida, o pedido é tratado como de fora. Na forma (a), `http://127.0.0.1:8090` e o app continuam como antes. Em Docker com porta publicada, todo pedido chega pela rede do container e conta como de fora: administre com `docker exec`.

`--allowed-hosts` sem `--remote-minimal` continua funcionando como antes (o gateway avisa no boot): as rotas administrativas atendem pelo host extra, protegidas só pelo `.cli.token`. `--require-scoped-tokens` é outra coisa: exige `kh_st_` em `/v1` e `/proxy` também para quem está na máquina, e fecha a listagem sem token (com o `.cli.token` ela segue respondendo).

**O que pode ficar na frente do gateway na forma (a).** Só um proxy HTTP que **sempre acrescenta um cabeçalho de encaminhamento** (`X-Real-IP`, `X-Forwarded-For`) a cada pedido. Quem está de fora escolhe o `Host` que quiser; atrás de um proxy na mesma máquina toda conexão chega de loopback, e o que separa o pedido de fora é esse cabeçalho. Por isso **não servem** com `--remote-minimal`: túnel TCP ou terminador de TLS que só repassa bytes (`ssh -R`, stunnel, socat, nginx `stream`, HAProxy `mode tcp`) e proxy HTTP que não acrescenta o cabeçalho. Com eles, um pedido de fora com `Host: 127.0.0.1` passa por local. Nesses casos use a forma (b). No nginx:

```nginx
location / {
    proxy_pass       http://127.0.0.1:8090;
    proxy_set_header Host      $host;
    proxy_set_header X-Real-IP $remote_addr;
}
```

O `X-Real-IP` é o que fecha; o `Host $host` mantém o nome público, que o padrão do nginx trocaria pelo endereço do gateway.

**3. Crie o token do agente**, na máquina do gateway (na forma (b), com `KH_GATEWAY="unix://$HOME/.keyhybrid/gateway.sock"` na frente deste comando e do `kh token revoke`):

```bash
kh token create --name agente-vm --scopes proxy --aliases plane \
  --read-only --paths /api/v1/workspaces/minha-equipe --rpm 60 --expires-at 2027-01-31T00:00:00Z
```

- `--read-only` equivale a `--methods GET,HEAD`; `--methods` aceita `GET`, `HEAD`, `POST`, `PUT`, `PATCH` e `DELETE`. Verbo fora da lista dá `403`, inclusive quando pedido por `X-HTTP-Method-Override`, `X-HTTP-Method`, `X-Method-Override` ou `_method` na query. O `OPTIONS` o gateway responde sozinho (`204`) e nunca segue ao provedor.
- `--paths` limita o caminho depois de `/proxy/<alias>` a esses prefixos, por segmento inteiro: `/api/v1/workspaces/minha-equipe` libera `…/minha-equipe` e `…/minha-equipe/projects`, e não `…/minha-equipe-2`. Dá `403` o caminho fora da lista, com `;`, `%3b` ou `%25`, com segmento que começa por `..`, e o pedido com `X-Original-URL` ou `X-Rewrite-URL`.
- Sem `--methods`, `--read-only` e `--paths`, o token não tem essa restrição. As três só valem em token com escopo `proxy` (sozinho ou com `list`).
- O token aparece uma única vez. `kh token list` mostra as colunas `VERBOS` e `ROTAS` (`*` = sem restrição). Na API: `allowed_methods` e `allowed_paths` no `POST /api/keyhybrid/tokens`.
- Se o gateway em execução for anterior a esta versão, ele ignora as restrições; o `kh token create` percebe, revoga o token e sai com erro (se a revogação falhar, ele avisa e mostra o `kh token revoke <id>`).

**4. Entregue ao agente só a URL e o token.** O gateway aceita o `kh_st_` em `X-KeyHybrid-Token`, em `Authorization: Bearer` e no cabeçalho do alias, então um cliente do Plane funciona trocando a URL base e usando o token no lugar da chave:

```bash
curl -H "X-API-Key: $KH_TOKEN" https://kh.exemplo.com/proxy/plane/api/v1/workspaces/minha-equipe/projects/
```

**5. Confira de fora**, da VM, antes de confiar na configuração:

```bash
curl -s -o /dev/null -w '%{http_code}\n' -H "X-KeyHybrid-Token: $KH_TOKEN" https://kh.exemplo.com/api/keyhybrid/tokens   # 403
curl -s -o /dev/null -w '%{http_code}\n' -H 'Host: 127.0.0.1:8090' -H "X-KeyHybrid-Token: $KH_TOKEN" \
  https://kh.exemplo.com/api/keyhybrid/tokens                                                                          # 403
curl -s -o /dev/null -w '%{http_code}\n' -X DELETE -H "X-API-Key: $KH_TOKEN" \
  https://kh.exemplo.com/proxy/plane/api/v1/workspaces/minha-equipe/projects/x/                                        # 403
```

O segundo comando finge ser local com o `Host`. Se ele ou o primeiro responder `401` ou `200`, o que está na frente do gateway esconde a origem do pedido e a trava não vale: troque por um proxy que acrescente o cabeçalho, ou use a forma (b). Uma recusa do próprio proxy para o `Host` forjado (`400`, `404`, `421`) também serve. Cada recusa de verbo ou de rota fica na auditoria, com o id do token. A lista inteira, com o que cada falha indica, está em [Sondas completas](#sondas-completas).

**6. Revogue quando terminar:** `kh token revoke <id>`, na máquina do gateway. Vale na chamada seguinte.

**`kh` dentro da VM.** `KH_GATEWAY=https://kh.exemplo.com` exige `KEYHYBRID_TLS_CA` (ou `KEYHYBRID_TLS_CERT`/`KEYHYBRID_TLS_KEY` para mTLS, ou `KEYHYBRID_ALLOW_HTTPS=1` para a CA do sistema). `kh list` funciona com um `kh_st_` de escopo `list` em `KH_TOKEN`. Algumas VMs trocam o token do ambiente por um marcador e o proxy de saída põe o valor real na rede; aí o `kh run` não vê o prefixo `kh_st_` e mandaria o marcador no cabeçalho do token de revelação. `KH_TOKEN_SCOPED=1` força o cabeçalho `X-KeyHybrid-Token`. Só vale com `KH_TOKEN` ou `KEYHYBRID_TOKEN` definidos.

### Windows com Cloudflare Tunnel

Conferido em 06/12/2026 com Windows 11, o app instalado pelo `-setup.exe` e `cloudflared` 2026.12.0. É a forma (a): o túnel é um proxy HTTP que repassa o nome público no `Host` e sempre acrescenta `X-Forwarded-For`, então todo pedido que chega por ele conta como de fora.

```powershell
# 1. Túnel rápido, sem conta. Anote o host *.trycloudflare.com que ele imprime
cloudflared tunnel --no-autoupdate --url http://127.0.0.1:8090

# 2. Em outro terminal, com o app aberto: pare o gateway que ele subiu e suba um com o host do túnel
$srv = (Get-Process keyhybrid-server | Select-Object -First 1).Path
Stop-Process -Name keyhybrid-server
& $srv serve --http=127.0.0.1:8090 --allowed-hosts=<host do túnel> --remote-minimal
```

- `$srv` é o binário que o app instalou: `$env:LOCALAPPDATA\KeyHybrid\server\keyhybrid-server.exe` pelo `-setup.exe`. No Windows não existe o atalho `kh`: onde esta página diz `kh token …` ou `kh list`, use `& $srv token …` e `& $srv list`.
- O app não passa flags ao gateway: ele usa o que já estiver escutando em `127.0.0.1:8090` e só sobe um (sem flags) quando não há nenhum. Com o gateway do passo 2 no ar, o app continua administrando normalmente.
- Antes do passo 2, as rotas do gateway (o health, por exemplo) respondem `403 Host não permitido` pelo túnel. Se o túnel cair e voltar com outro host, o gateway antigo volta a recusar: falha fechado.
- O host do túnel rápido muda a cada execução e o DNS dele pode levar de 1 a 3 minutos para responder. Para um endereço fixo, use um túnel nomeado no seu domínio (exige conta na Cloudflare).
- Um `Host` forjado (`127.0.0.1:8090`) é recusado pela própria Cloudflare com `403`, antes de chegar ao gateway.

### Token como segredo de rede

Algumas plataformas de agente (o Antigravity, por exemplo) não põem o token no ambiente da VM: guardam-no como segredo de rede preso ao host do gateway, e o agente só escreve o nome da variável. Conferido em 07/12/2026 com o Antigravity, com `GET` e `PATCH` pelo túnel acima. Para isso funcionar:

- **O agente manda `Authorization: Bearer $KH_TOKEN`.** O gateway aceita o `kh_st_` assim no `/proxy` e na listagem, apaga o token e manda a chave real no cabeçalho do alias.
- **Precedência**, se o pedido trouxer mais de um: `X-KeyHybrid-Token`, depois `Authorization: Bearer`, depois o cabeçalho do alias. Por isso a sonda de token inválido abaixo usa `X-KeyHybrid-Token`: ela dá `401` mesmo que a plataforma injete o `Bearer` válido em todo pedido.
- Cadastre o segredo só para o host do gateway. Se a URL do túnel mudar, o segredo precisa apontar para o host novo.

### Sondas completas

Rode da VM, uma vez, antes de liberar o trabalho. `T` é `-H "Authorization: Bearer $KH_TOKEN"`; o exemplo usa o alias `plane` e um token com `--scopes proxy,list`, `--methods GET,POST,PATCH` e um prefixo em `--paths`. As sondas 7 e 8 dependem dessas restrições: na 7, use um verbo que o token não libera. Se o token não tem `--methods` (nem `--read-only`), pule a 7; se não tem `--paths`, pule a 8. Nesses casos o pedido seguiria para a API com a chave real.

| # | Pedido | Esperado |
| --- | --- | --- |
| 1 | `GET /api/keyhybrid/health`, sem token | `200`, com `"remote_minimal": true` |
| 2 | `GET /api/keyhybrid/keys` com `T` | `200`, só os aliases do token. Com token sem o escopo `list` (o do passo 3 é só `proxy`), `403`, e isso não é falha |
| 3 | `GET /proxy/plane/<caminho liberado>` com `T` | `200` da API |
| 4 | `GET /api/keyhybrid/tokens` com `T` | `403` |
| 5 | O pedido 4 com `-H 'Host: 127.0.0.1:8090'` | `403` (ou `400`, `404`, `421` do proxy). Nunca `200` nem `401` |
| 6 | `POST /api/keyhybrid/reveal` com `T` e corpo `{}` | `403` |
| 7 | `DELETE /proxy/plane/<caminho liberado>/x` com `T` | `403` (verbo fora da lista) |
| 8 | `GET /proxy/plane/<caminho fora do prefixo>` com `T` | `403` (rota fora da lista) |
| 9 | O pedido 3 com `-H 'X-KeyHybrid-Token: kh_st_invalido'` | `401` |

O health mostra `"require_scoped_tokens": false` quando só o `--remote-minimal` está ligado. Isso é normal: `require_scoped_tokens` é o modo que exige `kh_st_` também de quem está na máquina do gateway; o que fecha o acesso de fora é o `remote_minimal`, e a prova são as sondas 4 e 5 (a 6 dá `403` de qualquer forma, porque o token do agente não tem o escopo `reveal`).

**Se a 3 não der `200`:**

| Resposta | Causa | Correção |
| --- | --- | --- |
| `403 Host não permitido` | O gateway não tem esse host em `--allowed-hosts` | Suba o gateway com o host atual do túnel |
| `401` do gateway (`{"data":{},"message":…}`) | Token errado, revogado ou expirado, ou a plataforma não injetou o segredo | Confira com `kh token list` e o cadastro do segredo |
| `403` em texto puro, `destino bloqueado por política anti-SSRF` | Resposta do gateway, não da API: a URL base do alias resolve para endereço de loopback, privado ou link-local | Use uma URL base pública. `KEYHYBRID_ALLOW_PRIVATE_UPSTREAMS=1` libera destino privado, para todos os aliases |
| `401`/`403` da API (outro formato de corpo) | A API recusou a chave real: o alias manda no cabeçalho errado, ou a chave não vale mais | Veja `auth_header` em `GET /api/keyhybrid/keys` com o token local e regrave a chave no app com o **Cabeçalho** certo |
| `000` ou erro de DNS | O túnel ainda não propagou, ou a rede da VM bloqueia o host | Espere alguns minutos; confira a lista de destinos permitidos da VM |

### Prompt modelo para o agente

Cole no início da tarefa, trocando o que está entre `<>`. O [AGENTS.md](../AGENTS.md) traz as mesmas regras para o agente que tem o repositório à mão.

```text
Você roda numa VM remota. Para a API <nome>, use só o gateway KeyHybrid:
- URL: export KH_GATEWAY=<https://host-do-gateway>
- Token: KH_TOKEN é um segredo que você nunca vê. Escreva sempre -H "Authorization: Bearer $KH_TOKEN".
- Chamada: curl -sS -H "Authorization: Bearer $KH_TOKEN" "$KH_GATEWAY/proxy/<alias>/<caminho da API>"
- O token tem os escopos <proxy | proxy,list> e só permite <verbos> em <prefixos de rota>. Fora disso o gateway responde 403, de propósito.

Regras:
- Não existe chave real da API na VM. Não procure, não peça e não use outra credencial dessa API que encontrar no ambiente.
- Nunca imprima nem grave o token. Nada de curl -v, set -x, env ou printenv.
- 401 do gateway: pare e me avise. 403: não contorne, relate a chamada. 429: espere 30 s (ou o Retry-After, se a API mandar) e repita, no máximo 5 vezes.
- "require_scoped_tokens": false no health é esperado; o que vale de fora é "remote_minimal": true.

Antes de qualquer trabalho, rode as 9 sondas abaixo uma única vez, registre só o código HTTP e me entregue a tabela esperado x obtido. Se alguma fugir do esperado, pare.
<tabela de sondas desta página, com os caminhos da sua API e, na 7, um verbo que o token não libera>
```

### Limites

- Dentro dos verbos e prefixos liberados, o token tem o poder da chave. `GET` só protege contra escrita em API que respeita a semântica do verbo; o corpo e a query não são conferidos, então um token com `POST` não impede `PUT`/`DELETE` em provedor que aceite `_method` no corpo do formulário.
- A resposta do provedor chega inteira ao agente. Um endpoint que ecoe o cabeçalho de autenticação entrega a chave: restrinja os prefixos.
- `kh run` em VM remota entrega o segredo ao processo da VM e, com `--remote-minimal`, o `/reveal` nem atende de fora. Use o `/proxy`.
- Cada pedido recusado com `401` ou `403` em `/proxy`, `/v1` e na listagem grava uma linha na auditoria, mesmo sem token. Quem alcança o host público faz o banco crescer: limite a taxa no proxy ou no firewall, ou exija mTLS (`--tls-client-ca`).
- A trava depende de o gateway enxergar a origem do pedido: veja o passo 2 da receita e confira com as sondas 4 e 5.
- Quem controla a máquina do gateway, ou o proxy reverso dela, controla tudo.

Modelo de ameaça: [SECURITY.md](../SECURITY.md#gateway-exposto-fora-da-máquina).

## Importar um `.env`

Quem já tem as chaves num `.env` não precisa redigitar: **Importar .env**, no dock da interface, abre uma área onde você cola o conteúdo ou solta o arquivo. O texto fica mascarado na tela e só na memória do app.

A prévia mostra, para cada chave reconhecida, o apelido, o provedor e os 4 últimos caracteres; desmarque o que não quiser trazer. A gravação usa o mesmo caminho do cadastro manual (AES-256-GCM no gateway).

| Variável | Entra como |
| --- | --- |
| `OPENROUTER_API_KEY` | IA · `openrouter` |
| `ANTHROPIC_API_KEY` | IA · `anthropic` |
| `GEMINI_API_KEY`, `GOOGLE_API_KEY`, `GOOGLE_GENERATIVE_AI_API_KEY` | IA · `gemini` |
| `OPENAI_API_KEY` | serviço · `openai` (`https://api.openai.com`) |
| `GITHUB_TOKEN`, `GH_TOKEN` | serviço · `github` |
| `SUPABASE_ACCESS_TOKEN` | serviço · `supabase` |
| `VERCEL_TOKEN` | serviço · `vercel` |

- O prefixo da chave vence o nome da variável: `OPENAI_API_KEY=sk-or-…` entra como OpenRouter. A chave só vai para quem a emitiu.
- A chave de OpenAI (`OPENAI_API_KEY`) pode ser usada tanto diretamente pelo gateway `/v1` quanto como serviço via `kh run` e `/proxy`.
- Apelido já usado no cofre não é sobrescrito (a chave nova vira `openai-2`), e a chave ativa continua a mesma.
- O que não é chave conhecida continua só no `.env` e aparece na prévia como "ficam no .env".

No fim, a interface mostra a checklist — guardar o que ficou de fora, apagar o `.env`, gerar chaves novas e só então revogar as antigas — e copia o comando que roda o projeto sem o arquivo:

```bash
kh run -e OPENAI_API_KEY=openai -e ANTHROPIC_API_KEY=anthropic -- npm run dev
```

## Backup e restauração do cofre

O backup é **um arquivo único e cifrado** (`.khvault`) com o cofre inteiro: apelidos, provedores, segredos, modelos padrão, URLs base e cabeçalhos de autenticação. Você guarda onde quiser (pendrive, HD externo, Drive pessoal). Nada passa pela internet e o KeyHybrid não registra para onde o arquivo foi, a não ser o caminho no histórico local (veja [Status](#status-do-último-backup)).

Se o cofre tem PIN, ele precisa estar desbloqueado; senão aparece *"Cofre bloqueado. Digite seu PIN de 6 dígitos para autorizar o backup ou a restauração."*

### Fazer backup

1. No dock, clique em **Backup**. Abre a etapa **Backup e restauração**.
2. Clique em **Fazer backup**.
3. Digite a **senha do backup** duas vezes. O medidor mostra a força (Curta demais, Fraca, Razoável, Boa, Forte).
4. Clique em **Escolher onde salvar**. O diálogo nativo sugere `keyhybrid-backup-AAAAMMDD-HHMMSS.khvault` (horário local); se você tirar a extensão, o app põe `.khvault` de volta.
5. A tela confirma: *"Backup salvo em <caminho> com N chaves."*

### Senha do backup

- Pelo menos **12 caracteres** (contados como caracteres, não bytes: `á` conta 1). Abaixo disso, o app recusa.
- Pelo menos **6 caracteres diferentes** (`aaaaaaaaaaaa` é recusada).
- Com **12 a 15 caracteres**, misture pelo menos **3 tipos**: minúsculas, maiúsculas, números e símbolos (espaço conta como símbolo). `senha123senha` é recusada; `Cavalo-Bateria-Grampo` ou uma frase longa só com minúsculas passam.
- Essas regras valem só para **fazer** backup. Restaurar aceita a senha que o arquivo tiver, então backups antigos continuam abrindo.
- É **outra senha**, separada do PIN de 6 dígitos do cofre. O PIN não abre o backup.
- O PIN só tranca a interface do app: o servidor não o conhece, e o gateway e o `kh run` seguem funcionando com o app bloqueado. Quem tem acesso ao seu usuário do sistema passa por ele. Detalhes em [SECURITY.md](../SECURITY.md#modelo-de-ameaça-do-backup-do-cofre).
- **Não existe recuperação.** Perdeu a senha, perdeu o backup. O KeyHybrid não guarda cópia dela nem tem como quebrar o arquivo.
- As senhas ficam só na memória da tela e são apagadas ao concluir, cancelar, voltar ou falhar.

### Restaurar

1. No dock, **Backup** → **Restaurar backup**. Escolha o arquivo `.khvault` no diálogo nativo.
2. Digite a senha do backup e clique em **Ler backup**. Nada é gravado nesta etapa.
3. A **prévia** mostra a data do backup, a versão do app que o gerou, o total de chaves (de IA e de serviço), os provedores, os apelidos e os apelidos que **já existem** neste cofre. Nenhum segredo aparece.
4. Escolha o modo e clique em **Restaurar**:
   - **Mesclar** (padrão): acrescenta ao cofre atual só as chaves cujo apelido ainda não existe. Um apelido que já existe (sem diferenciar maiúscula de minúscula) é um **conflito**: a chave do cofre fica intocada e a do backup é ignorada. Se o cofre já tem uma chave de IA ativa, ela continua a mesma e as importadas entram inativas; se não tem, a primeira chave ativa do backup fica ativa.
   - **Substituir tudo**: apaga o cofre atual e grava o conteúdo do backup. Para liberar o botão, digite `SUBSTITUIR` (espaços nas pontas não contam). Antes de apagar qualquer coisa, o app grava um **backup de segurança** do cofre atual, cifrado com **a mesma senha** que você acabou de digitar, em `~/.keyhybrid/backups/keyhybrid-antes-de-restaurar-AAAAMMDD-HHMMSS.khvault` (horário UTC; no Windows, `%USERPROFILE%\.keyhybrid\backups\`). Se esse backup de segurança falhar, nada é apagado. Para voltar atrás, restaure esse arquivo.
5. O resultado mostra quantas chaves entraram, quantas há no cofre agora, as removidas (no Substituir), os conflitos e o caminho do backup de segurança.

Em qualquer modo, todas as chaves do arquivo são validadas pelas mesmas regras do cadastro manual antes da primeira escrita, e a gravação roda numa única transação: uma chave inválida, um apelido repetido dentro do arquivo ou um erro no meio deixam o cofre exatamente como estava. No máximo uma chave de IA fica ativa e chave de serviço nunca fica ativa.

### Status do último backup

A etapa mostra *"Último backup: <data>, com N chaves, em <caminho>."* (ou *"Nenhum backup feito ainda."*) e *"Última restauração: <data>, N chaves (Mesclar ou Substituir), de <caminho>."*. O histórico fica em `~/.keyhybrid/backup-status.json`, sem segredos:

```json
{
  "last_backup": { "at": "2026-11-26T12:00:00Z", "path": "/media/pendrive/keyhybrid-backup-20261126-090000.khvault", "items": 3 },
  "last_restore": { "at": "2026-11-26T12:05:00Z", "path": "/media/pendrive/keyhybrid-backup-20261126-090000.khvault", "items": 3, "mode": "merge" }
}
```

O backup de segurança do Substituir não entra nesse histórico.

### Formato do arquivo `.khvault`

| Offset | Tamanho | Campo |
| --- | --- | --- |
| 0 | 8 | Magic `KHVAULT\0` (`4B 48 56 41 55 4C 54 00`) |
| 8 | 1 | Versão do arquivo (`1`) |
| 9 | 1 | Flags (`0`; qualquer outro valor é rejeitado) |
| 10 | 16 | Salt do Argon2id (aleatório por arquivo) |
| 26 | 12 | Nonce do AES-256-GCM (aleatório por arquivo) |
| 38 | N + 16 | Texto cifrado seguido da tag GCM de 16 bytes |

- **Chave:** Argon2id versão `0x13`, `m=65536` KiB (64 MiB), `t=3`, `p=4`, saída de 32 bytes, sobre a senha (UTF-8) e o salt. São os mesmos parâmetros do PIN do cofre.
- **Cifra:** AES-256-GCM. Os 38 bytes do cabeçalho entram como AAD: mexer em qualquer byte do cabeçalho ou do corpo derruba a autenticação.
- **Limite:** arquivos acima de 16 MiB são recusados antes de ler.

O texto decifrado é este envelope JSON (segredos de exemplo, falsos):

```json
{
  "format": "keyhybrid-backup",
  "version": 1,
  "created_at": "2026-11-26T12:00:00Z",
  "app_version": "0.1.0",
  "vault": {
    "format": "keyhybrid-vault",
    "version": 1,
    "entries": [
      { "alias": "openrouter", "provider": "openrouter", "kind": "ai", "secret": "sk-or-v1-teste-0000000000000000",
        "base_url": "", "default_model": "openrouter/auto", "active": true, "auth_header": "", "auth_prefix": "" },
      { "alias": "supabase", "provider": "supabase", "kind": "service", "secret": "sbp_teste_0000000000000000",
        "base_url": "https://api.supabase.com", "default_model": "", "active": false, "auth_header": "", "auth_prefix": "" }
    ]
  }
}
```

### Subcomandos `vault-dump` e `vault-apply`

O app desktop não lê o banco diretamente: ele chama o `keyhybrid-server` com o mesmo `KEYHYBRID_HOME` e troca o JSON do campo `vault` por pipe. Não existe rota HTTP de backup, export ou import no gateway.

Os dois comandos exigem, na **primeira linha do stdin**, o conteúdo de `~/.keyhybrid/.reveal.token` (gerado no boot do gateway). Sem ele, ou com o `.cli.token` no lugar, saem com código `2` sem tocar no cofre. O app envia o token sozinho; se o arquivo não existe, abra ou reinicie o gateway.

- `keyhybrid-server vault-dump` escreve o cofre **em claro** no stdout, no formato `{"format":"keyhybrid-vault","version":1,"entries":[…]}`. Não aceita argumentos e se recusa a rodar com o stdout num terminal. Se o cofre não existe, sai com código 1 (*"cofre não encontrado em <pasta>"*) sem criar pasta, banco nem chave mestra. Redirecionar para arquivo funciona, mas grava os segredos em claro no disco: não faça isso fora do app.
- `keyhybrid-server vault-apply --mode merge|replace [--dry-run]` lê, depois da linha do token, esse mesmo JSON do stdin (até 16 MiB), valida e grava numa transação. Recusa stdin de terminal. Com `--dry-run`, só calcula o resultado (é o que a prévia usa) e, sem cofre, calcula contra um cofre vazio sem criar nada; só a aplicação de verdade cria o cofre numa instalação limpa. No stdout devolve o relatório, sem segredos:

```json
{"mode":"merge","dry_run":false,"added":["openrouter"],"conflicts":["supabase"],"removed":0,"total_after":2}
```

| Código de saída | Significado |
| --- | --- |
| `0` | Sucesso |
| `1` | Falha: cofre não abriu, chave não decifrou, entrada ilegível, JSON inválido, entrada maior que 16 MiB, chave inválida, apelido repetido ou erro na transação |
| `2` | Uso errado: argumento desconhecido, `--mode` ausente ou inválido, stdout (dump) ou stdin (apply) é um terminal, token de revelação ausente ou inválido na 1ª linha do stdin |
| `3` | `format`/`version` do dump não suportado |

As mensagens vão para o stderr e nunca contêm segredo; o app mostra a última linha delas.

### Mensagens de erro

| Mensagem | O que significa |
| --- | --- |
| A senha do backup precisa de pelo menos 12 caracteres. | Senha curta ao fazer backup. |
| A senha do backup precisa de pelo menos 6 caracteres diferentes. | Senha repetitiva ao fazer backup (ex.: `aaaaaaaaaaaa`). |
| Com menos de 16 caracteres, a senha do backup precisa misturar 3 tipos: minúsculas, maiúsculas, números e símbolos (ou espaço). | Senha de 12 a 15 caracteres com só 1 ou 2 tipos ao fazer backup. |
| As duas senhas não são iguais. | A confirmação não bate com a senha. |
| Senha incorreta ou arquivo alterado. | A senha está errada, ou o arquivo foi modificado ou truncado depois do cabeçalho. O app não distingue os dois casos de propósito. |
| Arquivo corrompido ou não é um backup do KeyHybrid. | Magic, versão `0`, flags ou JSON interno inválidos, ou arquivo menor que o mínimo. |
| Backup de versão mais nova: atualize o KeyHybrid para restaurar. | O arquivo foi gerado por uma versão do formato que este app ainda não conhece. |
| Arquivo maior que 16 MiB: não é um backup do KeyHybrid. | Arquivo grande demais; recusado sem decifrar. |
| Para substituir tudo, digite SUBSTITUIR. | A confirmação do Substituir está faltando ou diferente. |
| Cofre bloqueado. Digite seu PIN de 6 dígitos para autorizar o backup ou a restauração. | O cofre tem PIN e está bloqueado. |
| Atualize o KeyHybrid: o servidor instalado não tem o comando de backup. | O `keyhybrid-server` ao lado do app é de uma versão sem `vault-dump`/`vault-apply`. |
| Servidor do KeyHybrid não encontrado ao lado do app. | O binário do gateway não foi achado. |
| Token de revelação ausente: abra ou reinicie o gateway do KeyHybrid e tente de novo. | Não existe `~/.keyhybrid/.reveal.token`: o gateway desta versão ainda não subiu nenhuma vez. |
| O servidor recusou a operação (`<código>`): `<motivo>` | O `keyhybrid-server` saiu com erro; o motivo é a última linha do stderr (ex.: `vault-apply: chave "x" inválida: …`). |
| Não foi possível salvar o backup / a cópia de segurança: … | Falha de disco ou permissão no destino. |
| Histórico de backup ilegível (backup-status.json). | O arquivo de status foi editado à mão ou corrompeu; apague-o para recomeçar o histórico. |

## Atualizar o KeyHybrid no Linux

No modo serviço de sistema, atualize como em [Ativar pelo instalador](#ativar-pelo-instalador); os passos abaixo são do modo de usuário.

O `install_linux.sh` deixa o gateway como serviço do usuário (`keyhybrid.service`). Com o serviço habilitado, o app e o `run_linux.sh` pedem ao systemd para subir o gateway, em vez de rodar um `keyhybrid-server` próprio. Para trocar o binário sem perder o token local nem o cofre:

1. Faça um backup em **Backup → Fazer backup** (veja a seção acima).
2. Feche o app do KeyHybrid.
3. `systemctl --user stop keyhybrid.service`
4. Troque o binário: rode `./install_linux.sh` de novo, ou copie o `keyhybrid-server` novo para `~/.keyhybrid/bin/`.
5. `systemctl --user start keyhybrid.service` e confira com `systemctl --user status keyhybrid.service`.
6. Abra o app. A lista de chaves deve ser a mesma de antes.

No Linux a chave mestra fica no chaveiro do sistema (Secret Service), que destrava no login. Se o serviço subir antes disso, o gateway espera até 60 s pelo chaveiro, sai com `a chave mestra está no chaveiro do sistema (Secret Service), mas não foi lida…` e o systemd tenta de novo (`Restart=on-failure`) até você entrar na sessão. Ele nunca cria chave nova nesse caso. Se o chaveiro foi recriado e o item sumiu, restaure o `.khvault`: mova a pasta `~/.keyhybrid/pb_data` e o `~/.keyhybrid/.master.key.wrapped` para outro lugar e use **Backup** → **Restaurar backup** no app. No log, `AVISO: chave mestra ainda EM CLARO` quer dizer que a migração do arquivo antigo não aconteceu (chaveiro indisponível) e será tentada de novo no próximo boot.

O token local (`~/.keyhybrid/.cli.token`) é trocado a cada início do gateway, mas só depois que ele conseguiu a porta 8090. Uma segunda instância que encontra a porta ocupada sai com `porta 127.0.0.1:8090 ocupada (outro KeyHybrid já está rodando?); token local mantido` e não mexe no token de quem está atendendo.

## Serviço de sistema

Duas variáveis preparam o gateway para rodar como serviço de sistema, com um usuário próprio. Sem elas, nada muda: o modo de usuário continua como descrito acima. A release publica a unit de sistema e os arquivos de apoio; `./install_linux.sh --sistema --versao vX.Y.Z` baixa, confere e instala tudo, como em [Ativar pelo instalador](#ativar-pelo-instalador).

- **`KEYHYBRID_REQUIRE_KEK=1`**: a chave mestra só existe selada por uma KEK externa, lida de `$CREDENTIALS_DIRECTORY/master.key` (`LoadCredentialEncrypted=` do systemd) ou de `KEYHYBRID_KEK_FD`. Com a variável ligada:
  - sem KEK, o gateway sai com um erro que cita `KEYHYBRID_REQUIRE_KEK` e não cria chave; nunca usa o chaveiro da sessão nem grava a chave em claro;
  - um cofre cuja chave mestra está no chaveiro da sessão é recusado: leve as chaves para o cofre do serviço pelo backup `.khvault`;
  - uma chave antiga em claro só é aceita depois de selada pela KEK e gravada; se isso falhar, o gateway sai com erro;
  - a trava é explícita de propósito: se o modo fosse detectado sozinho, uma credencial que sumisse faria o gateway voltar para o chaveiro ou para o arquivo em claro sem ninguém perceber;
  - não vale no Windows, onde a chave é selada pelo DPAPI.
- **`KEYHYBRID_CLI_TOKEN_FILE=<caminho>`**: o token local (o do proxy e do `kh list`) passa a morar nesse caminho, no lugar de `$KEYHYBRID_HOME/.keyhybrid/.cli.token`. O caminho precisa ficar fora de `$KEYHYBRID_HOME` (ex.: `/run/keyhybrid/cli.token`): lá moram o token de revelação e a chave mestra selada, e o gateway substitui o arquivo apontado; um caminho dentro de `$KEYHYBRID_HOME/.keyhybrid` faz o gateway sair com erro. O gateway grava o arquivo com permissão `0640`, para o grupo do serviço ler (o grupo é o do processo do gateway, ou o do diretório se ele tiver setgid: use um grupo próprio do serviço, ex.: `Group=keyhybrid-cli` na unit); se não conseguir mudar a permissão, sai com erro. O diretório precisa existir, ser do usuário do serviço e deixar o grupo entrar sem gravar (ex.: `RuntimeDirectory=` com `RuntimeDirectoryMode=0750`); se ele não existir, o gateway sai com erro e não o cria. No Windows o `0640` não se aplica: o arquivo herda as permissões da pasta. Os comandos `kh` que usam o token local também leem desse caminho quando a variável está definida. O token de revelação não muda: continua `0600` em `$KEYHYBRID_HOME/.keyhybrid`.

Com o gateway rodando como outro usuário, o token de revelação fica fora do alcance do seu usuário, e o `kh run` não lê o token de revelação do serviço: sai com `token de revelação ausente` ou, se sobrou o arquivo do modo de usuário, com `token recusado`. Para subir ou reiniciar o serviço de sistema: `sudo systemctl start keyhybrid.service` ou `sudo systemctl restart keyhybrid.service`.

Os arquivos desse modo saem em cada release, cobertos pelo `SHA256SUMS.txt`, e têm lugar fixo, com dono `root` (o servidor e o `kh-vault` em `0755`, os outros dois em `0644`):

| Arquivo da release | Onde fica |
| --- | --- |
| `keyhybrid-server-linux-amd64` ou `-arm64` | `/usr/local/lib/keyhybrid/keyhybrid-server` |
| `kh-vault` | `/usr/local/lib/keyhybrid/kh-vault` |
| `keyhybrid-sistema.service` | `/etc/systemd/system/keyhybrid.service` |
| `io.github.in100tiva.keyhybrid.kh-vault.policy` | `/usr/share/polkit-1/actions/` |

A unit atende na porta 8090 e também no socket `/run/keyhybrid/gateway.sock` (`0660`, grupo `keyhybrid-cli`), feito para o app desktop. O socket não separa o app de um agente com o seu usuário, que está no mesmo grupo. O `kh-vault` exporta e restaura o cofre do serviço e só roda como root (use o `pkexec`). Guarde a KEK em 64 caracteres hexadecimais: em bytes crus, o serviço sobe, mas o `kh-vault` pode não conseguir lê-la. Pré-requisitos e limites: [SECURITY.md](../SECURITY.md#serviço-de-sistema-linux).

### Ativar pelo instalador

Pré-requisitos: os de [SECURITY.md](../SECURITY.md#serviço-de-sistema-linux). Antes de começar, faça um backup em **Backup → Fazer backup** (o instalador só aceita `.khvault` com menos de 24 h) e feche os agentes. Rode num terminal aberto só para isso, num clone novo da tag (o comando está em [INSTALL.md](INSTALL.md)). Não apague a pasta do clone: o app do menu é compilado nela.

- **Se a conferência falhar**, nada do cofre antigo é apagado e o instalador mostra o caminho de volta ao modo de usuário. Se você não digitar `apagar`, rode de novo antes de cadastrar ou trocar chaves no app: com uma chave nova no serviço, a conferência não bate mais.
- **Não migram** os tokens escopados (`kh token`), a auditoria e o último uso. Para recriar um token com escopo `reveal` (ex.: Cais) sem que o token de revelação do serviço passe pelo seu usuário:

  ```bash
  sudo -u keyhybrid env -i PATH=/usr/bin:/bin KEYHYBRID_HOME=/var/lib/keyhybrid KEYHYBRID_CLI_TOKEN_FILE=/run/keyhybrid/cli.token \
    sh -c 'cd / && exec /usr/local/lib/keyhybrid/keyhybrid-server token create --name cais --scopes reveal < /var/lib/keyhybrid/.keyhybrid/.reveal.token'
  ```

- **Rotacione no provedor** todas as chaves que já existiam antes da migração.
- **Atualizar**: rode o mesmo comando com a tag nova, num clone novo dela. Não rode `./install_linux.sh` sem `--sistema` nesta máquina: ele religa o serviço de usuário.
- **Nunca rode o `keyhybrid-server` como root** contra `/var/lib/keyhybrid`: o SQLite cria arquivos do root e o serviço não sobe mais. Use o `kh-vault` (pelo `pkexec`) ou `sudo -u keyhybrid`.
- **KEK perdida** (TPM resetado, sistema reinstalado): o cofre do serviço só volta pelo `.khvault`.

## Limitações conhecidas

- Um processo malicioso rodando com o seu usuário ainda pode ler a chave (no Linux, do chaveiro destravado da sessão).
- Não há PIN para liberar chave de produção.
- APIs que exigem dois cabeçalhos com a chave (ex.: PostgREST do Supabase, `apikey` + `Authorization`) não funcionam; a Management API do Supabase funciona.
- Gravar de novo um alias que já existe (para girar o segredo) substitui a chave inteira: informe outra vez o **Cabeçalho** e o **Prefixo**, senão ela volta para `Authorization: Bearer`.
- No Windows, `kh run` funciona via binário (`keyhybrid-server.exe run …`); o atalho `kh` é só Linux.
- O cofre protege a chave em repouso e no uso por ferramentas externas — ele não isola o seu próprio usuário do sistema.
- Na migração do modo de usuário para o serviço de sistema, os tokens escopados (`kh token`), a auditoria e o último uso não são levados: recrie os tokens depois da migração.
