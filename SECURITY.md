# Política de Segurança

O KeyHybrid existe para **não** expor chaves de API. Por isso, falhas de segurança são tratadas com prioridade máxima e **nunca** em issue pública.

## Versões suportadas

| Versão | Suporte |
| --- | --- |
| `0.3.x` (última release) | ✅ Correções de segurança |
| Versões anteriores | ❌ Sem suporte — atualize |

## Como reportar uma vulnerabilidade

1. Abra um **Security Advisory privado**: <https://github.com/in100tiva/KeyHybrid/security/advisories/new>
2. Descreva o impacto, a versão afetada e um passo a passo mínimo para reprodução.
3. Não publique detalhes, provas de conceito ou capturas de tela em issues, discussões ou redes sociais até a correção ser liberada.

Se preferir canal alternativo, abra uma issue **vazia** apenas dizendo "canal privado de segurança solicitado" — o mantenedor entra em contato.

### O que ajuda no relatório

- Versão exata (`keyhybrid-server --version` ou tag da release).
- Sistema operacional e como o app foi instalado.
- Vetor de ataque (ex.: outro processo local, página web no navegador, arquivo malicioso no cofre).
- Prova de conceito mínima, **sem chaves reais**.

## Escopo

**Dentro do escopo**

- Vazamento da chave real do provedor para processos, logs, histórico de shell, arquivos ou rede.
- Quebra do isolamento por alias (`kh-<alias>`) ou do token virtual.
- Falhas na criptografia do cofre: AES-256-GCM, chave mestra, derivação/PIN, `Zeroize`.
- Bypass das proteções do gateway: verificação de `Origin`, `Host` (DNS rebinding), `Sec-Fetch-Site`, `Cross-Origin-Resource-Policy` e a lista de rotas permitidas (`/api/keyhybrid/*`, `/v1/*`, `/proxy/*`, `/api/health`; o painel `/_/` e as APIs nativas do PocketBase respondem 404).
- Bypass da superfície remota mínima (`--remote-minimal`): pedido de fora que alcança rota administrativa ou o `/reveal`, ou que entra sem token escopado; e bypass de `allowed_methods`/`allowed_paths` de um token escopado no `/proxy`.
- Escalonamento de privilégio entre app desktop, gateway e CLI `kh run`.
- Injeção de comando/SSRF no proxy multimodal ou nos endpoints internos.
- Exposição de segredos em artefatos de release, imagens de container ou no `pb_data`.

**Fora do escopo**

- Necessidade de acesso físico à máquina já desbloqueada ou de privilégios de administrador.
- Ataques que dependem de malware previamente executando com o mesmo usuário.
- Engenharia social, phishing e spam.
- Falhas em provedores upstream (OpenRouter, Google, Anthropic) — reporte diretamente a eles.
- Ausência de recursos que dependem de plano pago da plataforma.

## Dependências com advisories sem correção upstream

Dois alertas do Dependabot seguem abertos de forma **consciente**: em ambos não existe versão corrigida publicada e o código vulnerável não é alcançável pelo fluxo do KeyHybrid. Eles ficam registrados aqui em vez de serem dispensados em silêncio.

| Pacote | Severidade | Situação |
| --- | --- | --- |
| `glib` 0.18.5 (`apps/desktop/src-tauri/Cargo.lock`) — [GHSA-wrw7-89jp-8q8g](https://github.com/advisories/GHSA-wrw7-89jp-8q8g) | média | Afeta só os impls de `Iterator`/`DoubleEndedIterator` de `glib::VariantStrIter` (iteração de strings em `GVariant`); o KeyHybrid não usa `VariantStrIter`. A correção exige `glib >= 0.20`, que só entra quando a cadeia GTK usada pelo Tauri (`gtk` 0.18) subir de major — fora do nosso controle. |
| `github.com/disintegration/imaging` 1.6.2 (`apps/server/go.mod`) — [GHSA-q7pp-wcgr-pffx](https://github.com/advisories/GHSA-q7pp-wcgr-pffx) | baixa | Dependência **indireta** do PocketBase (`apis` → `tools/filesystem`), usada apenas para gerar thumbnails de arquivos de imagem. O app não define campos de imagem e não expõe upload de arquivos, então esse caminho não é alcançável. `v1.6.2` é a última versão publicada. |

Se você encontrar um caminho de exploração real para qualquer um dos dois, trate como vulnerabilidade e siga o [canal privado](#como-reportar-uma-vulnerabilidade).

O CI roda `govulncheck` (Go) e `cargo audit` (Rust) em todo pull request: vulnerabilidade nova reprova o PR; os avisos de manutenção abaixo aparecem só no log. O `glib` acima entra no `cargo audit` como aviso `unsound` (RUSTSEC-2024-0429), não como falha.

### Avisos de crate sem manutenção (informativos)

O RUSTSEC também sinaliza crates **sem mantenedor ativo** que entram de forma transitiva pelo stack GTK/WebKit do Tauri: `chrono`, `proc-macro-error`, `zbus_names`, `zvariant` e `zvariant_derive`. Não existe versão corrigida publicada — são avisos de manutenção, não falhas exploráveis descritas. Eles continuam visíveis no `cargo audit`/OSV e serão resolvidos quando o Tauri migrar para a próxima geração do `gtk-rs`; até lá o Dependabot mantém o restante do lockfile atualizado.

## Verificação de artefatos

Os binários em [Releases](https://github.com/in100tiva/KeyHybrid/releases) e as imagens no GHCR são produzidos pelos workflows deste repositório e cada release publica `SHA256SUMS.txt`.

A partir da próxima release, os binários e o checksum recebem uma *attestation* de procedência (build provenance) assinada pelo GitHub Actions. Para verificar:

```bash
gh attestation verify keyhybrid-server-linux-amd64 --repo in100tiva/KeyHybrid
gh attestation verify oci://ghcr.io/in100tiva/keyhybrid:latest --repo in100tiva/KeyHybrid
```

O resultado mostra commit, workflow e runner que geraram o artefato. Cada release também publica o bundle `provenance.intoto.jsonl`, que pode ser verificado offline ou sem consultar o histórico do repositório:

```bash
gh attestation verify keyhybrid-server-linux-amd64 \
  --bundle provenance.intoto.jsonl --repo in100tiva/KeyHybrid
```

Para conferir a integridade do download:

```bash
sha256sum -c SHA256SUMS.txt
```

## Modelo de ameaça do backup do cofre

O backup (`.khvault`, [#26](https://github.com/in100tiva/KeyHybrid/issues/26)) existe para levar o cofre para outra máquina sem copiar pastas internas. Formato e fluxo em [docs/USAGE.md](docs/USAGE.md#backup-e-restauração-do-cofre).

**Contra o que protege**

- **Arquivo roubado ou perdido** (pendrive, Drive, HD externo): sem a senha, o único caminho é força bruta offline contra o Argon2id (`m=64 MiB`, `t=3`, `p=4`, versão `0x13`), com senha de no mínimo 12 caracteres, pelo menos 6 deles diferentes e, abaixo de 16 caracteres, com 3 tipos entre minúsculas, maiúsculas, números e símbolos (ou espaço).
- **Arquivo adulterado ou truncado**: AES-256-GCM com os 38 bytes do cabeçalho (magic, versão, flags, salt, nonce) autenticados como AAD. Salt, nonce ou corpo alterados falham com a mesma mensagem genérica de senha errada; magic, versão ou flags inválidos são recusados como arquivo corrompido. Nos dois casos, antes de qualquer escrita no cofre.
- **Reuso de nonce**: salt e nonce novos, aleatórios, em cada arquivo, inclusive no backup de segurança feito antes de um *Substituir tudo*.
- **Restauração parcial**: todas as chaves são validadas pelas regras do cadastro antes da primeira escrita e a gravação roda numa única transação do banco; o *Substituir tudo* grava antes um backup de segurança e, se ele falhar, não apaga nada.

**Contra o que não protege**

- **Malware rodando com o seu usuário.** Ele já lê o `pb_data` e a chave mestra (no Windows, selada por DPAPI para esse mesmo usuário; no Linux, no chaveiro do sistema destravado na sessão desse usuário) e o `.reveal.token`, e pode rodar `keyhybrid-server vault-dump` como o app faz. O backup não piora nem melhora isso.
- **Senha previsível.** O app recusa as fracas óbvias (`aaaaaaaaaaaa`, `senha123senha`), mas não reconhece palavra de dicionário nem dado pessoal; o medidor de força é indicativo. Uma senha previsível que passa nas regras ainda cai na força bruta offline. A regra vale só para criar backup: restaurar aceita a senha que o arquivo tiver, para que backups antigos continuem abrindo.
- **Senha perdida.** Não há recuperação, cópia da senha nem porta dos fundos.
- **Backup antigo.** Um arquivo continua válido para sempre com a senha dele. Se ele vazar junto com a senha, gire as chaves no provedor; apagar a chave do cofre não invalida o backup.

**Sem rede e sem rota HTTP**

- O backup não abre conexão: o app cifra e decifra o arquivo em Rust e conversa com o `keyhybrid-server` do mesmo usuário só por pipe (`vault-dump` / `vault-apply`).
- O gateway não tem rota de backup, export ou import. O teste `TestVaultSemRotaHTTP` (`apps/server/vault_cli_test.go`) varre os registros de rota do servidor e falha se algum caminho contiver `backup`, `export`, `import`, `dump`, `restore` ou `vault-apply`. O `TestVaultSemRede` falha se o dump ou a aplicação usarem o `http.DefaultTransport`.

**Onde o texto em claro existe**

- Só em memória: no processo do app, no `keyhybrid-server` e no pipe entre os dois, que são processos do mesmo usuário. Nenhum arquivo temporário em claro é gravado. O `.khvault`, o backup de segurança e o `backup-status.json` (data, caminho e contagem, sem segredos) são os únicos arquivos escritos; a pasta `~/.keyhybrid/backups` nasce com `0700` no Linux/macOS.
- **Rust:** senha, chave derivada, texto decifrado, envelope serializado e a saída/entrada do pipe ficam em `Zeroizing` e são zerados ao sair de escopo. O documento do cofre já lido (`PlainVault`) zera todas as suas strings no `Drop`, e o JSON é lido e escrito em buffers com capacidade fixa de 16 MiB, para não deixar cópias de realocação para trás. É uma tentativa de higiene de memória: o alocador e o parser ainda podem ter cópias curtas fora desse controle.
- **Go:** os buffers de entrada, saída e de cada segredo decifrado são zerados com `wipeBytes`, mas o segredo também vira `string` no documento JSON, e `string` em Go é imutável: essa cópia só some quando o coletor de lixo libera a memória. O processo é curto (termina logo depois do dump ou da aplicação).
- **Interface:** a senha digitada vive no estado da tela até concluir, cancelar ou falhar, e então é apagada; strings de JavaScript também não são zeráveis.

**Diálogos e superfície do webview**

- Os diálogos de salvar e abrir arquivo são abertos pelo Rust (`tauri-plugin-dialog`). O `capabilities/default.json` não concede nenhuma permissão `dialog:` ao webview; ele só recebe o caminho escolhido.
- Todos os comandos de backup conferem a origem local da janela e, com PIN configurado, exigem o cofre desbloqueado.

**O que o PIN protege e o que não protege**

- O PIN de 6 dígitos só tranca a **interface do app**: com o cofre bloqueado, a tela e os comandos do app (inclusive backup e restauração) pedem o PIN.
- O **servidor não conhece o PIN**. O gateway em `127.0.0.1:8090`, o `kh run` e o `keyhybrid-server vault-dump` funcionam com o app bloqueado; o PIN não cifra o cofre nem a chave mestra.
- O hash do PIN (Argon2id com salt) fica no chaveiro do sistema e em `~/.keyhybrid/.pin.vault`, arquivos do seu usuário. Com só 1 milhão de combinações, quem lê esse arquivo testa todas offline.
- Quem tem acesso ao seu usuário do sistema passa pelo PIN: ele protege contra alguém olhando a tela destravada, não contra malware nem contra quem tem sua sessão.

**O comando `vault-dump` existe**

- `keyhybrid-server vault-dump` despeja o cofre em claro no stdout. Ele recusa o stdout de terminal, para não pintar segredo na tela por engano, e só roda com o token de revelação na primeira linha do stdin (veja abaixo). O `vault-apply` exige o mesmo token antes do JSON. Não redirecione o dump para arquivo fora do app.

## Os dois tokens locais

O gateway grava dois tokens aleatórios (32 bytes em hex, `0600`) em `~/.keyhybrid/` e troca os dois a cada boot ([#44](https://github.com/in100tiva/KeyHybrid/issues/44)):

| Arquivo | Quem usa | O que libera |
| --- | --- | --- |
| `.cli.token` | agentes e scripts, no cabeçalho `X-KeyHybrid-Token` | `/proxy/<alias>`, `/v1`, as rotas de cadastro e a criação de tokens escopados sem `reveal`. Nunca devolve segredo em claro. |
| `.reveal.token` | só o `kh run` (cabeçalho `X-KeyHybrid-Reveal-Token`), o app desktop (1ª linha do stdin do `vault-dump`/`vault-apply`) e o `kh token create --scopes reveal` (1ª linha do stdin) | `POST /api/keyhybrid/reveal`, `vault-dump` e `vault-apply`, que entregam ou gravam segredo em claro; e, junto com o `.cli.token`, a criação de token escopado com `reveal`. |

O `/reveal` recusa o `.cli.token` com `401` e continua recusando qualquer requisição com `Origin`. A comparação é em tempo constante nos dois casos.

Com `--require-scoped-tokens`, o `/proxy` e o `/v1` recusam o `.cli.token` com `401`; ele segue valendo no cadastro, na listagem e na criação de tokens. Com `--remote-minimal`, um pedido de fora não entra com nenhum dos dois tokens locais ([Gateway exposto fora da máquina](#gateway-exposto-fora-da-máquina)).

O `POST /api/keyhybrid/tokens` com escopo `reveal` (sem diferença de caixa ou espaço) exige os dois tokens: o `.cli.token` e o `.reveal.token` no cabeçalho `X-KeyHybrid-Reveal-Token`. Só com o `.cli.token`, ou vinda de navegador (`Origin`), a resposta é `403` e nada é gravado. Tokens `reveal` criados antes dessa trava são revogados uma vez, na primeira abertura do cofre por esta versão (subida do gateway, ou backup e restauração pelo app, inclusive a prévia), com aviso no stderr desse processo; confira com `kh token list`. Para voltar a usar a integração, recrie o token com `kh token create --scopes reveal`, passando o token de revelação na 1ª linha do stdin, na máquina do gateway.

**Limite honesto:** dois processos do mesmo usuário não se separam por completo. Um processo que consiga ler `~/.keyhybrid/.reveal.token` (ou o `pb_data` e a chave mestra) ainda tira o cofre. A separação protege contra o uso do token que a documentação manda o agente usar no proxy e contra comandos óbvios (`vault-dump | cat`, `curl /reveal` com o `.cli.token`), por exemplo de um agente enganado por prompt injection. Agentes devem receber só o `.cli.token`, nunca o `.reveal.token`.

## Token escopado no `/proxy`

O `/proxy/<alias>` aceita um token escopado (`kh_st_…`) com escopo `proxy` em `X-KeyHybrid-Token`, em `Authorization: Bearer` e, desde a [#85](https://github.com/in100tiva/KeyHybrid/issues/85), no próprio cabeçalho de autenticação do alias (por exemplo `x-api-key` ou `x-goog-api-key`), que é onde alguns SDKs põem a chave. Neste último caminho:

- requisição com `Origin` ou `Sec-Fetch-Site` recebe `403`, inclusive das origens do app;
- o `.cli.token` não vale;
- o gateway apaga esse cabeçalho e a chave real segue no cabeçalho de autenticação do alias, e o destino continua sendo só a `base_url` do alias, com a mesma trava anti-SSRF.

Com token escopado, dá `400`: um `kh_st_` na query (cru ou codificado uma vez) ou em qualquer outro cabeçalho que seguiria ao provedor, e uma query com escape inválido. Assim, um `kh_st_` escrito por extenso (ou codificado uma vez na query) não segue ao provedor pela query nem pelos cabeçalhos. `TRACE`, `TRACK` e `CONNECT`, em qualquer caixa, também quando pedidos por `X-HTTP-Method-Override`, `X-HTTP-Method` ou `X-Method-Override` (inclusive em lista, com `_` no nome ou por `_method` na query), dão `405` em todo o `/proxy`, porque a resposta do `TRACE` devolveria o cabeçalho com a chave. Uma chamada ao `/proxy` dura no máximo 5 minutos, igual ao `/v1`.

**Verbos e prefixos de rota** ([#105](https://github.com/in100tiva/KeyHybrid/issues/105)). Um token com escopo `proxy` (sozinho ou com `list`) pode nascer com `allowed_methods` e `allowed_paths` (`kh token create --read-only`, `--methods`, `--paths`). Lista vazia quer dizer sem essa restrição, ao contrário de `namespaces` e `aliases`.

- Verbo fora da lista dá `403`. A lista aceita `GET`, `HEAD`, `POST`, `PUT`, `PATCH` e `DELETE`; o `OPTIONS` o gateway responde sozinho e nunca segue ao provedor. Contam o verbo real e todo verbo pedido por `X-HTTP-Method-Override`, `X-HTTP-Method`, `X-Method-Override` ou `_method` na query (também nas formas que o PHP lê como `_method`: `.method`, espaço à esquerda, corte no NUL, escape inválido no nome): um `POST` com override para `GET` não passa por token somente leitura, nem um `GET` com override para `DELETE`.
- O caminho depois de `/proxy/<alias>` é comparado na forma escapada que segue ao provedor, depois da checagem que já recusa `..`, `//`, `%2f`, `%2e` e `%5c`. A comparação é por segmento inteiro e exata: `/a/b` libera `/a/b` e `/a/b/c`, não `/a/bc`, `/A/b` nem `/a%2Db`.
- Com `allowed_paths`, também dá `403` o que alguma pilha no provedor pode ler como outro caminho: `;` e `%3b` (servlet lê `..;` como `..`), `%25` (dupla decodificação), segmento que começa com `..`, e os cabeçalhos `X-Original-URL` e `X-Rewrite-URL`.
- As restrições só entram em token `proxy`: com `v1`, `reveal` ou `write` a criação é recusada, porque esses escopos não as conferem.
- Restrição gravada que o gateway não consegue ler, ou com item que a criação recusaria, invalida o token (`401`), em vez de virar token sem restrição. Na listagem ele aparece com `restriction_unreadable` (no `kh token list`, status `ilegível`).
- O `kh token create` confere que o gateway devolveu a restrição pedida. Um gateway anterior a esta versão ignora os campos; nesse caso a CLI revoga o token e sai com erro, sem mostrar o token; se a revogação falhar, avisa que ele continua ativo e mostra o `kh token revoke <id>`.
- Cada recusa fica na auditoria (`proxy`, `403`) com o id do token.

**Limite honesto:** a resposta do provedor chega inteira a quem chamou. Um endpoint do provedor que ecoe o cabeçalho de autenticação (mensagem de erro, rota de depuração) entrega a chave. Enquanto vale, o token escopado sem `allowed_methods` e `allowed_paths` tem o poder da chave em qualquer caminho da `base_url` do alias; com eles, tem o poder da chave dentro dos verbos e prefixos liberados. Ele é limitado pelo `expires_at`, revogável e auditado. Somente leitura depende de o provedor respeitar a semântica do verbo: uma API que altera dados em `GET` continua alterando. A query e o corpo não são conferidos: um token com `POST` na lista não impede `PUT`, `PATCH` ou `DELETE` em provedor que aceite `_method` no corpo do formulário. Também não é conferido um `kh_st_` codificado num cabeçalho ou codificado mais de uma vez na query: um token posto assim segue ao provedor. O caminho e a query, mesmo de uma chamada recusada, ficam no log de requisições do gateway em `pb_data`. Um binário anterior a esta versão, apontado para o mesmo cofre, não conhece as restrições e trata o token como sem elas.

## Gateway exposto fora da máquina

O padrão é loopback. Para um agente em outra máquina (VM de nuvem, CI) usar o `/proxy` sem receber a chave, o gateway precisa atender por um host público, e aí as rotas administrativas não podem ir junto ([#105](https://github.com/in100tiva/KeyHybrid/issues/105)). Receita em [docs/USAGE.md](docs/USAGE.md#agentes-em-vm-remota).

**`--remote-minimal`** (`KEYHYBRID_REMOTE_MINIMAL=1`) separa o pedido local do pedido de fora:

- **Local** é o pedido com `Host` loopback, sem cabeçalho de encaminhamento (`Forwarded`, `Via`, `X-Forwarded-*`, `X-Real-IP`, `True-Client-IP`, `CF-Connecting-IP`) e que chega por Unix socket ou por TCP com par loopback. Qualquer outra coisa é de fora. Num pedido que chega direto ao gateway, o cliente só consegue se rebaixar para "de fora": o par vem do sistema, não dele.
- **De fora** só alcança `/proxy/*`, `/v1/*`, `GET /api/keyhybrid/keys`, `/api/health` e `/api/keyhybrid/health`. Cadastro e edição de chaves, `/reveal`, tokens, auditoria e as demais rotas do gateway (`/api/keyhybrid/*`, `/api/ai/proxy/chat`) respondem `403` antes de qualquer conferência de token. A rota liberada precisa estar no caminho como chegou e no caminho normalizado: `/api/keyhybrid/tokens/..%2F..%2F..%2Fv1%2Fx`, que o roteador entregaria ao handler de tokens, responde `404` sem rodar handler. A mesma conferência passou a valer para o bloqueio do painel e das APIs nativas do PocketBase.
- **De fora só entra token escopado.** `/proxy`, `/v1` e a listagem recusam o `.cli.token` e o `kh-<alias>` sozinho com `401`. Um `.cli.token` vazado não serve pelo host público.
- A recusa por rota vai só para o log do gateway. As recusas `401` e `403` de `/proxy`, `/v1` e da listagem continuam na auditoria, mesmo sem token.

**Modo estrito no `/proxy`.** Com `--require-scoped-tokens`, o `/proxy` passa a exigir `kh_st_` com escopo `proxy`, como o `/v1` já exigia. Antes, o `.cli.token` continuava valendo ali. A listagem, nesse modo, só deixa de responder sem token.

**`--allowed-hosts` sozinho não fecha nada.** Ele só libera o `Host`. Sem `--remote-minimal`, cadastro, tokens, auditoria e `/reveal` atendem pelo host extra, protegidos só pelos tokens locais, e o gateway avisa no boot. O comportamento antigo foi mantido de propósito: em Docker com porta publicada todo pedido chega pela rede do container, e ligar a trava sozinha deixaria essas instalações sem administração.

**O que não fecha**

- **Encaminhador que esconde a origem.** Atrás de um proxy ou túnel na mesma máquina (ou ligado ao Unix socket), toda conexão chega de loopback e o `Host` é o cliente que escolhe. O que separa o pedido de fora é só o cabeçalho de encaminhamento que o proxy acrescenta. Um túnel TCP ou terminador de TLS que repassa bytes (`ssh -R`, stunnel, socat, nginx `stream`, HAProxy `mode tcp`) e um proxy HTTP que não acrescenta o cabeçalho deixam passar por local um pedido de fora com `Host: 127.0.0.1`: ele alcança as rotas administrativas (que ainda pedem o `.cli.token`), a listagem sem token e o `/v1` com `kh-<alias>` sem token. O gateway não tem como distinguir esse caso. Use um proxy HTTP que sempre acrescente `X-Real-IP` ou `X-Forwarded-For`, ou termine o TLS no próprio gateway, e confira de fora com o `Host` forjado (item 5 da [receita](docs/USAGE.md#agentes-em-vm-remota)).
- **Volume na auditoria.** Quem alcança o host público, mesmo sem token, soma uma linha em `audit_events` a cada recusa de `/proxy`, `/v1` e da listagem. Não há poda. Limite a taxa no proxy ou no firewall, ou exija mTLS.
- **Preflight.** O `OPTIONS` é respondido pelo CORS antes da trava (`204`, sem rodar handler); o pedido real que vem depois leva `403`.
- **TLS é por sua conta.** Sem `--tls-cert`/`--tls-key` ou um proxy com TLS na frente, token e resposta trafegam em claro. `--tls-client-ca` (mTLS) fecha a porta para quem não tem o certificado de cliente.
- **Quem está na máquina do gateway** continua com as rotas administrativas, como antes.
- **O token escopado vazado** vale até expirar ou ser revogado, dentro do que ele libera: use `--aliases`, `--read-only`, `--paths`, `--rpm` e `--expires-at` curtos.

## Serviço de sistema (Linux)

No modo de usuário, um processo com o seu usuário consegue ler o cofre. O serviço de sistema ([#84](https://github.com/in100tiva/KeyHybrid/issues/84)) roda o gateway com um usuário próprio. A release publica os arquivos desse modo. O `./install_linux.sh --sistema --versao vX.Y.Z` baixa cada um, confere pelo `SHA256SUMS.txt` antes de instalar como root e só então ativa o serviço; sem `--sistema`, nada é ativado.

**Pré-requisitos** (sem eles, o modo não protege nada)

- O seu usuário fora dos grupos `docker`, `lxd`, `incus-admin`, `libvirt` e `disk`, que equivalem a root, e do `input`, que lê o teclado; `/usr/local`, `/usr/local/lib` e `/etc/systemd/system` do root, sem escrita de grupo (ex.: `staff` no Debian) ou de outros.
- `sudo` sempre com senha, sem `NOPASSWD`.
- Sessão Wayland, num terminal nativo de Wayland (GNOME Terminal ou Console, Konsole, kitty, foot), ou num tty; não X11 (Xorg) nem terminal X11 como xterm ou urxvt, que roda no XWayland: no X11, qualquer programa com o seu usuário lê o que você digita, inclusive a senha de administrador.
- `kernel.yama.ptrace_scope` em 1 ou mais: com 0, qualquer programa com o seu usuário lê a memória do terminal e do pedido de senha, inclusive a senha de administrador.
- Instalação na própria máquina, não por SSH, com o `sudo` sem ticket global (`timestamp_type=global`, `!tty_tickets`) e sem log de entrada e saída (`log_input`, `log_output`): o instalador recusa cada um.
- Servidor, `kh-vault`, unit e action do polkit vindos da release e conferidos pelo `SHA256SUMS.txt`, nunca de uma pasta que um agente edita.

**O que fecha**

- O cofre, a chave mestra selada e o token de revelação ficam em `/var/lib/keyhybrid` (`0700`, usuário `keyhybrid`).
- A chave mestra é selada por uma KEK cifrada pelo `systemd-creds` com `--with-key=auto`. Numa máquina com TPM2, uma cópia do disco não abre o cofre em outro lugar.
- Exportar ou restaurar o cofre exige root. Pelo `pkexec`, o polkit pede a senha de administrador a cada vez.

**O que não fecha**

- Quem está no grupo `keyhybrid-cli` (você e os agentes com o seu usuário) lê o token de uso e fala com o gateway pela porta 8090 e pelo socket `/run/keyhybrid/gateway.sock`: usa as chaves e pode cadastrar, trocar e apagar chaves.
- Com o serviço parado, outro programa local pode ocupar a porta 8090 e receber o que for enviado a ela.
- Um agente pode abrir o mesmo pedido de senha do backup. Só aprove um pedido que você mesmo acabou de iniciar.
- Um programa com o seu usuário pode trocar o app, o atalho dele ou o `sudo` que você digita, e capturar o próximo backup ou a sua senha de administrador, que abre tudo. Na instalação, rode `/usr/bin/bash ./install_linux.sh --sistema …`: o `#!/usr/bin/env bash` acha o `bash` pelo PATH, e um `~/.local/bin/bash` falso viria antes; dentro do script, o PATH é fixo até a compilação do app.
- Depois de um `sudo` com senha, outro processo no mesmo terminal pode virar root por alguns minutos sem novo pedido, e exportar o cofre sem passar pelo polkit. `Defaults timestamp_timeout=0` no sudoers desliga esse prazo.
- O que foi lido antes da migração continua exposto: troque essas chaves no provedor.
- TPM resetado, Secure Boot alterado ou sistema reinstalado podem perder a KEK, e o cofre não abre mais. Mantenha o `.khvault` em dia.

## Nosso compromisso

| Etapa | Prazo alvo |
| --- | --- |
| Confirmação de recebimento | 72 horas |
| Avaliação inicial e severidade | 7 dias |
| Correção de falhas críticas/altas | 30 dias |
| Divulgação coordenada | Após correção e release |

Você será creditado no advisory e no `CHANGELOG.md`, se desejar.

## Práticas recomendadas para usuários

- Mantenha o gateway escutando apenas em loopback (`127.0.0.1:8090`). Se um agente em outra máquina precisa dele, exponha com TLS, `--allowed-hosts` e `--remote-minimal`, e entregue só um token escopado com `--read-only`/`--paths` ([receita](docs/USAGE.md#agentes-em-vm-remota), [limites](#gateway-exposto-fora-da-máquina)).
- Ao usar Docker, publique a porta como `-p 127.0.0.1:8090:8090`.
- Nunca faça commit de `~/.keyhybrid`, `pb_data/` ou de arquivos `.env`.
- **Chave mestra em repouso, por plataforma.** No Windows, `~/.keyhybrid/.master.key.wrapped` é selada por DPAPI e só abre para o mesmo usuário na mesma máquina. No Linux ela fica no chaveiro do sistema (Secret Service, ex. gnome-keyring), destravado no login, e o `.master.key.wrapped` guarda só um marcador sem nada secreto ([#40](https://github.com/in100tiva/KeyHybrid/issues/40)): copiar `~/.keyhybrid` sozinho já não abre o cofre. **Limite honesto:** com o chaveiro destravado, qualquer processo da sua sessão consegue ler o item; a proteção é contra cópia do disco ou da pasta, não contra malware do seu usuário. **Recuperação:** se o chaveiro for recriado ou o item for apagado, a chave mestra se perde e o cofre volta só pelo `.khvault`, então mantenha o backup em dia. Sem Secret Service (container, sem sessão D-Bus) a chave volta a ser um arquivo `0600` em claro e o gateway avisa em todo boot; nesse caso cifre o disco ou o volume. Instalações antigas migram sozinhas no primeiro boot com o chaveiro disponível: o arquivo em claro só é trocado pelo marcador depois de a chave ser gravada e lida de volta do chaveiro.
- Rotacione a chave real no provedor se suspeitar de exposição — o cofre não impede o uso indevido de uma chave já vazada.
- Prefira chave com validade curta e escopo mínimo no provedor, e registre os dois no KeyHybrid (`expira_em`, `escopo_provedor`, [#87](https://github.com/in100tiva/KeyHybrid/issues/87)). O cofre só avisa; quem recusa a chave vencida é o provedor. O token local também edita esses campos (auditado como `keys.meta`). Para a recusa de um escopo que contém a chave não virar teste de palpite, só a chave com 16 caracteres ou mais é comparada, e a rota aceita até 6 edições por minuto por chave; prefira segredo longo e aleatório.
