# Changelog

Todas as mudanças relevantes deste projeto são documentadas neste arquivo.

O formato segue [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/) e o projeto adere ao [Versionamento Semântico](https://semver.org/lang/pt-BR/).

## [Não publicado]

### Adicionado

- **`AGENTS.md` e receita para Windows, Cloudflare Tunnel e segredo de rede** ([#105](https://github.com/in100tiva/KeyHybrid/issues/105)): a raiz ganha um guia curto para o agente de IA que usa o gateway (como chamar, o que cada resposta significa, o que não fazer). O `docs/USAGE.md` ganha, em "Agentes em VM remota", o passo a passo no Windows com Cloudflare Tunnel, o uso do token como segredo de rede (`Authorization: Bearer`, com a precedência entre os cabeçalhos), a lista de 9 sondas com o diagnóstico de cada falha e um prompt modelo.
- **`remote_minimal` no health** ([#105](https://github.com/in100tiva/KeyHybrid/issues/105)): `GET /api/keyhybrid/health` passa a informar se o `--remote-minimal` está ligado. Só com `"require_scoped_tokens": false`, um agente remoto concluía que o gateway estava aberto.
- **`kh run --proxy NOME_URL=alias[/caminho]`** ([#85](https://github.com/in100tiva/KeyHybrid/issues/85)): o comando filho usa a chave de serviço sem receber o segredo. A variável da chave (`-e` ou `--fd`) leva um token escopado só com `proxy`, restrito aos aliases do `--proxy` e ao namespace do `-n`, com validade de 24 h e revogado no fim; `NOME_URL` leva a URL do alias no gateway. Os aliases fora do `--proxy` continuam sendo revelados.
- **Arquivos do serviço de sistema na release** ([#84](https://github.com/in100tiva/KeyHybrid/issues/84)): a unit `keyhybrid-sistema.service` (usuário próprio, KEK obrigatória e socket do app em `/run/keyhybrid/gateway.sock`), o `kh-vault` (backup e restauração do cofre do serviço, pelo `pkexec`) e a action do polkit saem em cada release, cobertos pelo `SHA256SUMS.txt`. O `./install_linux.sh --sistema --versao vX.Y.Z` baixa esses arquivos, confere cada um pelo `SHA256SUMS.txt` e só então instala como root.
- **Aviso de `--proxy` no `kh run`** ([#85](https://github.com/in100tiva/KeyHybrid/issues/85)): ao entregar ao comando o segredo de uma chave de serviço, sem `--proxy`, o `kh run` sugere no stderr o `--proxy NOME_URL=<alias>`, sem mudar o código de saída (não avisa para IA, `github` e `vercel`, com gateway fora de `http://` nem quando a listagem não aceita o token local). O `docs/USAGE.md` ganha a seção `kh run --proxy`: tabela por provedor com fonte, cadastro de alias com `x-api-key`/`x-goog-api-key` pela API e ordem de preferência para agentes.
- **Detalhe na auditoria** ([#86](https://github.com/in100tiva/KeyHybrid/issues/86)): `audit_events` ganha o campo `detail` (JSON), com migração para os cofres que já existem. O `GET /api/keyhybrid/audit` passa a aceitar também o token de revelação (`X-KeyHybrid-Reveal-Token`, sem `Origin`) e devolve `detail` só nesse caso; só com o `.cli.token`, a resposta sai sem `detail`.
- **`./install_linux.sh --sistema --versao vX.Y.Z`** ([#84](https://github.com/in100tiva/KeyHybrid/issues/84)): instala o serviço de sistema a partir da release, com cada arquivo conferido pelo `SHA256SUMS.txt` antes de ir para o root, e migra o cofre do home por ida e volta conferida, só com backup `.khvault` de menos de 24 h e confirmação digitada. Sem argumentos, nada muda; argumento desconhecido agora mostra o uso e sai com código 2.
- **App desktop no modo serviço de sistema** ([#84](https://github.com/in100tiva/KeyHybrid/issues/84)): com `/usr/local/lib/keyhybrid/kh-vault` instalado, o app fala com o gateway só pelo socket `/run/keyhybrid/gateway.sock`, lê o token de uso em `/run/keyhybrid/cli.token`, não sobe servidor próprio e faz backup e restauração por `pkexec`, com a senha do sistema. Sem esse arquivo, nada muda; o instalador do modo é o `./install_linux.sh --sistema`, que migra o cofre antigo por ida e volta conferida e pede para rotacionar as chaves.
- **Validade e escopo da chave no provedor** ([#87](https://github.com/in100tiva/KeyHybrid/issues/87)): os campos `expira_em` (AAAA-MM-DD) e `escopo_provedor` (até 200 caracteres) ficam por chave, editados em `POST /api/keyhybrid/keys/<id>/meta` com o token local ou um `kh_st_` com `write`, com rastro em `keys.meta`, e vão no backup `.khvault`. São só informativos: o gateway não recusa a chave vencida. O `aviso` aparece na listagem autenticada e no `kh list` (coluna AVISO e `expira_em` no `--json`; o escopo nunca sai no `kh list`).
- **Validade e escopo no app desktop** ([#87](https://github.com/in100tiva/KeyHybrid/issues/87)): o botão **validade** de cada chave edita `expira_em` e `escopo_provedor` sem reenviar o segredo e mostra onde ver a validade e o escopo no painel do provedor, com o link da doc oficial. O `aviso` aparece como ⚠ na linha da chave e no rodapé. Com gateway anterior à rota de edição, o app mostra o erro HTTP 404.
- **Verbos e prefixos de rota no token escopado do `/proxy`** ([#105](https://github.com/in100tiva/KeyHybrid/issues/105)): `kh token create` ganha `--read-only` (igual a `--methods GET,HEAD`), `--methods` e `--paths`; na API, `allowed_methods` e `allowed_paths`. Verbo ou caminho fora da lista dá `403` auditado; o verbo vale também para `X-HTTP-Method-Override`, `X-HTTP-Method`, `X-Method-Override` e `_method`, e o caminho é comparado por segmento inteiro. Lista vazia mantém o comportamento atual. Só em token com escopo `proxy` (sozinho ou com `list`). Cofres existentes ganham as duas colunas no primeiro boot. Contra um gateway anterior, que ignora os campos, o `kh token create` revoga o token e sai com erro.
- **Cabeçalho e prefixo de autenticação no app desktop** ([#105](https://github.com/in100tiva/KeyHybrid/issues/105)): o cadastro de chave de serviço mostra os campos **Cabeçalho** e **Prefixo** (`auth_header`/`auth_prefix`), antes só pela API, e a lista ganha o serviço **plane** (`https://api.plane.so`, `X-API-Key`, sem prefixo). `PLANE_API_KEY` passa a ser reconhecida na importação de `.env`.
- **`KH_TOKEN_SCOPED=1` no `kh run`** ([#105](https://github.com/in100tiva/KeyHybrid/issues/105)): força o token de `KH_TOKEN`/`KEYHYBRID_TOKEN` no cabeçalho `X-KeyHybrid-Token` mesmo sem o prefixo `kh_st_` à vista, para VMs que trocam o token do ambiente por um marcador. Sem token no ambiente, sai com código 2.
- **Receita "Agentes em VM remota"** ([#105](https://github.com/in100tiva/KeyHybrid/issues/105)): `docs/USAGE.md` mostra como ligar um agente de outra máquina ao `/proxy` sem entregar a chave, e o `SECURITY.md` ganha a seção "Gateway exposto fora da máquina".

### Segurança

- **`--remote-minimal`** ([#105](https://github.com/in100tiva/KeyHybrid/issues/105)): com a flag (ou `KEYHYBRID_REMOTE_MINIMAL=1`), um pedido que não nasce na máquina do gateway (`Host` de loopback, sem cabeçalho de encaminhamento, por Unix socket ou TCP de loopback) só alcança `/proxy`, `/v1`, a listagem e o health, e os três primeiros só com token escopado `kh_st_…` (o health responde sem token, como já fazia). Cadastro, `/reveal`, tokens e auditoria respondem `403` de fora. `--allowed-hosts` sem a flag continua como antes e passa a avisar no boot. Limite: na frente do gateway só serve proxy HTTP que acrescente cabeçalho de encaminhamento; túnel TCP esconde a origem (`SECURITY.md`, "Gateway exposto fora da máquina").
- **`--require-scoped-tokens` agora vale no `/proxy`** ([#105](https://github.com/in100tiva/KeyHybrid/issues/105)): no modo estrito o `/proxy` aceitava o `.cli.token`; agora exige `kh_st_…` com escopo `proxy`, como o `/v1`. Quem usa o modo estrito e chama o `/proxy` com o token local precisa de um token escopado.
- **Bloqueio de rota não é mais enganado por `..%2F`** ([#105](https://github.com/in100tiva/KeyHybrid/issues/105)): o roteador separa os segmentos antes de decodificar, e um caminho como `/api/collections/x/..%2F..%2F..%2Fv1%2Fy` chegava ao handler nativo do PocketBase passando pelo bloqueio, que via `/v1/y`. Agora a rota liberada precisa estar também no caminho como chegou; esses pedidos respondem `404`.
- **O `kh` não manda mais token ao `http_proxy`** ([#85](https://github.com/in100tiva/KeyHybrid/issues/85)): com `KH_GATEWAY` `http://` (só loopback) ou `unix://`, o cliente do `kh` ignora o proxy do ambiente. Antes, um host de loopback escrito em maiúsculas passava na checagem, mas o Go só pula o proxy para `localhost` em minúsculas, e o token de revelação, os segredos revelados e o token local iam em claro ao `http_proxy`.
- **App desktop não-dumpable no Linux** ([#84](https://github.com/in100tiva/KeyHybrid/issues/84)): outro processo do mesmo usuário, sem privilégio, não abre mais os descritores nem o ambiente do processo principal do app em `/proc`. Efeitos colaterais: `gdb` e `strace` no app só como root; e, como o `xdg-desktop-portal` recusa processo não-dumpable, o seletor de arquivo é sempre o do próprio GTK e o app não lê mais o tema claro/escuro do sistema pelo portal.

## [0.3.0] - 2026-12-02

### Adicionado

- **Último uso persistido** ([#87](https://github.com/in100tiva/KeyHybrid/issues/87)): o último uso de cada chave fica gravado no cofre e aparece como `dias_sem_uso` na listagem autenticada e no `kh list --json`. Sobrevive ao restart do gateway; a coluna é semeada com a data da atualização. A escrita grava só a coluna `ultimo_uso_em`, no primeiro uso de cada dia (UTC). Contam como uso a revelação (`kh run` e clientes que guardam o segredo em cache, inclusive a resposta 304), o `/v1` e o proxy; o `/v1/models` não conta.
- **Token escopado no cabeçalho do provedor no `/proxy`** ([#85](https://github.com/in100tiva/KeyHybrid/issues/85)): o `/proxy/<alias>` aceita um `kh_st_…` com escopo `proxy` no próprio cabeçalho de autenticação do alias (`x-api-key`, `x-goog-api-key`), como mandam os SDKs que não usam `Authorization: Bearer`. O cabeçalho é apagado e a chave real segue no cabeçalho de autenticação do alias; requisição com `Origin` ou `Sec-Fetch-Site` sem token explícito recebe `403` (antes, sem token, era `401`), e o `.cli.token` não vale nesse cabeçalho. Com token escopado, um `kh_st_` na query ou em outro cabeçalho que seguiria ao provedor, ou uma query com escape inválido, dá `400`, e `TRACE`, `TRACK` e `CONNECT` (em qualquer caixa, também quando pedidos por `X-HTTP-Method-Override`, `X-HTTP-Method` ou `X-Method-Override`, inclusive em lista, com `_` no nome ou por `_method` na query) dão `405` em todo o `/proxy`.

### Alterado

- **Teto do `/proxy`**: de 120 s para 5 min por chamada, igual ao `/v1`; o teto antigo cortava respostas longas em streaming.
- **Licença**: o projeto passa de MIT para [Apache-2.0](LICENSE), que soma ao MIT a concessão explícita de patentes e a proteção de marca. As versões já publicadas (até a 0.2.0) continuam sob MIT.

### Segurança

- **Token escopado com `reveal`:**
  - o `POST /api/keyhybrid/tokens` passa a exigir também o token de revelação quando os escopos incluem `reveal`; só com o `.cli.token`, a resposta é `403` e nada é gravado;
  - o `kh token create` com escopo `reveal` lê o token de revelação na 1ª linha do stdin e manda os dois cabeçalhos; sem ele, sai com código 1 antes de falar com o gateway. A trava só vale depois que o gateway reinicia com esta versão;
  - `service_tokens` ganha `created_by` (`local-cli` ou `local-reveal`).
- **Revogação dos tokens `reveal` antigos:**
  - na primeira abertura do cofre por esta versão (subida do gateway, ou backup e restauração pelo app, inclusive a prévia), todo token escopado com `reveal` criado antes dela é revogado uma vez, com aviso no stderr do processo que abriu o cofre (id, nome e data); confira com `kh token list` (STATUS revogado);
  - quem usava um (por exemplo, a integração do Cais) precisa recriá-lo com `kh token create --scopes reveal ...`, passando o token de revelação na 1ª linha do stdin, na máquina do gateway, e trocar o token no serviço.

## [0.2.0] - 2026-11-27

### Adicionado

- **`kh list`** ([#51](https://github.com/in100tiva/KeyHybrid/issues/51)): lista os aliases cadastrados com tipo, provedor e modelo padrão, sem segredo, `base_url` nem `auth_header`; `--json` para agentes e scripts.
- **Lembrete de backup** ([#53](https://github.com/in100tiva/KeyHybrid/issues/53)): a tela principal mostra há quantos dias foi o último `.khvault` (ou que nunca houve um), com destaque a partir de 7 dias e um atalho para o backup.
- **Uso por alias** ([#55](https://github.com/in100tiva/KeyHybrid/issues/55)): o gateway registra o último uso e o último status HTTP de cada alias no `/v1` e no `/proxy` (em memória, sem segredo) e grava uma linha de log por requisição do `/v1` (alias, modelo pedido e devolvido, status, duração). O app mostra "usado há X · HTTP N" e destaca 401/403 (chave recusada pelo provedor).
- **CI de vulnerabilidades** ([#49](https://github.com/in100tiva/KeyHybrid/issues/49)): `govulncheck` no job Go e `cargo audit` no job Rust, com versões fixadas.
- **Instaladores desktop**: cada release `v*` passa a publicar `KeyHybrid_<versão>_amd64.deb`, `KeyHybrid_<versão>_x64_en-US.msi` e `KeyHybrid_<versão>_x64-setup.exe` com o `keyhybrid-server` embutido, cobertos por `SHA256SUMS.txt` e pela atestação de procedência.
- **CI do desktop em Rust**: job `Desktop Rust (Tauri)` no `.github/workflows/ci.yml`, com `cargo fmt --all -- --check` e `cargo clippy --all-targets --locked -- -D warnings` no `ubuntu-latest`, bibliotecas do Tauri v2 (WebKitGTK 4.1) e cache do Cargo.
- **Revisão de dependências**: `.github/workflows/dependency-review.yml` comenta no PR e bloqueia merges que introduzam dependências com severidade alta.
- **Política de segurança**: seção sobre os dois advisories sem correção upstream (`glib` e `disintegration/imaging`) e por que eles não são alcançáveis no KeyHybrid.
- **Procedência dos artefatos**: os binários e checksums de cada release recebem *build provenance* assinado pelo GitHub (`actions/attest-build-provenance`) e a imagem do GHCR passa a ser publicada com `provenance: mode=max` e SBOM.
- **Notas de release categorizadas**: `.github/release.yml` agrupa as mudanças por área (segurança, interface, gateway, dependências, CI e documentação).
- **OpenSSF Scorecard**: análise semanal da postura de segurança do repositório, publicada no code scanning e no painel público do Scorecard.
- **Bundle de procedência no release**: cada release passa a anexar `provenance.intoto.jsonl` com a atestação de build gerada pelo GitHub, permitindo conferir a origem dos binários com `gh attestation verify --bundle provenance.intoto.jsonl --repo in100tiva/KeyHybrid`.
- **Importar `.env` para o cofre** ([#18](https://github.com/in100tiva/KeyHybrid/issues/18)): **Importar .env** no dock (e no estado vazio da lista) abre uma área mascarada onde se cola o conteúdo ou se solta o arquivo. As chaves conhecidas (`OPENROUTER_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`/`GOOGLE_API_KEY`, `OPENAI_API_KEY`, `GITHUB_TOKEN`/`GH_TOKEN`, `SUPABASE_ACCESS_TOKEN`, `VERCEL_TOKEN`) aparecem numa prévia com provedor, apelido e os 4 últimos caracteres e são gravadas pelo mesmo `save_vault_key` do cadastro manual (AES-256-GCM no gateway). O prefixo da chave vence o nome da variável, a importação nunca sobrescreve um apelido existente e devolve a chave ativa de antes; no fim, uma checklist (apagar o `.env`, girar as chaves) e o comando `kh run` para rodar o projeto sem o arquivo.
- **Backup e restauração do cofre** ([#26](https://github.com/in100tiva/KeyHybrid/issues/26)): **Backup** no dock abre a etapa *Backup e restauração*, que salva o cofre inteiro num arquivo único `.khvault` (Argon2id `m=64 MiB, t=3, p=4` + AES-256-GCM com o cabeçalho como AAD, salt e nonce novos por arquivo) protegido por uma senha própria de pelo menos 12 caracteres, sem recuperação, e restaura com prévia sem segredos em dois modos: **Mesclar** (padrão; apelidos que já existem ficam intocados e aparecem como conflito) ou **Substituir tudo** (exige digitar `SUBSTITUIR` e grava antes um backup de segurança em `~/.keyhybrid/backups/`). O `keyhybrid-server` ganhou os subcomandos `vault-dump` e `vault-apply` (pipe, sem rota HTTP, validação pelas regras do cadastro e gravação numa única transação), os diálogos são abertos pelo Rust sem permissão de diálogo no webview, o status do último backup fica em `~/.keyhybrid/backup-status.json` e o CI passa a rodar `cargo test`.
- **Testes da interface**: `pnpm run test` em `apps/desktop` (`node --test`, sem dependência nova), também no CI e no `make test`.

### Alterado

- **Chave mestra no chaveiro do sistema (Linux)** ([#40](https://github.com/in100tiva/KeyHybrid/issues/40)): a chave sai do disco para o Secret Service (gnome-keyring), e o `.master.key.wrapped` passa a guardar só um marcador. A migração do arquivo antigo grava no chaveiro, lê de volta e confere antes de trocar o arquivo; qualquer falha deixa o arquivo como estava, com aviso. Com o marcador e o chaveiro trancado, o servidor espera até 60 s e falha alto, nunca cria chave nova. Sem sessão D-Bus (container), segue em arquivo com aviso em todo boot. Recuperação, se o chaveiro for recriado: o backup `.khvault`.
- **Mensagens do `kh run`** ([#52](https://github.com/in100tiva/KeyHybrid/issues/52)): gateway fora, alias ausente (com a lista dos cadastrados) e token recusado dizem o próximo comando exato.
- **`keyhybrid.service` endurecido** ([#50](https://github.com/in100tiva/KeyHybrid/issues/50)): `NoNewPrivileges`, `UMask=0077`, `LockPersonality`, `RestrictRealtime`, `RestrictSUIDSGID`, `SystemCallArchitectures=native` e `MemoryDenyWriteExecute`.
- **Dependências do desktop** ([#48](https://github.com/in100tiva/KeyHybrid/issues/48)): saem `pocketbase` e `pocketbase-typegen`, que nada usava e puxava o `better-sqlite3` nativo; o `--config.dangerouslyAllowAllBuilds=true` sai da instalação, do CI e do release.
- **Documentação da chave mestra** ([#39](https://github.com/in100tiva/KeyHybrid/issues/39)): README, SECURITY, SPEC e o app descrevem por plataforma onde a chave fica (Windows: DPAPI; Linux: chaveiro do sistema desde a #40), e que o backup portátil é o `.khvault`.
- **PocketBase no novo endereço**: o módulo saiu do GitHub (repositório arquivado) para `ganigeorgiev.com/pocketbase/pocketbase`; o gateway sobe da v0.40.6 para a v0.42.3 (com `dbx` e `ozzo-validation` também nos caminhos novos) e passa a compilar com Go 1.27.4 (`toolchain` no `go.mod`). A v0.42 trouxe um middleware global que responde 401 a todo `Authorization` que não seja token do PocketBase: ele é desligado no gateway, porque o `/v1` e o `kh run` usam `Bearer kh-<alias>` e o token local, e um teste trava essa regra para as próximas atualizações do Dependabot.
- **`workflow_dispatch` do `release.yml`**: disparos manuais passam a só ensaiar o build dos binários e instaladores (gerando os artifacts da execução), sem publicar uma release fora de tags `v*`; tags de pré-release publicam só o gateway.
- **SvelteKit 3**: interface migrada de `@sveltejs/kit` 2.x para 3.4 e de `@sveltejs/adapter-static` 3.x para 4.x. A configuração deixou de ficar em `svelte.config.js` (arquivo removido) e passou para o plugin `sveltekit()` em `apps/desktop/vite.config.js`; o `tsconfig.json` agora estende o `$app/tsconfig` gerado pelo próprio kit.
- `make check` e `make fmt` passam a cobrir o código Rust (`cargo fmt`), e o `docs/INSTALL.md` documenta o requisito de **Node.js 22.17+** e `pnpm` 10 no lugar de `npm`.
- **Tokens de menor privilégio**: nenhum workflow declara permissão de escrita no nível do arquivo; `codeql.yml`, `container.yml`, `dependency-review.yml` e `release.yml` concentram a escrita apenas no job que realmente precisa dela, e os demais rodam com `contents: read`.
- **Actions fixadas por SHA**: todas as `uses:` dos workflows estão presas ao commit SHA da versão usada (com a tag ao lado, em comentário), e as imagens base do `Dockerfile` estão presas ao digest SHA-256 da imagem — o Dependabot continua atualizando as duas coisas.
- **Drag-and-drop da janela**: `dragDropEnabled: false` no `tauri.conf.json`, para o drop HTML5 do `.env` chegar à interface; soltar um arquivo fora da área de importação é barrado e não abre o arquivo na janela.

### Corrigido

- **Troca silenciosa de modelo** ([#42](https://github.com/in100tiva/KeyHybrid/issues/42)): o `/v1` não reenvia mais com `openrouter/auto` quando o provedor devolve 404; o erro volta ao cliente como veio. O `GET /api/keyhybrid/keys` passou a ser só leitura: ele ativava a primeira chave e regravava o `default_model`. A ativação automática fica no cadastro e na exclusão.
- **Cofre ilegível em silêncio** ([#41](https://github.com/in100tiva/KeyHybrid/issues/41)): sem a chave mestra e com o `data.db` presente, o servidor recusa subir em vez de criar chave nova. Segredo que não decifra vira 500 claro no `/proxy`, no `/v1` e no `/reveal`, nunca cabeçalho vazio ao provedor. A chave é lida uma vez no boot, respeitando o `--dir`, e a restauração recusa segredo já cifrado.
- **Exclusão de chave com um clique** ([#54](https://github.com/in100tiva/KeyHybrid/issues/54)): o app pede confirmação inline, que nomeia o alias.
- **Token local trocado por uma segunda instância do gateway** ([#37](https://github.com/in100tiva/KeyHybrid/issues/37)): o gateway agora abre a porta 8090 antes de rotacionar o `~/.keyhybrid/.cli.token`. Uma instância que encontra a porta ocupada sai com erro claro e não invalida o token de quem está atendendo, que antes deixava o `kh run` e o `/proxy` com "token recusado". No Linux, com o `keyhybrid.service` habilitado, o app e o `run_linux.sh` passam a pedir `systemctl --user start` em vez de subir um servidor próprio, que segurava a porta com o binário antigo durante atualizações. A ordem segura de atualização está em `docs/USAGE.md`.
- **Lints do Rust**: os avisos que o `cargo clippy -D warnings` acusava em `vault.rs`, `lib.rs` e `gateway.rs` foram resolvidos (`if` aninhados colapsados com *let chains* do Rust 2024 e uso de `is_multiple_of`); o comando `save_vault_key` mantém a assinatura plana exigida pelo `invoke` do Tauri.

### Segurança

- **Token de revelação separado** ([#44](https://github.com/in100tiva/KeyHybrid/issues/44)): o `/api/keyhybrid/reveal` aceita só o novo `~/.keyhybrid/.reveal.token` (cabeçalho `X-KeyHybrid-Reveal-Token`), lido por dentro pelo `kh run`. O `.cli.token`, usado no `/proxy`, deixa de revelar segredo. `vault-dump` e `vault-apply` exigem esse token na 1ª linha do stdin, e o app o envia. Os dois tokens só são trocados depois de reservar a porta.
- **`/v1` com autenticação de verdade** ([#43](https://github.com/in100tiva/KeyHybrid/issues/43)): `Bearer kh-<alias>` de um alias existente continua funcionando sem token; alias desconhecido dá 404 com a lista; qualquer outro Bearer, ou só `X-Provider`, exige o token local.
- **Rotas nativas do PocketBase fechadas** ([#46](https://github.com/in100tiva/KeyHybrid/issues/46)): o build usa `-tags no_ui` (sem painel `/_/`), e tudo fora de `/api/keyhybrid/*`, `/v1/*`, `/proxy/*` e do health responde 404.
- **Listagem sem token reduzida** ([#47](https://github.com/in100tiva/KeyHybrid/issues/47)): sem o token local, o `GET /api/keyhybrid/keys` devolve só id, alias e tipo.
- **Sem core dump** ([#45](https://github.com/in100tiva/KeyHybrid/issues/45)): o binário zera o `RLIMIT_CORE` (soft e hard) ao iniciar, o que cobre o servidor e os filhos do `kh run`, e o `keyhybrid.service` usa `LimitCORE=0`.
- **Senha do backup** ([#56](https://github.com/in100tiva/KeyHybrid/issues/56)): ao criar um `.khvault`, senhas de 12 a 15 caracteres precisam de 3 classes, e qualquer senha precisa de 6 caracteres distintos; restaurar aceita backups antigos. SECURITY e USAGE explicam que o PIN só tranca a interface.
- Os avisos do GitHub Advisory que atingiam a linha 2.x do `@sveltejs/kit` deixam de se aplicar, e o `cookie` transitivo passa a ser resolvido em `2.0.2`.
- **Chave da OpenAI não vai mais para a OpenRouter**: no cadastro manual, uma chave `sk-proj-`/`sk-svcacct-` colada ficava com o provedor padrão (`openrouter`) e o gateway a enviaria à OpenRouter. Agora o prefixo é reconhecido e a chave vira o serviço `openai`, com destino fixo `https://api.openai.com`.

### Planejado

- Instaladores `.deb` e `.msi` publicados como anexos de release (build verificado em ambiente desktop com WebKit/WebView2).
- Suporte a mais provedores no gateway, mantendo o contrato compatível com a API da OpenAI.

## [0.1.0] - 2026-11-23

Primeira versão pública do KeyHybrid: cofre *zero-knowledge* de chaves de IA com gateway local compatível com a API da OpenAI.

### Adicionado

- **Cofre desktop** em Tauri v2 + Svelte 5, com cofre criptografado, desbloqueio por PIN de 6 dígitos e sincronização local via SQLite.
- **Criptografia em repouso** com AES-256-GCM e chave mestra local (`~/.keyhybrid/.master.key`, permissão `0600`), protegida por Windows DPAPI / Linux Secret Service e limpeza de memória com `Zeroize`.
- **Gateway local** em Go (PocketBase) em `http://127.0.0.1:8090/v1`, compatível com clientes OpenAI, com endpoints de chat, áudio e vídeo.
- **Isolamento por alias**: clientes e agentes usam apenas tokens virtuais (`Bearer kh-openrouter`), e a chave real é injetada em RAM no momento da chamada HTTPS.
- **CLI `kh run`** para iniciar processos com as variáveis de ambiente resolvidas a partir do cofre, sem persistir segredos.
- **Proteções do gateway**: verificação de `Host` (anti DNS rebinding), `Origin`, `Sec-Fetch-Site` e `Cross-Origin-Resource-Policy`; bloqueio de requisições *state-changing* vindas de outros sites.
- **Fallback de guardrail** para a OpenRouter: em `HTTP 404` de modelo, o gateway reroteia para `openrouter/auto`.
- **Distribuição**: releases com binários do gateway (Linux, macOS, Windows), imagem de container pública no GHCR e documentação publicada no GitHub Pages.
- **Qualidade**: CI (Go + Svelte), CodeQL para `go` e `javascript-typescript`, Dependabot para Go, npm, Cargo, Actions e Docker, além de templates de issue/PR e política de segurança.

### Segurança

- `.gitignore` e `.dockerignore` endurecidos contra commit acidental de segredos, `pb_data/` e artefatos locais.

### Notas de migração

- Não há migração: esta é a primeira release pública. Use a seção *Abrir issue* para relatar incompatibilidades.

[0.3.0]: https://github.com/in100tiva/KeyHybrid/releases/tag/v0.3.0
[0.2.0]: https://github.com/in100tiva/KeyHybrid/releases/tag/v0.2.0
[0.1.0]: https://github.com/in100tiva/KeyHybrid/releases/tag/v0.1.0
[Não publicado]: https://github.com/in100tiva/KeyHybrid/compare/v0.3.0...HEAD
