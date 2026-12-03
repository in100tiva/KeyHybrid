#!/usr/bin/env bash
set -e
set -o pipefail

ROOT_DIR="$(cd "$(dirname "$0")" && pwd)"

uso() {
  echo "uso: ./install_linux.sh [--sistema --versao vX.Y.Z]" >&2
}

falha() {
  printf 'ERRO: %s\n' "$*" >&2
  exit 1
}

# Sem argumento, segue o modo de usuário; a versão entra na URL que o root baixa, por isso a regex é estrita
ler_argumentos() {
  SISTEMA=0
  VERSAO=
  if [ "$#" -eq 0 ]; then return 0; fi
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --sistema) SISTEMA=1; shift ;;
      --versao)
        if [ "$#" -lt 2 ]; then uso; return 2; fi
        VERSAO="$2"
        shift 2
        ;;
      *) uso; return 2 ;;
    esac
  done
  if [ "$SISTEMA" != 1 ] || ! [[ "$VERSAO" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]]; then
    uso
    return 2
  fi
}

# Confere cada arquivo pedido pela linha única do SHA256SUMS.txt; as outras linhas da release são ignoradas
conferir_sha256sums() {
  local dir="$1" f n linha linhas=""
  shift
  for f in "$@"; do
    n=$(awk -v f="$f" '$2 == f {n++} END {print n+0}' "$dir/SHA256SUMS.txt") || return 1
    if [ "$n" != 1 ]; then
      echo "SHA256SUMS.txt traz $n linhas para $f (esperada 1)" >&2
      return 1
    fi
    linha=$(awk -v f="$f" '$2 == f' "$dir/SHA256SUMS.txt") || return 1
    linhas+="$linha"$'\n'
  done
  printf '%s' "$linhas" | (cd "$dir" && sha256sum --quiet --strict -c -) || {
    echo "conferência pelo SHA256SUMS.txt falhou" >&2
    return 1
  }
}

# Migra só com .khvault de menos de 24 h; o resto da conferência é a ida e volta do cofre
decidir_migracao() {
  local casa="$1" arquivo="$2" agora="$3" cabecalho mtime idade
  if [ ! -e "$casa/.keyhybrid/pb_data/data.db" ]; then
    # cofre antigo ao lado do binário (dataDirCriando): a chave mestra fica no home, o cofre não
    if [ -e "$casa/.keyhybrid/.master.key.wrapped" ] || [ -e "$casa/.keyhybrid/.master.key" ]; then
      echo "ERRO: há chave mestra em ~/.keyhybrid, mas o cofre não está em ~/.keyhybrid/pb_data (instalação antiga, com o cofre ao lado do binário): feche o KeyHybrid, mova essa pasta pb_data para ~/.keyhybrid/pb_data e rode de novo" >&2
      return 1
    fi
    echo nada
    return 0
  fi
  if [ ! -s "$casa/.keyhybrid/.reveal.token" ]; then
    echo "ERRO: token de revelação antigo ausente; abra o KeyHybrid uma vez" >&2
    return 1
  fi
  if [ ! -f "$arquivo" ]; then
    echo "ERRO: faça agora um backup .khvault pelo app (Backup) e informe o caminho" >&2
    return 1
  fi
  cabecalho=$(head -c 8 -- "$arquivo" | od -An -tx1 | tr -d ' \n')
  if [ "$cabecalho" != 4b485641554c5400 ]; then
    echo "ERRO: $arquivo não é um .khvault (cabeçalho inválido)" >&2
    return 1
  fi
  mtime=$(stat -L -c %Y -- "$arquivo") || return 1
  idade=$((agora - mtime))
  # simplificação: o .khvault só é conferido pelo cabeçalho e pela idade (abrir exige a senha do app), conferir o conteúdo se o instalador ganhar o leitor do formato
  if [ "$idade" -lt 0 ] || [ "$idade" -ge 86400 ]; then
    echo "ERRO: o backup precisa ter menos de 24 h: faça outro pelo app" >&2
    return 1
  fi
  echo migrar
}

# Antes de tocar em qualquer coisa: grupos, sudo, sessão, systemd, arquitetura e o backup
prechecar_sistema() {
  local grupo grupos regras v arquivo=""
  [ "$(id -u)" -ne 0 ] || falha "rode como o seu usuário, sem sudo: o script chama o sudo onde precisa"
  # grupos do processo (a sessão aberta mantém o gid até reiniciar) e do /etc/group (o próximo login)
  grupos=$(id -nG) && grupos+=" $(id -nG "$(id -un)")" || falha "não consegui listar os seus grupos"
  for grupo in $grupos; do
    case "$grupo" in
      docker|lxd|incus-admin|libvirt|disk) falha "o grupo $grupo equivale a root; saia dele (no lugar do docker, use o Docker rootless) e reinicie a máquina: sessões e agentes abertos continuam com o grupo" ;;
      input) falha "o grupo input lê o teclado cru; saia dele e reinicie a máquina: sessões e agentes abertos continuam com o grupo" ;;
    esac
  done
  # o pkexec e a unit confiam no que está abaixo destas pastas: escrita de grupo ou de outros troca o kh-vault
  for v in /usr/local /usr/local/lib /etc/systemd/system; do
    case "$(stat -L -c '%u %a' -- "$v")" in
      0\ *[0145][0145]) ;;
      *) falha "$v precisa ser do root e sem escrita de grupo ou de outros (confira com stat -c '%U %a' $v)" ;;
    esac
  done
  regras=$(sudo -l) || falha "sudo -l falhou: confira a senha do sudo"
  case "$regras" in
    *NOPASSWD*|*'!authenticate'*) falha "há sudo sem senha (NOPASSWD) numa regra: remova-a antes de instalar" ;;
    *timestamp_type=global*|*'!tty_tickets'*) falha "o ticket do sudo vale em todos os terminais (timestamp_type=global ou !tty_tickets): um agente em outro terminal viraria root durante a instalação; remova do sudoers" ;;
  esac
  # log de E/S do sudo gravaria em disco o cofre que passa pelo stdin do sudo
  if grep -Eq '(^|[^!_[:alnum:]])log_(input|output|stdin|stdout|stderr|ttyin|ttyout)([^_[:alnum:]]|$)|(^|[^O])LOG_(INPUT|OUTPUT):' <<<"$regras"; then
    falha "o sudo grava a entrada ou a saída dos comandos (log_input/log_output ou LOG_INPUT/LOG_OUTPUT): o cofre antigo iria em claro para esse log; desligue antes de instalar"
  fi
  case "${XDG_SESSION_TYPE:-}" in
    wayland|tty) ;;
    *) falha "sessão ${XDG_SESSION_TYPE:-desconhecida} (XDG_SESSION_TYPE): rode numa sessão Wayland ou num tty; no X11 (Xorg), qualquer programa com o seu usuário lê o teclado, inclusive a senha de administrador" ;;
  esac
  [ -z "${SSH_CONNECTION:-}" ] || falha "rode na própria máquina (sessão Wayland ou tty local), não por SSH: a conferência do polkit vale para a sessão de onde o instalador roda, não para a sessão local dos agentes"
  v=$(cat /proc/sys/kernel/yama/ptrace_scope 2>/dev/null) || falha "kernel sem Yama (/proc/sys/kernel/yama/ptrace_scope): qualquer programa com o seu usuário lê a memória do terminal, inclusive a senha de administrador"
  [ "$v" -ge 1 ] 2>/dev/null || falha "kernel.yama.ptrace_scope=$v: qualquer programa com o seu usuário lê a memória do terminal e do pedido de senha, inclusive a senha de administrador; use 1 ou mais (sysctl kernel.yama.ptrace_scope=1 e um arquivo em /etc/sysctl.d)"
  v=$(systemctl --version) || falha "systemctl indisponível"
  v=${v#systemd }
  v=${v%% *}
  if ! [[ "$v" =~ ^[0-9]+$ ]] || [ "$v" -lt 250 ]; then falha "systemd $v: é preciso 250 ou mais (systemd-creds)"; fi
  [ -x /usr/bin/setpriv ] && [ -x /usr/bin/systemd-creds ] || falha "setpriv e systemd-creds precisam estar em /usr/bin"
  case "$(uname -m)" in
    x86_64) ARCH=amd64 ;;
    aarch64) ARCH=arm64 ;;
    *) falha "arquitetura $(uname -m) sem binário na release" ;;
  esac
  PATH=$PATH_USUARIO command -v pnpm >/dev/null 2>&1 || falha "instale o pnpm 10 (veja docs/INSTALL.md) e rode de novo: com --sistema, o app é compilado depois da migração"
  if [ -e "$HOME/.keyhybrid/pb_data/data.db" ]; then
    read -r -p "Caminho do backup .khvault feito agora pelo app: " arquivo || falha "sem resposta"
    arquivo=${arquivo/#\~/$HOME}
  fi
  MIGRAR=$(decidir_migracao "$HOME" "$arquivo" "$(date +%s)") || exit 1
}

# Roda como root sob env -i: a URL é fixa, sem variável de ambiente que troque a origem
instalar_artefatos() {
  local versao="$1" arch="$2" base f
  base="https://github.com/in100tiva/KeyHybrid/releases/download/$versao"
  tmp=$(mktemp -d) || return 1
  trap 'rm -rf -- "$tmp"' EXIT
  for f in SHA256SUMS.txt "keyhybrid-server-linux-$arch" kh-vault keyhybrid-sistema.service io.github.in100tiva.keyhybrid.kh-vault.policy; do
    curl -q -fsSL --proto =https --proto-redir =https --connect-timeout 20 --speed-limit 1024 --speed-time 60 -o "$tmp/$f" "$base/$f" || { echo "falha ao baixar $f da release $versao" >&2; return 1; }
  done
  conferir_sha256sums "$tmp" "keyhybrid-server-linux-$arch" kh-vault keyhybrid-sistema.service io.github.in100tiva.keyhybrid.kh-vault.policy || return 1
  install -d -o root -g root -m 0755 /usr/local/lib/keyhybrid &&
  install -o root -g root -m 0755 "$tmp/keyhybrid-server-linux-$arch" /usr/local/lib/keyhybrid/keyhybrid-server &&
  install -o root -g root -m 0755 "$tmp/kh-vault" /usr/local/lib/keyhybrid/kh-vault &&
  install -o root -g root -m 0644 "$tmp/keyhybrid-sistema.service" /etc/systemd/system/keyhybrid.service &&
  install -o root -g root -m 0644 "$tmp/io.github.in100tiva.keyhybrid.kh-vault.policy" /usr/share/polkit-1/actions/io.github.in100tiva.keyhybrid.kh-vault.policy
}

instalar_sistema() {
  echo "[2/5] Instalando o servidor de sistema (release $VERSAO, linux-$ARCH)..."
  local volta='Nada do cofre antigo foi apagado. Para voltar ao modo de usuário: sudo systemctl disable --now keyhybrid.service && sudo rm -f /usr/local/lib/keyhybrid/kh-vault && ./install_linux.sh'
  # atualização: o cofre já mora no serviço; voltar ao modo de usuário deixaria o app num cofre vazio no home
  [ "$MIGRAR" = migrar ] || [ ! -e /usr/local/lib/keyhybrid/kh-vault ] || volta='O modo sistema já estava ativo e o cofre segue em /var/lib/keyhybrid: não volte ao modo de usuário; corrija o problema e rode de novo o --sistema.'
  [ -x /usr/bin/pkexec ] || falha "pkexec ausente: instale com sudo apt-get install pkexec"
  if [ "$MIGRAR" = migrar ]; then
    command -v secret-tool >/dev/null || falha "instale libsecret-tools (sudo apt-get install libsecret-tools)"
  fi
  getent group keyhybrid-cli >/dev/null || sudo groupadd --system keyhybrid-cli || falha "não consegui criar o grupo keyhybrid-cli"
  getent passwd keyhybrid >/dev/null || sudo useradd --system --gid keyhybrid-cli --home-dir /var/lib/keyhybrid --no-create-home --shell /usr/sbin/nologin keyhybrid || falha "não consegui criar o usuário keyhybrid"
  sudo usermod -aG keyhybrid-cli "$(id -un)" || falha "não consegui pôr o seu usuário no grupo keyhybrid-cli"
  sudo env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin bash -c "set -o pipefail; $(declare -f conferir_sha256sums instalar_artefatos)
instalar_artefatos \"\$1\" \"\$2\"" _ "$VERSAO" "$ARCH" || falha "release $VERSAO não baixada ou não conferida pelo SHA256SUMS.txt (veja acima) $volta"
  echo "[3/5] Instalando o serviço de sistema (keyhybrid.service)..."
  # 64 hex: o kh-vault lê a KEK em hex (docs/USAGE.md)
  sudo env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin bash -c 'set -eo pipefail; umask 077; f=/etc/credstore.encrypted/keyhybrid-master.key; if [ -e "$f" ]; then exit 0; fi; install -d -m 0700 /etc/credstore.encrypted; head -c 32 /dev/urandom | od -An -v -tx1 | tr -d " \n" | systemd-creds encrypt --with-key=auto --name=master.key - "$f"' || falha "não consegui selar a KEK com systemd-creds $volta"
  sudo systemctl daemon-reload || falha "systemctl daemon-reload falhou $volta"
  # Regra local do polkit que libere o kh-vault sem senha ou guarde a autorização (AUTH_ADMIN_KEEP) anula o auth_admin da action; 2 = pede senha
  local rc=0 detalhes
  detalhes=$(pkcheck --action-id io.github.in100tiva.keyhybrid.kh-vault --process "$$" 2>/dev/null) || rc=$?
  [ "$rc" = 2 ] || falha "o polkit não pede a senha de administrador para o kh-vault (pkcheck saiu com $rc; 0 = liberado sem senha, 127 = action não registrada): confira as regras em /etc/polkit-1/rules.d e /usr/share/polkit-1/rules.d. $volta"
  case "$detalhes" in
    *retains_authorization_after_challenge*) falha "uma regra do polkit guarda a autorização do kh-vault por alguns minutos (AUTH_ADMIN_KEEP): depois de um backup, outro processo da sessão exportaria o cofre sem senha; troque por AUTH_ADMIN em /etc/polkit-1/rules.d. $volta" ;;
  esac
  if [ -e "$HOME/.config/systemd/user/keyhybrid.service" ]; then
    systemctl --user disable --now keyhybrid.service || falha "não consegui parar o serviço de usuário $volta"
  fi
  pkill -x -u "$(id -un)" keyhybrid-serve || true # sem processo, o pkill sai com 1; com -u, não toca no serviço de sistema
  sudo systemctl enable keyhybrid.service || falha "systemctl enable falhou $volta"
  sudo systemctl restart keyhybrid.service || falha "systemctl restart falhou $volta" # reinstalação e atualização pegam o binário novo
  pronto=0
  for _ in $(seq 1 20); do
    if sudo test -s /run/keyhybrid/cli.token; then pronto=1; break; fi
    sleep 0.5
  done
  if [ "$pronto" != 1 ]; then
    sudo journalctl -u keyhybrid -n 20 --no-pager >&2
    falha "o serviço não subiu $volta"
  fi
  [ "$MIGRAR" != migrar ] || migrar_cofre
  mkdir -p "$HOME/.keyhybrid" "$HOME/.local/bin"
  ln -sfn /run/keyhybrid/cli.token "$HOME/.keyhybrid/.cli.token"
  ln -sf /usr/local/lib/keyhybrid/keyhybrid-server "$HOME/.local/bin/kh"
}

# Segredos só por pipe e variável não exportada: nunca em argumento, ambiente ou disco
dump_antigo() {
  { cat -- "$HOME/.keyhybrid/.reveal.token"; printf '\n'; } | KEYHYBRID_HOME="$HOME" /usr/local/lib/keyhybrid/keyhybrid-server vault-dump
}

cofre_ref() {
  KEYHYBRID_HOME="$REF" KEYHYBRID_REQUIRE_KEK=1 KEYHYBRID_KEK_FD=3 /usr/local/lib/keyhybrid/keyhybrid-server "$@" 3< <(printf %s "$KEK")
}

# Sai logo depois de apagar o cofre antigo e de novo no fim: falha no passo 4 não pode engolir o aviso
aviso_migracao() {
  echo "ROTACIONE no provedor TODAS as chaves que já existiam: até hoje qualquer programa com o seu usuário podia lê-las."
  echo "Tokens escopados (kh token), auditoria e último uso não foram migrados; recrie os tokens."
}

migrar_cofre() {
  local resposta ref_hash svc_hash chave
  echo "Conferindo o cofre antigo por ida e volta antes de tocar nele..."
  REF=$(mktemp -d) || falha "mktemp falhou"
  trap 'rm -rf -- "$REF"; sudo -k' EXIT
  mkdir -m 0700 "$REF/.keyhybrid" || falha "não consegui criar a referência temporária"
  (umask 077; head -c 32 /dev/urandom | od -An -v -tx1 | tr -d ' \n' > "$REF/.keyhybrid/.reveal.token") || falha "não consegui gerar o token da referência"
  KEK=$(head -c 32 /dev/urandom | od -An -v -tx1 | tr -d ' \n')
  dump_antigo | sudo /usr/local/lib/keyhybrid/kh-vault apply --mode merge >/dev/null || falha "não consegui levar o cofre antigo para o serviço; $volta"
  { cat -- "$REF/.keyhybrid/.reveal.token"; printf '\n'; dump_antigo; } | cofre_ref vault-apply --mode merge >/dev/null || falha "a referência não aceitou o cofre antigo; $volta"
  ref_hash=$({ cat -- "$REF/.keyhybrid/.reveal.token"; printf '\n'; } | cofre_ref vault-dump | sha256sum) || falha "não consegui despejar a referência; $volta"
  # o hash sai do lado do root: o cofre do serviço em claro nunca passa por um pipe do seu usuário (/proc/<pid>/fd)
  svc_hash=$(sudo env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin bash -c 'set -o pipefail; /usr/local/lib/keyhybrid/kh-vault dump | sha256sum') || falha "não consegui despejar o cofre do serviço; $volta"
  [ "$ref_hash" = "$svc_hash" ] || falha "o cofre do serviço difere da ida e volta do cofre antigo; $volta"
  unset KEK
  read -r -p 'Chaves conferidas no serviço. Digite apagar para remover o cofre antigo do home: ' resposta || falha "sem resposta"
  if [ "$resposta" != apagar ]; then
    falha "cofre antigo mantido em ~/.keyhybrid: o modo sistema não protege nada enquanto ele existir; rode de novo o --sistema para apagar antes de cadastrar ou trocar chaves no app (com chave nova no serviço, a conferência não bate mais)"
  fi
  rm -rf -- "$HOME/.keyhybrid/pb_data" "$HOME/.keyhybrid/bin" || falha "não consegui apagar o cofre antigo"
  rm -f -- "$HOME/.keyhybrid/.master.key.wrapped" "$HOME/.keyhybrid/.master.key" "$HOME/.keyhybrid/.reveal.token" "$HOME/.config/systemd/user/keyhybrid.service" || falha "não consegui apagar os arquivos antigos"
  aviso_migracao
  systemctl --user daemon-reload || falha "systemctl --user daemon-reload falhou"
  # mesmo nome do Go (filepath.Abs limpa o caminho em usuarioChaveiro): HOME com barra no fim não deixa o item para trás
  chave="master-key:$(realpath -ms -- "$HOME/.keyhybrid")" || falha "realpath falhou"
  secret-tool clear service KeyHybrid username "$chave" || falha "apague à mão o item do chaveiro: secret-tool clear service KeyHybrid username \"$chave\""
}

# Carregado com source (teste das funções puras): só define as funções
if (return 0 2>/dev/null); then return 0; fi

ler_argumentos "$@" || exit 2

echo "========================================================"
echo "  KeyHybrid - Instalador Oficial para Linux (Desktop)   "
echo "========================================================"

# o ticket do sudo não sobrevive ao instalador: outro processo no mesmo terminal viraria root
# PATH fixo até o passo 4: um sudo, od ou id falso em ~/.local/bin não roda com o ticket do sudo
if [ "$SISTEMA" = 1 ]; then PATH_USUARIO=$PATH; PATH=/usr/sbin:/usr/bin:/sbin:/bin; trap 'sudo -k' EXIT; prechecar_sistema; fi

# 1. Instalar dependências de sistema do Tauri v2 + WebKit2GTK se necessário (Ubuntu/Debian)
if command -v apt-get >/dev/null 2>&1; then
  echo "[1/5] Verificando bibliotecas de sistema (WebKit2GTK / LibSecret / ALSA)..."
  sudo apt-get update -y
  sudo apt-get install -y \
    libwebkit2gtk-4.1-dev \
    build-essential \
    curl \
    wget \
    file \
    libxdo-dev \
    libssl-dev \
    libayatana-appindicator3-dev \
    librsvg2-dev \
    libsecret-1-dev \
    libasound2-dev \
    portaudio19-dev \
    ffmpeg
  if [ "$SISTEMA" = 1 ]; then sudo apt-get install -y pkexec libsecret-tools; fi
fi

if [ "$SISTEMA" = 1 ]; then
  instalar_sistema
  sudo -k; PATH=$PATH_USUARIO # o passo 4 roda código de terceiros (pnpm install, build.rs, proc-macros) neste terminal: sem ticket do sudo valendo, e com o PATH do usuário para achar pnpm e cargo
else
  # 2. Compilar o Servidor Gateway em Go (PocketBase + AES-256-GCM Vault)
  echo "[2/5] Compilando o Gateway Local em Go (apps/server/keyhybrid-server)..."
  cd "$ROOT_DIR/apps/server"
  go build -tags no_ui -trimpath -buildvcs=false -ldflags="-s -w" -o keyhybrid-server .
  chmod +x keyhybrid-server

  # O cofre fica em ~/.keyhybrid/pb_data (não ao lado do binário)
  mkdir -p "$HOME/.keyhybrid/bin"
  cp -f keyhybrid-server "$HOME/.keyhybrid/bin/keyhybrid-server"
  mkdir -p "$HOME/.local/bin" && ln -sf "$HOME/.keyhybrid/bin/keyhybrid-server" "$HOME/.local/bin/kh"
  if [ ! -e "$HOME/.keyhybrid/pb_data" ] && [ -f pb_data/data.db ]; then
    cp -a pb_data "$HOME/.keyhybrid/pb_data" && chmod 700 "$HOME/.keyhybrid/pb_data"
  fi

  # 3. Gateway como serviço do usuário: sobe sozinho a cada login
  echo "[3/5] Instalando o serviço keyhybrid (systemd --user)..."
  mkdir -p "$HOME/.config/systemd/user"
  cp -f keyhybrid.service "$HOME/.config/systemd/user/keyhybrid.service"
  pkill -x keyhybrid-serve || true # instância avulsa do run_linux.sh seguraria a porta 8090
  systemctl --user daemon-reload
  systemctl --user enable keyhybrid.service
  systemctl --user restart keyhybrid.service # reinstalação: pega o binário novo
fi

# 4. Desktop App (Svelte 5 + Tauri v2) em release
echo "[4/5] Compilando o Desktop App (apps/desktop)..."
cd "$ROOT_DIR/apps/desktop"
if ! command -v pnpm >/dev/null 2>&1; then
  echo "ERRO: instale o pnpm 10 (veja docs/INSTALL.md) e rode de novo." >&2
  exit 1
fi
pnpm install --frozen-lockfile
pnpm run tauri build --no-bundle

# 5. Atalho no menu de aplicativos
echo "[5/5] Criando atalho no menu..."
mkdir -p "$HOME/.local/share/applications"
cat > "$HOME/.local/share/applications/keyhybrid.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=KeyHybrid
Comment=Cofre local de chaves de API
Exec=$ROOT_DIR/apps/desktop/src-tauri/target/release/desktop
Icon=$ROOT_DIR/apps/desktop/src-tauri/icons/128x128.png
Terminal=false
Categories=Utility;Security;
EOF

echo "Instalação concluída. Abra o KeyHybrid pelo menu de aplicativos (ou ./run_linux.sh)."

if [ "$SISTEMA" = 1 ]; then
  echo "Saia e entre de novo na sessão (grupo keyhybrid-cli) e reinicie os agentes."
  echo "Confira: id -nG (sem docker, input, disk, lxd, incus-admin ou libvirt) e sudo -l (sem NOPASSWD)."
  if [ "$MIGRAR" = migrar ]; then
    aviso_migracao
  fi
fi
