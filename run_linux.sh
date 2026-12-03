#!/usr/bin/env bash
set -e

ROOT_DIR="$(cd "$(dirname "$0")" && pwd)"
# Presente só no modo serviço de sistema (install_linux.sh --sistema): o gateway é o serviço do sistema
SISTEMA_KH_VAULT=/usr/local/lib/keyhybrid/kh-vault

# 1. Garantir que o Gateway Go esteja compilado e rodando em 127.0.0.1:8090
if [ ! -e "$SISTEMA_KH_VAULT" ] && [ ! -f "$ROOT_DIR/apps/server/keyhybrid-server" ]; then
  echo "[KeyHybrid] Compilando servidor Go..."
  (cd "$ROOT_DIR/apps/server" && go build -tags no_ui -trimpath -buildvcs=false -ldflags="-s -w" -o keyhybrid-server .)
fi

if [ -e "$SISTEMA_KH_VAULT" ]; then
  # Serviço de sistema (o app usa o mesmo sinal): subir como root é do usuário, não deste script
  nc -z 127.0.0.1 8090 >/dev/null 2>&1 || echo "[KeyHybrid] O gateway é o serviço de sistema e está parado: sudo systemctl start keyhybrid.service" >&2
elif ! nc -z 127.0.0.1 8090 >/dev/null 2>&1; then
  echo "[KeyHybrid] Iniciando Gateway Seguro em http://127.0.0.1:8090 ..."
  if systemctl --user is-enabled --quiet keyhybrid.service 2>/dev/null; then
    # Instalado pelo install_linux.sh: o serviço cuida do gateway (#37)
    systemctl --user start keyhybrid.service
  else
    (cd "$ROOT_DIR/apps/server" && nohup ./keyhybrid-server serve --http=127.0.0.1:8090 >/tmp/keyhybrid-server.log 2>&1 &)
  fi
  sleep 1
fi

# 2. Iniciar a interface Desktop Tauri (release, se já compilado pelo install_linux.sh)
echo "[KeyHybrid] Abrindo interface Desktop..."
RELEASE_BIN="$ROOT_DIR/apps/desktop/src-tauri/target/release/desktop"
if [ -x "$RELEASE_BIN" ]; then
  exec "$RELEASE_BIN"
fi
cd "$ROOT_DIR/apps/desktop"
if command -v bun >/dev/null 2>&1; then
  bun run tauri dev
else
  npm run tauri dev
fi
