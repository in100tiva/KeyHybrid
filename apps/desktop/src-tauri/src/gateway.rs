use crate::vault::{SecretHolder, assert_local_origin, has_vault_pin, is_unlocked};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Debug, Serialize, Deserialize)]
pub struct HealthStatus {
    pub status: String,
    pub app: String,
    pub timestamp: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct KeySafeView {
    pub id: String,
    pub alias: String,
    pub provider: String,
    pub masked_key: String,
    pub virtual_token: String,
    pub default_model: String,
    pub active: bool,
    #[serde(default)]
    pub updated: String,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub base_url: Option<String>,
    // Último uso/status do alias (#55): o gateway só devolve com o token local
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_status: Option<u16>,
}

#[derive(Debug, Serialize, Deserialize)]
struct KeyCreatePayload {
    pub alias: String,
    pub provider: String,
    pub secret_key: String,
    pub default_model: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,
}

/// Socket do gateway no serviço de sistema. Só o root e o serviço criam arquivo em /run/keyhybrid,
/// então ninguém se passa pelo gateway, como dá para fazer na porta 8090.
const SOCKET_DO_SERVICO: &str = "/run/keyhybrid/gateway.sock";
const TOKEN_DO_SERVICO: &str = "/run/keyhybrid/cli.token";
const REMEDIO_DO_SERVICO: &str = "rode `sudo systemctl start keyhybrid.service` e confira se o seu usuário está no grupo keyhybrid-cli (vale depois de entrar de novo na sessão)";

/// Cliente HTTP do app. No modo sistema, todo pedido sai pelo socket do serviço e o host da URL é ignorado.
fn cliente(segundos: u64) -> Result<Client, String> {
    cliente_em(
        crate::modo_sistema().then_some(Path::new(SOCKET_DO_SERVICO)),
        segundos,
    )
}

#[cfg_attr(not(unix), allow(unused_variables))]
fn cliente_em(socket: Option<&Path>, segundos: u64) -> Result<Client, String> {
    let builder = Client::builder().timeout(Duration::from_secs(segundos));
    #[cfg(unix)]
    let builder = match socket {
        // O erro do reqwest só cita a URL (porta 8090), que não é por onde o app fala aqui
        Some(s) if !s.exists() => {
            return Err(format!(
                "Socket do serviço ausente ou sem acesso em {}: {REMEDIO_DO_SERVICO}",
                s.display()
            ));
        }
        Some(s) => builder.unix_socket(s),
        None => builder,
    };
    builder.build().map_err(|e| e.to_string())
}

/// Lê o token e tira as bordas; arquivo vazio ou ilegível conta como ausente.
fn ler_token(caminho: &Path) -> Option<String> {
    std::fs::read_to_string(caminho)
        .ok()
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
}

/// Token local do gateway. Modo usuário: o mesmo arquivo que o `kh run` lê. Modo sistema: o do serviço.
/// Rotas de escrita exigem o header.
fn cli_token() -> Result<String, String> {
    const AUSENTE: &str = "Token local ausente: abra o gateway do KeyHybrid uma vez";
    if crate::modo_sistema() {
        return ler_token(Path::new(TOKEN_DO_SERVICO)).ok_or_else(|| {
            format!("Token do serviço ausente em {TOKEN_DO_SERVICO}: {REMEDIO_DO_SERVICO}")
        });
    }
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .map_err(|_| AUSENTE.to_string())?;
    ler_token(&PathBuf::from(home).join(".keyhybrid").join(".cli.token"))
        .ok_or_else(|| AUSENTE.to_string())
}

#[tauri::command]
pub async fn check_gateway_health(gateway_url: String) -> Result<HealthStatus, String> {
    let client = cliente(3)?;

    let url = format!("{}/api/keyhybrid/health", gateway_url.trim_end_matches('/'));

    let resp = match client.get(&url).send().await {
        Ok(r) => r,
        Err(_) => {
            crate::ensure_gateway_running();
            tokio::time::sleep(Duration::from_millis(700)).await;
            client
                .get(&url)
                .send()
                .await
                .map_err(|e| format!("Gateway offline: {e}"))?
        }
    };

    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status()));
    }

    resp.json::<HealthStatus>()
        .await
        .map_err(|e| format!("Resposta inválida: {e}"))
}

#[tauri::command]
pub async fn list_vault_keys(gateway_url: String) -> Result<Vec<KeySafeView>, String> {
    let client = cliente(5)?;

    let url = format!("{}/api/keyhybrid/keys", gateway_url.trim_end_matches('/'));
    // Sem o token o gateway devolve só id, alias e kind.
    let token = cli_token()?;

    let resp = client
        .get(&url)
        .header("X-KeyHybrid-Token", token.as_str())
        .send()
        .await
        .map_err(|e| format!("Falha ao conectar ao Gateway: {e}"))?;

    if !resp.status().is_success() {
        return Err(format!("Erro HTTP {}", resp.status()));
    }

    resp.json::<Vec<KeySafeView>>()
        .await
        .map_err(|e| format!("Erro ao ler chaves: {e}"))
}

// Um campo por argumento é exigido pelo contrato de `invoke` do Tauri.
#[allow(clippy::too_many_arguments)]
#[tauri::command]
pub async fn save_vault_key(
    window: tauri::WebviewWindow,
    gateway_url: String,
    alias: String,
    provider: String,
    secret_key: String,
    default_model: String,
    kind: Option<String>,
    base_url: Option<String>,
) -> Result<KeySafeView, String> {
    assert_local_origin(&window)?;
    let clean_alias = alias.trim().to_string();
    let holder = SecretHolder {
        secret: secret_key.trim().to_string(),
    };

    if clean_alias.is_empty() || holder.secret.is_empty() {
        return Err("Informe um nome para a chave e o valor da chave secreta.".to_string());
    }

    if has_vault_pin().unwrap_or(false) && !is_unlocked() {
        return Err(
            "Cofre bloqueado. Digite seu PIN de 6 dígitos para autorizar salvar chaves."
                .to_string(),
        );
    }

    let token = cli_token()?;

    // 1. Registrar no Gateway Go local para disponibilizar em http://127.0.0.1:8090/v1
    let client = cliente(5)?;

    let url = format!("{}/api/keyhybrid/keys", gateway_url.trim_end_matches('/'));
    let payload = KeyCreatePayload {
        alias: clean_alias,
        provider,
        secret_key: holder.secret.clone(),
        default_model,
        kind,
        base_url,
    };

    let resp = client
        .post(&url)
        .header("X-KeyHybrid-Token", token.as_str())
        .json(&payload)
        .send()
        .await
        .map_err(|e| format!("O Gateway Go está offline ou inacessível: {e}"))?;

    if resp.status() == reqwest::StatusCode::UNAUTHORIZED {
        return Err("Token local recusado: reinicie o gateway do KeyHybrid".to_string());
    }

    if !resp.status().is_success() {
        let body = resp.text().await.unwrap_or_default();
        return Err(format!("Erro no Gateway: {body}"));
    }

    resp.json::<KeySafeView>()
        .await
        .map_err(|e| format!("Erro ao decodificar resposta: {e}"))
}

#[tauri::command]
pub async fn activate_vault_key(
    window: tauri::WebviewWindow,
    gateway_url: String,
    id: String,
) -> Result<(), String> {
    assert_local_origin(&window)?;
    let token = cli_token()?;

    let client = cliente(5)?;

    let url = format!(
        "{}/api/keyhybrid/keys/{}/activate",
        gateway_url.trim_end_matches('/'),
        id
    );

    let resp = client
        .post(&url)
        .header("X-KeyHybrid-Token", token.as_str())
        .send()
        .await
        .map_err(|e| format!("Falha ao ativar chave: {e}"))?;

    if resp.status() == reqwest::StatusCode::UNAUTHORIZED {
        return Err("Token local recusado: reinicie o gateway do KeyHybrid".to_string());
    }

    if !resp.status().is_success() {
        return Err(format!("Erro HTTP {}", resp.status()));
    }

    Ok(())
}

#[tauri::command]
pub async fn delete_vault_key(
    window: tauri::WebviewWindow,
    gateway_url: String,
    id: String,
    _alias: String,
) -> Result<(), String> {
    assert_local_origin(&window)?;
    if has_vault_pin().unwrap_or(false) && !is_unlocked() {
        return Err(
            "Cofre bloqueado. Digite seu PIN de 6 dígitos para autorizar excluir chaves."
                .to_string(),
        );
    }

    let token = cli_token()?;

    let client = cliente(5)?;

    let url = format!(
        "{}/api/keyhybrid/keys/{}",
        gateway_url.trim_end_matches('/'),
        id
    );

    let resp = client
        .delete(&url)
        .header("X-KeyHybrid-Token", token.as_str())
        .send()
        .await
        .map_err(|e| format!("Falha ao excluir do Gateway: {e}"))?;

    if resp.status() == reqwest::StatusCode::UNAUTHORIZED {
        return Err("Token local recusado: reinicie o gateway do KeyHybrid".to_string());
    }

    if !resp.status().is_success() {
        return Err(format!("Erro HTTP {}", resp.status()));
    }

    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::{HealthStatus, cliente_em};
    use std::io::{Read, Write};
    use std::os::unix::net::UnixListener;

    #[tokio::test]
    async fn cliente_fala_pelo_socket_unix() {
        let mut r = [0u8; 8];
        getrandom::fill(&mut r).unwrap();
        // pasta curta: caminho de socket Unix tem limite de 108 bytes
        let dir = std::env::temp_dir().join(format!("kh-sock-{:x}", u64::from_le_bytes(r)));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("g.sock");
        // Sem o socket, o erro cita o caminho dele
        assert!(
            cliente_em(Some(sock.as_path()), 3)
                .unwrap_err()
                .contains("g.sock")
        );
        let listener = UnixListener::bind(&sock).unwrap();
        let servidor = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut pedido = Vec::new();
            let mut byte = [0u8; 1];
            while !pedido.ends_with(b"\r\n\r\n") {
                if conn.read(&mut byte).unwrap() == 0 {
                    break;
                }
                pedido.push(byte[0]);
            }
            let corpo = r#"{"status":"ok","app":"KeyHybrid","timestamp":"t"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                corpo.len(),
                corpo
            );
            conn.write_all(resp.as_bytes()).unwrap();
            String::from_utf8_lossy(&pedido).into_owned()
        });
        // Porta 1: ninguém escuta, então a resposta só pode ter vindo pelo socket
        let client = cliente_em(Some(sock.as_path()), 3).unwrap();
        let health = client
            .get("http://127.0.0.1:1/api/keyhybrid/health")
            .send()
            .await
            .unwrap()
            .json::<HealthStatus>()
            .await
            .unwrap();
        assert_eq!(health.status, "ok");
        let pedido = servidor.join().unwrap();
        assert!(pedido.starts_with("GET /api/keyhybrid/health "));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
