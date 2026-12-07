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
    // Cabeçalho em que o gateway injeta a chave de serviço (#105): só vem com o token local
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_header: Option<String>,
    // Último uso/status do alias (#55): o gateway só devolve com o token local
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_status: Option<u16>,
    // Validade e escopo DA CHAVE NO PROVEDOR e o aviso pronto do gateway (#87): só vêm com o token local
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expira_em: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub escopo_provedor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aviso: Option<String>,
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
    // Autenticação da chave de serviço (#105). Ausentes: o gateway usa Authorization: Bearer.
    // O prefixo vai como veio: o espaço final de "Bearer " conta e "" quer dizer sem prefixo.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_header: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_prefix: Option<String>,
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
    auth_header: Option<String>,
    auth_prefix: Option<String>,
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
        auth_header,
        auth_prefix,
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

/// Id de registro vindo da webview: só letras e dígitos ASCII, para não virar caminho na URL.
fn id_de_chave_valido(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// Erro da rota de validade para a tela: a mensagem do gateway e, no 404, o motivo provável.
fn erro_da_meta(status: reqwest::StatusCode, corpo: &str) -> String {
    let msg = serde_json::from_str::<serde_json::Value>(corpo)
        .ok()
        .and_then(|v| v.get("message")?.as_str().map(str::to_string))
        .unwrap_or_else(|| corpo.trim().to_string());
    if status == reqwest::StatusCode::NOT_FOUND {
        // Gateway anterior à #87 não tem a rota: o erro aparece, nada de seguir calado
        return format!(
            "HTTP 404: {msg} (gateway sem a edição de validade: atualize o KeyHybrid; ou a chave foi removida)"
        );
    }
    format!("HTTP {}: {msg}", status.as_u16())
}

async fn enviar_meta(
    client: &Client,
    gateway_url: &str,
    token: &str,
    id: &str,
    expira_em: &str,
    escopo_provedor: &str,
) -> Result<(), String> {
    if !id_de_chave_valido(id) {
        return Err("Id de chave inválido".to_string());
    }
    let url = format!(
        "{}/api/keyhybrid/keys/{}/meta",
        gateway_url.trim_end_matches('/'),
        id
    );
    // O gateway troca os dois campos juntos: campo ausente ou vazio limpa
    let resp = client
        .post(&url)
        .header("X-KeyHybrid-Token", token)
        .json(&serde_json::json!({ "expira_em": expira_em, "escopo_provedor": escopo_provedor }))
        .send()
        .await
        .map_err(|e| format!("Falha ao falar com o Gateway: {e}"))?;
    let status = resp.status();
    if status == reqwest::StatusCode::UNAUTHORIZED {
        return Err("Token local recusado: reinicie o gateway do KeyHybrid".to_string());
    }
    if !status.is_success() {
        let corpo = resp.text().await.unwrap_or_default();
        return Err(erro_da_meta(status, &corpo));
    }
    Ok(())
}

#[tauri::command]
pub async fn update_vault_key_meta(
    window: tauri::WebviewWindow,
    gateway_url: String,
    id: String,
    expira_em: String,
    escopo_provedor: String,
) -> Result<(), String> {
    assert_local_origin(&window)?;
    if has_vault_pin().unwrap_or(false) && !is_unlocked() {
        return Err(
            "Cofre bloqueado. Digite seu PIN de 6 dígitos para autorizar editar a validade."
                .to_string(),
        );
    }
    let token = cli_token()?;
    let client = cliente(5)?;
    enviar_meta(
        &client,
        &gateway_url,
        &token,
        &id,
        &expira_em,
        &escopo_provedor,
    )
    .await
}

#[cfg(all(test, unix))]
mod tests {
    use super::{
        HealthStatus, KeyCreatePayload, KeySafeView, cliente_em, enviar_meta, erro_da_meta,
        id_de_chave_valido,
    };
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

    #[test]
    fn key_safe_view_leva_validade_escopo_e_aviso() {
        let novo = r#"{"id":"abc123","alias":"ia","provider":"openrouter","masked_key":"sk-or-…1234","virtual_token":"kh-ia","default_model":"openrouter/auto","active":true,"expira_em":"2027-01-31","escopo_provedor":"só leitura","aviso":"vence em 7 dias"}"#;
        let v: KeySafeView = serde_json::from_str(novo).unwrap();
        let ida = serde_json::to_value(&v).unwrap();
        assert_eq!(ida["expira_em"], "2027-01-31");
        assert_eq!(ida["escopo_provedor"], "só leitura");
        assert_eq!(ida["aviso"], "vence em 7 dias");
        // gateway anterior à #87: sem os campos, a listagem continua lendo
        let antigo = r#"{"id":"abc123","alias":"ia","provider":"openrouter","masked_key":"m","virtual_token":"kh-ia","default_model":"m","active":false}"#;
        let v: KeySafeView = serde_json::from_str(antigo).unwrap();
        assert!(v.expira_em.is_none() && v.escopo_provedor.is_none() && v.aviso.is_none());
    }

    #[test]
    fn payload_so_leva_auth_quando_informado() {
        // É este struct que o save_vault_key entrega ao `.json(...)` do pedido
        let payload = |auth_header: Option<&str>, auth_prefix: Option<&str>| {
            serde_json::to_value(KeyCreatePayload {
                alias: "plane".to_string(),
                provider: "plane".to_string(),
                secret_key: "plane_api_teste".to_string(),
                default_model: String::new(),
                kind: Some("service".to_string()),
                base_url: Some("https://api.plane.so".to_string()),
                auth_header: auth_header.map(str::to_string),
                auth_prefix: auth_prefix.map(str::to_string),
            })
            .unwrap()
        };
        // Plane: o prefixo vazio tem de chegar como "", não sumir do JSON
        let plane = payload(Some("X-API-Key"), Some(""));
        assert_eq!(plane["auth_header"], "X-API-Key");
        assert_eq!(plane["auth_prefix"], "");
        // o espaço final do prefixo conta: nada de trim no caminho
        let token = payload(Some("Authorization"), Some("Token "));
        assert_eq!(token["auth_prefix"], "Token ");
        // sem os campos, o gateway usa o padrão Authorization: Bearer
        let padrao = payload(None, None);
        let campos = padrao.as_object().unwrap();
        assert!(
            !campos.contains_key("auth_header") && !campos.contains_key("auth_prefix"),
            "{padrao}"
        );
    }

    #[test]
    fn key_safe_view_leva_o_cabecalho_de_auth() {
        let com = r#"{"id":"abc123","alias":"plane","provider":"plane","masked_key":"m","virtual_token":"","default_model":"","active":false,"kind":"service","auth_header":"X-API-Key"}"#;
        let v: KeySafeView = serde_json::from_str(com).unwrap();
        let ida = serde_json::to_value(&v).unwrap();
        assert_eq!(ida["auth_header"], "X-API-Key");
        // listagem sem o campo continua lendo
        let sem = r#"{"id":"abc123","alias":"ia","provider":"openrouter","masked_key":"m","virtual_token":"kh-ia","default_model":"m","active":false}"#;
        let v: KeySafeView = serde_json::from_str(sem).unwrap();
        assert!(v.auth_header.is_none());
    }

    #[test]
    fn id_de_chave_valido_recusa_caminho() {
        assert!(id_de_chave_valido("abc123"));
        for ruim in ["", "../x", "a/b", "a?b", "a%2fb", "abc 123", "a#b"] {
            assert!(!id_de_chave_valido(ruim), "{ruim}");
        }
    }

    #[test]
    fn erro_da_meta_mostra_a_mensagem_do_gateway() {
        let e = erro_da_meta(
            reqwest::StatusCode::BAD_REQUEST,
            r#"{"data":{},"message":"Validade inválida: use a data no formato AAAA-MM-DD.","status":400}"#,
        );
        assert!(
            e.starts_with("HTTP 400:") && e.contains("AAAA-MM-DD"),
            "{e}"
        );
        assert!(
            erro_da_meta(reqwest::StatusCode::BAD_GATEWAY, "texto puro").contains("texto puro")
        );
    }

    #[tokio::test]
    async fn meta_manda_os_dois_campos_e_mostra_o_404() {
        let mut r = [0u8; 8];
        getrandom::fill(&mut r).unwrap();
        // pasta curta: caminho de socket Unix tem limite de 108 bytes
        let dir = std::env::temp_dir().join(format!("kh-meta-{:x}", u64::from_le_bytes(r)));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("g.sock");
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
            let cabecalhos = String::from_utf8_lossy(&pedido).to_ascii_lowercase();
            let tamanho: usize = cabecalhos
                .lines()
                .find_map(|l| l.strip_prefix("content-length:"))
                .expect("pedido sem content-length")
                .trim()
                .parse()
                .unwrap();
            let mut corpo = vec![0u8; tamanho];
            conn.read_exact(&mut corpo).unwrap();
            let resposta =
                r#"{"data":{},"message":"The requested resource wasn't found.","status":404}"#;
            let resp = format!(
                "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                resposta.len(),
                resposta
            );
            conn.write_all(resp.as_bytes()).unwrap();
            (cabecalhos, String::from_utf8(corpo).unwrap())
        });
        // Porta 1: ninguém escuta, então só o socket responde
        let client = cliente_em(Some(sock.as_path()), 3).unwrap();
        let erro = enviar_meta(
            &client,
            "http://127.0.0.1:1",
            "tok",
            "abc123",
            "2027-01-31",
            "",
        )
        .await
        .unwrap_err();
        assert!(
            erro.contains("HTTP 404") && erro.contains("atualize o KeyHybrid"),
            "{erro}"
        );
        let (cabecalhos, corpo) = servidor.join().unwrap();
        assert!(cabecalhos.starts_with("post /api/keyhybrid/keys/abc123/meta "));
        assert!(cabecalhos.contains("x-keyhybrid-token: tok"));
        let enviado: serde_json::Value = serde_json::from_str(&corpo).unwrap();
        // o gateway troca os dois campos juntos: campo ausente limparia a validade
        assert_eq!(
            enviado,
            serde_json::json!({"expira_em": "2027-01-31", "escopo_provedor": ""})
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
