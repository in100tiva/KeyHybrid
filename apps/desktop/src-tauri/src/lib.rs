mod backup;
mod gateway;
mod server_bin;
mod vault;

use std::net::TcpStream;
use std::path::PathBuf;
use std::process::Command;
use std::sync::OnceLock;
use std::time::Duration;
use tauri::Manager;

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

/// Diretório de recursos empacotados do instalador.
static RESOURCE_DIR: OnceLock<PathBuf> = OnceLock::new();

/// Localiza o binário do gateway Go (ao lado do app, em recursos ou no diretório do projeto).
pub(crate) fn find_server_bin() -> Option<PathBuf> {
    let bin_name = server_bin::bin_name();
    let cwd = std::env::current_dir().unwrap_or_default();
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_default();
    let home_dir = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_default();

    let candidates = server_bin::candidates(
        bin_name,
        &exe_dir,
        &cwd,
        &home_dir,
        RESOURCE_DIR.get().map(PathBuf::as_path),
    );

    server_bin::first_existing(&candidates)
}

/// Pasta das unidades do systemd do usuário: $XDG_CONFIG_HOME/systemd/user ou ~/.config/systemd/user
#[cfg(target_os = "linux")]
fn systemd_user_dir() -> PathBuf {
    std::env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        .unwrap_or_default()
        .join("systemd")
        .join("user")
}

/// `systemctl --user enable keyhybrid.service` cria este link em default.target.wants
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn servico_systemd_habilitado(systemd_user_dir: &std::path::Path) -> bool {
    systemd_user_dir
        .join("default.target.wants")
        .join("keyhybrid.service")
        .exists()
}

/// Wrapper que só o root instala: a presença dele liga o modo serviço de sistema (#84)
pub(crate) const KH_VAULT: &str = "/usr/local/lib/keyhybrid/kh-vault";

/// Só "não existe" quer dizer modo usuário: um erro de leitura não pode levar o app de volta à porta 8090
fn modo_sistema_em(kh_vault: &std::path::Path) -> bool {
    cfg!(target_os = "linux") && kh_vault.try_exists().unwrap_or(true)
}

pub(crate) fn modo_sistema() -> bool {
    modo_sistema_em(std::path::Path::new(KH_VAULT))
}

pub fn ensure_gateway_running() {
    // Modo serviço de sistema: quem sobe o gateway é o systemd; um servidor próprio criaria um cofre vazio no home
    if modo_sistema() {
        return;
    }

    let addr = "127.0.0.1:8090".parse().unwrap();
    if TcpStream::connect_timeout(&addr, Duration::from_millis(250)).is_ok() {
        return;
    }

    // Gateway gerenciado pelo systemd (install_linux.sh): pede ao serviço em vez de subir um
    // processo próprio, que segurava a porta com o binário antigo durante atualizações (#37)
    #[cfg(target_os = "linux")]
    if servico_systemd_habilitado(&systemd_user_dir()) {
        let _ = Command::new("systemctl")
            .args(["--user", "start", "keyhybrid.service"])
            .status();
        return;
    }

    if let Some(bin_path) = find_server_bin()
        && let Some(parent) = bin_path.parent()
    {
        let mut cmd = Command::new(&bin_path);
        cmd.arg("serve")
            .arg("--http=127.0.0.1:8090")
            .current_dir(parent);
        #[cfg(target_os = "windows")]
        {
            const CREATE_NO_WINDOW: u32 = 0x08000000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        let _ = cmd.spawn();
    }
}

#[tauri::command]
fn window_minimize(window: tauri::Window) {
    let _ = window.minimize();
}

#[tauri::command]
fn window_close(window: tauri::Window) {
    let _ = window.close();
}

#[tauri::command]
fn window_start_dragging(window: tauri::Window) {
    let _ = window.start_dragging();
}

#[cfg(target_os = "linux")]
unsafe extern "C" {
    fn prctl(option: std::ffi::c_int, ...) -> std::ffi::c_int;
}

/// Nega a outro processo do mesmo usuário a leitura de /proc/<pid>/fd, por onde passa o cofre em claro no backup
#[cfg(target_os = "linux")]
fn desligar_dump() -> std::io::Result<()> {
    const PR_SET_DUMPABLE: std::ffi::c_int = 4; // linux/prctl.h
    let nao: std::ffi::c_ulong = 0;
    // SAFETY: só muda um atributo do próprio processo, sem ponteiro
    if unsafe { prctl(PR_SET_DUMPABLE, nao) } == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    #[cfg(target_os = "linux")]
    {
        if let Err(e) = desligar_dump() {
            eprintln!(
                "[KeyHybrid] Aviso: o processo do app continua legível por outros processos do usuário: {e}"
            );
        }
        // O xdg-desktop-portal recusa processo não-dumpable: com esta variável, o seletor de arquivo do backup não abriria
        // SAFETY: início do processo, antes de existir outra thread
        unsafe { std::env::remove_var("GTK_USE_PORTAL") };
    }

    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            // Remover sombra/borda nativa da janela para cantos arredondados puros (Windows & Linux)
            if let Some(main_win) = app.get_webview_window("main") {
                let _ = main_win.set_decorations(false);
                let _ = main_win.set_shadow(false);
            }

            if let Ok(dir) = app.path().resource_dir() {
                let _ = RESOURCE_DIR.set(dir);
            }

            // Garantir que o servidor Gateway em Go esteja rodando automaticamente
            std::thread::spawn(|| {
                ensure_gateway_running();
            });

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            window_minimize,
            window_close,
            window_start_dragging,
            vault::has_vault_pin,
            vault::set_vault_pin,
            vault::verify_vault_pin,
            vault::clear_vault_pin,
            gateway::check_gateway_health,
            gateway::list_vault_keys,
            gateway::save_vault_key,
            gateway::activate_vault_key,
            gateway::delete_vault_key,
            gateway::update_vault_key_meta,
            backup::choose_backup_destination,
            backup::choose_backup_file,
            backup::backup_vault,
            backup::inspect_backup,
            backup::restore_vault,
            backup::backup_status
        ])
        .run(tauri::generate_context!())
        .expect("Erro ao executar aplicação KeyHybrid Tauri");
}

#[cfg(test)]
mod tests {
    use super::servico_systemd_habilitado;
    use std::fs;

    #[test]
    fn detecta_servico_systemd_habilitado() {
        let mut r = [0u8; 8];
        getrandom::fill(&mut r).unwrap();
        let dir = std::env::temp_dir().join(format!("kh-systemd-{:x}", u64::from_le_bytes(r)));
        assert!(!servico_systemd_habilitado(&dir));
        let wants = dir.join("default.target.wants");
        fs::create_dir_all(&wants).unwrap();
        assert!(!servico_systemd_habilitado(&dir)); // só a pasta, sem o serviço
        fs::write(wants.join("keyhybrid.service"), "").unwrap();
        assert!(servico_systemd_habilitado(&dir));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn detecta_modo_sistema_pelo_kh_vault() {
        let mut r = [0u8; 8];
        getrandom::fill(&mut r).unwrap();
        let dir = std::env::temp_dir().join(format!("kh-vault-{:x}", u64::from_le_bytes(r)));
        fs::create_dir_all(&dir).unwrap();
        let wrapper = dir.join("kh-vault");
        assert!(!super::modo_sistema_em(&wrapper));
        fs::write(&wrapper, "").unwrap();
        assert_eq!(super::modo_sistema_em(&wrapper), cfg!(target_os = "linux"));
        // Arquivo no lugar da pasta: o stat falha com ENOTDIR, que não é "não existe"
        assert_eq!(
            super::modo_sistema_em(&wrapper.join("x")),
            cfg!(target_os = "linux")
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn processo_nao_dumpable() {
        const PR_GET_DUMPABLE: std::ffi::c_int = 3;
        super::desligar_dump().unwrap();
        // SAFETY: consulta o atributo do próprio processo, sem ponteiro
        assert_eq!(unsafe { super::prctl(PR_GET_DUMPABLE) }, 0);
    }
}
