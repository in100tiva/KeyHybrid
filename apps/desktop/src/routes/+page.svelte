<script lang="ts">
  import { invoke } from "@tauri-apps/api/core";
  import { openUrl } from "@tauri-apps/plugin-opener";
  import { onMount, tick } from "svelte";
  import { GUIA_VALIDADE, SERVICES, authDoProvedor, authParaEnviar, detectProvider, erroDeAuth } from "../lib/providers.ts";
  import { importRows, khRunCommand, planImport } from "../lib/envImport.ts";
  import type { ImportRow } from "../lib/envImport.ts";
  import { backupReminder, canConfirmReplace, defaultBackupName, formatBackupDate, passphraseStrength, validatePassphrase } from "../lib/backup.ts";
  import type { BackupPreview, BackupResult, BackupStatus, RestoreResult } from "../lib/backup.ts";
  import { textoSelagem } from "../lib/selagem.ts";
  import { usageLabel, usageRefused } from "../lib/usage.ts";

  const selagem = textoSelagem(navigator.userAgent);

  interface KeySafeView {
    id: string;
    alias: string;
    provider: string;
    masked_key: string;
    virtual_token: string;
    default_model: string;
    active: boolean;
    updated: string;
    kind?: string | null;
    base_url?: string | null;
    // Cabeçalho em que o gateway injeta a chave de serviço (#105)
    auth_header?: string | null;
    last_used_at?: string | null;
    last_status?: number | null;
    // Validade e escopo DA CHAVE NO PROVEDOR e o aviso pronto do gateway (#87)
    expira_em?: string | null;
    escopo_provedor?: string | null;
    aviso?: string | null;
  }

  const gatewayUrl = "http://127.0.0.1:8090";

  // Estado real do Gateway e Chaves
  let gatewayOnline = $state<boolean>(false);
  let keys = $state<KeySafeView[]>([]);
  // Chave escolhida na lista (serviço não ativa, então precisa disso para aparecer no passo 2)
  let viewedKeyId = $state("");
  // Chave aguardando confirmação de exclusão (um clique só não apaga segredo)
  let deletingId = $state<string | null>(null);
  // Edição da validade e do escopo no provedor (#87): tela própria, aberta pelo botão "validade" da linha
  let metaKey = $state<KeySafeView | null>(null);
  let metaExpira = $state("");
  let metaEscopo = $state("");
  let metaErro = $state("");
  let metaSalvando = $state(false);
  let selectedKey = $derived(
    keys.find((k) => k.id === viewedKeyId) ||
      keys.find((k) => k.active) ||
      keys[0] ||
      null
  );

  // Grupos do seletor de provedor (popover próprio; o select nativo sai branco no WebKitGTK)
  const PROVIDER_GROUPS = [
    { label: "IA", items: ["openrouter", "gemini", "anthropic", "groq"] },
    { label: "Serviços", items: ["openai", "vercel", "supabase", "github", "plane", "outro"] },
  ];

  // Inputs para adicionar nova chave na barra inferior (/Key | nome | sk-...)
  let newAlias = $state("");
  let newSecret = $state("");
  let newProvider = $state("openrouter");
  let newBaseUrl = $state("");
  // Cabeçalho e prefixo da chave de serviço (#105); os dois vazios = Authorization: Bearer
  let newAuthHeader = $state("");
  let newAuthPrefix = $state("");
  let providerMenuOpen = $state(false);
  let providerPickerEl: HTMLDivElement | undefined = $state();
  let providerMenuEl: HTMLDivElement | undefined = $state();
  let providerTriggerEl: HTMLButtonElement | undefined = $state();
  let isServiceProvider = $derived(newProvider in SERVICES);
  let newModel = $state("openrouter/auto");
  let isSaving = $state(false);
  let statusNotice = $state("");

  // Feedback de cópia rápida
  let copiedItem = $state<"" | "token" | "url" | "curl" | "masked" | "run">("");

  // Estado real do Bloqueio por PIN de 6 dígitos (Referência 3)
  let isLocked = $state(false);
  let isSettingPin = $state(false);
  let hasPinConfigured = $state(false);
  let pinDigits = $state(["", "", "", "", "", ""]);
  let activePinSlot = $state(0);
  let pinError = $state("");

  // Modal/Flip opcional para visualizar o Card Daybridge em tela cheia
  let showDaybridgeModal = $state(false);

  // Importação de .env: o texto colado é a única cópia das chaves fora do cofre;
  // vive só na memória desta tela e some ao concluir ou cancelar
  let importOpen = $state(false);
  let envText = $state("");
  let skipped = $state<string[]>([]); // linhas desmarcadas na prévia, pelo nome da variável
  let pending = $state<ImportRow[] | null>(null); // lote em gravação; null = ainda na prévia
  let imported = $state<ImportRow[]>([]);
  let leftOut = $state<string[]>([]);
  let importError = $state("");
  let activeBefore = "";
  let plan = $derived(planImport(envText, keys.map((k) => k.alias)));
  let selectedRows = $derived(plan.rows.filter((r) => !skipped.includes(r.names[0])));

  // Backup do cofre (#26): senhas e o caminho ficam só nesta tela e são zerados ao concluir, cancelar ou falhar
  let backupOpen = $state(false);
  let backupStep = $state<"inicio" | "backup" | "restaurar-senha" | "restaurar-previa" | "restaurar-resultado">("inicio");
  let backupPass = $state("");
  let backupPassConfirm = $state("");
  let backupStatus = $state<BackupStatus | null>(null);
  let backupError = $state("");
  let backupDone = $state("");
  let backupBusy = $state(false);
  let backupProgress = $state("");
  let backupTitle = $state<HTMLElement | null>(null);
  // Lembrete da tela principal (#53). shortcut: os dias só se recalculam quando o status recarrega (abrir o app ou fazer backup)
  let reminder = $derived(backupStatus ? backupReminder(backupStatus.last_backup?.at, new Date()) : null);
  let restorePath = $state("");
  let restorePreview = $state<BackupPreview | null>(null);
  let restoreMode = $state<"merge" | "replace">("merge");
  let restoreConfirm = $state("");
  let restoreResult = $state<RestoreResult | null>(null);


  function envVarFor(provider: string, alias: string): string {
    const preset = SERVICES[provider]?.envVar;
    if (preset) return preset;
    const base = alias.toUpperCase().replace(/[^A-Z0-9]/g, "_");
    return `${/^[0-9]/.test(base) ? "_" : ""}${base}_TOKEN`;
  }

  const MODELS = [
    "openrouter/auto",
    "google/gemma-4-31b-it",
    "anthropic/claude-3.5-sonnet",
    "deepseek/deepseek-chat",
  ];

  let aliasInputEl: HTMLInputElement | undefined = $state();
  let pinContainerEl: HTMLElement | undefined = $state();

  // Estado da Animação de Entrada (Constelação sem fundo) e Efeito macOS Genie
  let appStage = $state<
    | "splash-constellation"
    | "genie-opening"
    | "ready"
    | "genie-minimizing"
    | "genie-restoring"
    | "genie-closing"
  >("splash-constellation");
  let wasMinimized = false;

  // Controles de janela minimalistas com Efeito macOS Genie (Distorção ao recolher/abrir)
  async function minimizeWin() {
    if (appStage === "genie-minimizing") return;
    appStage = "genie-minimizing";
    wasMinimized = true;
    setTimeout(async () => {
      await invoke("window_minimize");
    }, 470);
  }

  async function closeWin() {
    if (appStage === "genie-closing") return;
    appStage = "genie-closing";
    setTimeout(async () => {
      await invoke("window_close");
    }, 450);
  }

  async function startDrag(e: MouseEvent) {
    if ((e.target as HTMLElement).closest("button, input, a")) return;
    await invoke("window_start_dragging");
  }

  function showNotice(msg: string) {
    statusNotice = msg;
    setTimeout(() => {
      if (statusNotice === msg) statusNotice = "";
    }, 3200);
  }

  // Sincronizar status e chaves com o Gateway Go. Só pelo Tauri: a listagem completa
  // exige o token local, que a webview não lê (e o invoke auto-inicia o servidor Go).
  async function syncVault() {
    try {
      await invoke("check_gateway_health", { gatewayUrl });
      gatewayOnline = true;
      const list: KeySafeView[] = await invoke("list_vault_keys", { gatewayUrl });
      keys = list;
    } catch {
      gatewayOnline = false;
    }
  }

  // Salvar nova chave no Gateway Go
  async function handleSaveKey() {
    if (isSaving) return;

    let rawAlias = newAlias.trim();
    let rawSecret = newSecret.trim();

    // Se o usuário colou a chave (sk-...) no primeiro campo por engano e deixou o segundo vazio
    if (!rawSecret && (rawAlias.startsWith("sk-") || rawAlias.length > 24)) {
      rawSecret = rawAlias;
      rawAlias = "";
    }

    if (!rawSecret) {
      showNotice(
        isServiceProvider
          ? "Cole o token para salvar."
          : "Cole sua chave secreta (ex: sk-or-v1-...) para salvar."
      );
      return;
    }

    // Se não digitou apelido, gera automaticamente pelo provedor (ex: openrouter)
    if (!rawAlias) {
      const base = newProvider;
      const exists = keys.some((k) => k.alias === base);
      rawAlias = exists ? `${base}-${keys.length + 1}` : base;
    }

    let alias = rawAlias.replace(/\s+/g, "-").toLowerCase();
    if (isServiceProvider) {
      // Alias de serviço vai na URL do proxy e no kh run: só [a-z0-9._-], até 64
      alias = alias.replace(/[^a-z0-9._-]/g, "").slice(0, 64);
      if (!alias || /^\.+$/.test(alias)) {
        showNotice("Apelido inválido: use letras, números, ponto, traço ou underline.");
        return;
      }
    }

    const baseUrl = newBaseUrl.trim();
    if (isServiceProvider && !/^https:\/\/\S+$/.test(baseUrl)) {
      showNotice("A URL base precisa começar com https://");
      return;
    }

    const erroAuth = isServiceProvider ? erroDeAuth(newAuthHeader, newAuthPrefix) : "";
    if (erroAuth) {
      showNotice(erroAuth);
      return;
    }

    const kind = isServiceProvider ? "service" : "ai";

    isSaving = true;
    try {
      // Salva pelo Rust (Gateway com token local); erro cai no catch abaixo
      await invoke("save_vault_key", {
        gatewayUrl,
        alias,
        provider: newProvider,
        secretKey: rawSecret,
        defaultModel: newModel,
        kind,
        baseUrl: isServiceProvider ? baseUrl : null,
        ...authParaEnviar(newProvider, newAuthHeader, newAuthPrefix),
      });

      newAlias = "";
      newSecret = "";
      await syncVault();
      showNotice(
        isServiceProvider
          ? `Serviço '${alias}' salvo.`
          : `Chave '${alias}' salva e ativa!`
      );
    } catch (err: any) {
      showNotice(`Erro: ${err.message || err}`);
    } finally {
      isSaving = false;
    }
  }

  // Ativar chave selecionada como padrão do Proxy
  async function handleActivateKey(k: KeySafeView) {
    if (k.active || k.kind === "service") return;
    try {
      await invoke("activate_vault_key", { gatewayUrl, id: k.id });
      await syncVault();
      showNotice(`'${k.alias}' definida como chave ativa.`);
    } catch (err: any) {
      showNotice(String(err));
    }
  }

  // Remover chave ativa ou específica
  async function handleDeleteKey(k: KeySafeView) {
    deletingId = null;
    try {
      await invoke("delete_vault_key", {
        gatewayUrl,
        id: k.id,
        alias: k.alias,
      });
      await syncVault();
      showNotice(`Chave '${k.alias}' removida do cofre.`);
    } catch (err: any) {
      showNotice(String(err));
    }
  }

  // Validade e escopo no provedor (#87): abre a tela própria sem ativar a chave
  function abrirMeta(k: KeySafeView) {
    deletingId = null;
    metaErro = "";
    metaExpira = k.expira_em ?? "";
    metaEscopo = k.escopo_provedor ?? "";
    metaKey = k;
  }

  function fecharMeta() {
    metaKey = null;
    metaErro = "";
  }

  async function salvarMeta() {
    const k = metaKey;
    if (!k || metaSalvando) return;
    metaSalvando = true;
    metaErro = "";
    try {
      // O gateway troca os dois campos juntos: vazio limpa
      await invoke("update_vault_key_meta", {
        gatewayUrl,
        id: k.id,
        expiraEm: metaExpira.trim(),
        escopoProvedor: metaEscopo.trim(),
      });
      fecharMeta();
      await syncVault();
      showNotice(`Validade de '${k.alias}' salva.`);
    } catch (err) {
      // Inclui o 404 do gateway antigo: o erro fica na tela e nada é dado como salvo
      metaErro = String(err);
    } finally {
      metaSalvando = false;
    }
  }

  function abrirDoc(url: string) {
    openUrl(url).catch((err) => (metaErro = `Não deu para abrir o link: ${err}`));
  }

  function closeImport() {
    importOpen = false;
    envText = "";
    skipped = [];
    pending = null;
    imported = [];
    leftOut = [];
    importError = "";
  }

  // Foco vai para o título ou para o resultado de cada etapa (leitor de tela anuncia a troca)
  function focusTitle(node: HTMLElement) {
    node.focus();
  }

  function clearBackupSecrets() {
    backupPass = "";
    backupPassConfirm = "";
    restoreConfirm = "";
  }

  async function loadBackupStatus() {
    try {
      backupStatus = await invoke<BackupStatus>("backup_status");
    } catch (err) {
      backupError = String(err);
    }
  }

  function openBackup() {
    backupOpen = true;
    backupStep = "inicio";
    backupError = "";
    backupDone = "";
    void loadBackupStatus();
  }

  // Volta para o início e zera o que foi digitado nesta etapa
  function voltarBackup() {
    clearBackupSecrets();
    backupError = "";
    restorePath = "";
    restorePreview = null;
    restoreMode = "merge";
    backupStep = "inicio";
    // O botão clicado sai do DOM: o foco volta ao título em vez de cair no body
    void tick().then(() => backupTitle?.focus());
  }

  function closeBackup() {
    voltarBackup();
    backupOpen = false;
    backupDone = "";
    restoreResult = null;
  }

  function onWindowKey(e: KeyboardEvent) {
    // Esc cancela a exclusão pendente sem apagar nada
    if (e.key === "Escape" && deletingId) {
      deletingId = null;
      return;
    }
    // Durante a operação, Esc não troca a tela por baixo do resultado
    if (!backupOpen || e.key !== "Escape" || backupBusy) return;
    if (backupStep === "inicio") closeBackup();
    else voltarBackup();
  }

  async function fazerBackup() {
    if (backupBusy) return;
    const erro = validatePassphrase(backupPass, backupPassConfirm);
    if (erro) {
      backupError = erro;
      return;
    }
    backupBusy = true;
    backupError = "";
    try {
      const destino = await invoke<string | null>("choose_backup_destination", {
        suggestedName: defaultBackupName(new Date()),
      });
      if (!destino) return; // diálogo cancelado: a senha é zerada no finally
      backupProgress = "Gerando o backup…";
      const res = await invoke<BackupResult>("backup_vault", { path: destino, passphrase: backupPass });
      backupDone = `Backup salvo em ${res.path} com ${res.items} chaves.`;
      backupStep = "inicio";
      await loadBackupStatus();
    } catch (err) {
      backupError = String(err);
    } finally {
      clearBackupSecrets();
      backupBusy = false;
      backupProgress = "";
    }
  }

  async function escolherBackup() {
    if (backupBusy) return;
    backupBusy = true;
    backupError = "";
    try {
      const caminho = await invoke<string | null>("choose_backup_file");
      if (!caminho) return;
      restorePath = caminho;
      backupStep = "restaurar-senha";
    } catch (err) {
      backupError = String(err);
    } finally {
      backupBusy = false;
    }
  }

  // Só lê o cabeçalho e o conteúdo para a prévia; nada é gravado nesta etapa
  async function lerBackup() {
    if (backupBusy) return;
    if (!backupPass) {
      backupError = "Digite a senha do backup.";
      return;
    }
    backupBusy = true;
    backupError = "";
    backupProgress = "Lendo o backup…";
    try {
      restorePreview = await invoke<BackupPreview>("inspect_backup", { path: restorePath, passphrase: backupPass });
      backupStep = "restaurar-previa";
    } catch (err) {
      backupError = String(err);
      backupPass = "";
    } finally {
      backupBusy = false;
      backupProgress = "";
    }
  }

  async function restaurar() {
    if (backupBusy || !restorePreview) return;
    if (restoreMode === "replace" && !canConfirmReplace(restoreConfirm)) {
      backupError = "Para substituir tudo, digite SUBSTITUIR.";
      return;
    }
    backupBusy = true;
    backupError = "";
    backupProgress = restoreMode === "replace" ? "Guardando uma cópia do cofre atual e restaurando…" : "Restaurando…";
    try {
      restoreResult = await invoke<RestoreResult>("restore_vault", {
        path: restorePath,
        passphrase: backupPass,
        mode: restoreMode,
        confirmation: restoreMode === "replace" ? restoreConfirm.trim() : null,
      });
      backupStep = "restaurar-resultado";
      await syncVault();
    } catch (err) {
      // Falhou: volta à senha, porque a senha já foi zerada
      backupError = String(err);
      restorePreview = null;
      backupStep = "restaurar-senha";
    } finally {
      clearBackupSecrets();
      backupBusy = false;
      backupProgress = "";
    }
  }

  // Texto arrastado cai no campo como sempre; arquivo é lido aqui
  async function onEnvDrop(e: DragEvent) {
    const file = e.dataTransfer?.files[0];
    if (!file) return;
    e.preventDefault();
    // .env é texto pequeno: um arquivo errado e enorme travaria a tela ao ser lido
    if (file.size > 64 * 1024) {
      importError = "Arquivo grande demais para ser um .env.";
      return;
    }
    importError = "";
    envText = await file.text();
  }

  function toggleRow(name: string) {
    skipped = skipped.includes(name) ? skipped.filter((n) => n !== name) : [...skipped, name];
  }

  async function startImport() {
    if (isSaving) return;
    isSaving = true; // trava o botão já no primeiro clique: a ativa de antes é lida uma vez só
    await syncVault(); // apelidos frescos: a gravação é upsert e não pode cair em cima de outra chave
    activeBefore = keys.find((k) => k.active && k.kind !== "service")?.id ?? "";
    leftOut = plan.leftOut;
    pending = selectedRows.length ? selectedRows : null; // texto apagado no meio: volta à prévia
    isSaving = false;
    await runImport();
  }

  // Grava pelo save_vault_key, a mesma cifra do cadastro manual. Se parar no meio,
  // "Tentar de novo" retoma só o que faltou, com os mesmos apelidos
  async function runImport() {
    if (!pending || isSaving) return;
    isSaving = true;
    importError = "";
    const res = await importRows(pending, envText, (row, secretKey) => {
      // O cabeçalho vem do cadastro do provedor: uma PLANE_API_KEY não pode virar Authorization: Bearer calada (#105)
      const auth = authDoProvedor(row.provider);
      return invoke("save_vault_key", {
        gatewayUrl,
        alias: row.alias,
        provider: row.provider,
        secretKey,
        defaultModel: newModel,
        kind: row.kind,
        baseUrl: row.baseUrl,
        ...authParaEnviar(row.provider, auth.cabecalho, auth.prefixo),
      });
    });
    imported = [...imported, ...res.done];
    pending = pending.slice(res.done.length);
    // Salvar chave de IA a torna a ativa: devolve a que estava ativa antes da importação
    if (activeBefore && res.done.some((r) => r.kind === "ai")) {
      await invoke("activate_vault_key", { gatewayUrl, id: activeBefore }).catch(() => {
        // a lista mostra qual ficou ativa, e um clique troca
      });
    }
    importError = res.error;
    if (!pending.length) envText = "";
    isSaving = false;
    await syncVault();
  }

  // Sem o drag-drop nativo do Tauri (dragDropEnabled: false, para o drop do .env funcionar),
  // soltar um arquivo fora da área de importação abriria o arquivo na própria janela
  function blockFileDrop(e: DragEvent) {
    if (e.defaultPrevented || !e.dataTransfer?.types.includes("Files")) return;
    e.preventDefault();
    e.dataTransfer.dropEffect = "none";
  }

  // Trocar provedor da nova chave (serviço preenche a URL base e a autenticação predefinidas; sem predefinição, limpa)
  function selectProvider(p: string) {
    newProvider = p;
    newBaseUrl = SERVICES[p]?.baseUrl ?? "";
    const auth = authDoProvedor(p);
    newAuthHeader = auth.cabecalho;
    newAuthPrefix = auth.prefixo;
  }

  function closeProviderMenu(returnFocus = false) {
    providerMenuOpen = false;
    if (returnFocus) providerTriggerEl?.focus();
  }

  function openProviderMenu() {
    providerMenuOpen = true;
    setTimeout(() => providerMenuEl?.querySelector<HTMLElement>('[aria-selected="true"]')?.focus(), 0);
  }

  function toggleProviderMenu() {
    if (providerMenuOpen) closeProviderMenu();
    else openProviderMenu();
  }

  function pickProvider(p: string) {
    selectProvider(p);
    closeProviderMenu(true);
  }

  // Setas: abrem ou movem o foco entre as opções; Esc fecha e devolve o foco ao pill
  function onProviderKey(e: KeyboardEvent) {
    if (e.key === "Escape" && providerMenuOpen) {
      e.preventDefault();
      closeProviderMenu(true);
    } else if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      if (!providerMenuOpen) return openProviderMenu();
      const opts = Array.from(providerMenuEl?.querySelectorAll<HTMLElement>('[role="option"]') ?? []);
      const i = opts.indexOf(document.activeElement as HTMLElement);
      const delta = e.key === "ArrowDown" ? 1 : -1;
      const next = i < 0 ? (delta > 0 ? 0 : opts.length - 1) : (i + delta + opts.length) % opts.length;
      opts[next]?.focus();
    }
  }

  function onWindowPointerDown(e: PointerEvent) {
    if (providerMenuOpen && providerPickerEl && !providerPickerEl.contains(e.target as Node)) {
      closeProviderMenu();
    }
  }

  // Detecta o provedor só no paste (trocar à mão depois vale); sem match não muda nada
  function onSecretPaste(e: ClipboardEvent) {
    const detected = detectProvider(e.clipboardData?.getData("text") ?? "");
    if (!detected || detected === newProvider) return;
    selectProvider(detected);
    showNotice(`Detectado: ${detected}`);
  }

  // Serviço: a lista só seleciona (não ativa) para mostrar os comandos no passo 2
  function selectKey(k: KeySafeView) {
    viewedKeyId = k.id;
    if (k.kind !== "service") handleActivateKey(k);
  }

  // Alternar modelo padrão no pill
  function cycleModel() {
    const idx = MODELS.indexOf(newModel);
    newModel = MODELS[(idx + 1) % MODELS.length];
  }

  // Copiar dados seguros para usar no Antigravity / Terminal
  function copyText(type: "token" | "url" | "curl" | "masked" | "run", text: string) {
    navigator.clipboard.writeText(text);
    copiedItem = type;
    setTimeout(() => {
      if (copiedItem === type) copiedItem = "";
    }, 1800);
  }

  function getCurlSnippet(k: KeySafeView | null): string {
    const token = k ? k.virtual_token : "kh-default";
    const model = k?.default_model || newModel;
    return `curl http://127.0.0.1:8090/v1/chat/completions -H "Content-Type: application/json" -H "Authorization: Bearer ${token}" -d "{\\"model\\":\\"${model}\\",\\"messages\\":[{\\"role\\":\\"user\\",\\"content\\":\\"Olá\\"}]}"`;
  }

  // Serviço: `kh run` injeta a chave na variável; o proxy põe a chave no destino
  function getRunSnippet(k: KeySafeView): string {
    return `kh run --env ${envVarFor(k.provider, k.alias)}=${k.alias} -- <comando>`;
  }

  function getProxyUrl(k: KeySafeView): string {
    return `http://127.0.0.1:8090/proxy/${k.alias}/`;
  }

  function getProxyCurlSnippet(k: KeySafeView): string {
    return `curl ${getProxyUrl(k)} -H "X-KeyHybrid-Token: $(cat ~/.keyhybrid/.cli.token)"`;
  }

  // Lógica Real do PIN de 6 dígitos (keyring do SO + arquivo 0600)
  async function checkPinStatus() {
    try {
      hasPinConfigured = await invoke("has_vault_pin");
      if (hasPinConfigured) {
        isLocked = true;
        isSettingPin = false;
        resetPinBoxes();
      }
    } catch {
      hasPinConfigured = false;
    }
  }

  function resetPinBoxes() {
    pinDigits = ["", "", "", "", "", ""];
    activePinSlot = 0;
    pinError = "";
    setTimeout(() => pinContainerEl?.focus(), 50);
  }

  function openPinLockOrSetup() {
    if (hasPinConfigured) {
      isLocked = true;
      isSettingPin = false;
    } else {
      isLocked = true;
      isSettingPin = true;
    }
    resetPinBoxes();
  }

  async function removePinProtection() {
    await invoke("clear_vault_pin");
    hasPinConfigured = false;
    isLocked = false;
    isSettingPin = false;
    showNotice("PIN de bloqueio removido.");
  }

  async function handlePinKeydown(e: KeyboardEvent) {
    if (!isLocked) return;

    if (e.key >= "0" && e.key <= "9") {
      e.preventDefault();
      pinDigits[activePinSlot] = e.key;
      pinError = "";

      if (activePinSlot < 5) {
        activePinSlot += 1;
      } else {
        const fullPin = pinDigits.join("");
        if (isSettingPin) {
          try {
            await invoke("set_vault_pin", { pin: fullPin });
            hasPinConfigured = true;
            isSettingPin = false;
            isLocked = false;
            showNotice(selagem.pinSalvo);
          } catch (err: any) {
            pinError = String(err);
            resetPinBoxes();
          }
        } else {
          try {
            const ok: boolean = await invoke("verify_vault_pin", { pin: fullPin });
            if (ok) {
              isLocked = false;
              pinError = "";
            } else {
              pinError = "Código incorreto. Tente novamente.";
              resetPinBoxes();
            }
          } catch (err: any) {
            pinError = String(err);
            resetPinBoxes();
          }
        }
      }
    } else if (e.key === "Backspace") {
      e.preventDefault();
      if (pinDigits[activePinSlot] !== "") {
        pinDigits[activePinSlot] = "";
      } else if (activePinSlot > 0) {
        activePinSlot -= 1;
        pinDigits[activePinSlot] = "";
      }
    } else if (e.key === "Escape" && isSettingPin) {
      isLocked = false;
      isSettingPin = false;
    }
  }


  onMount(() => {
    syncVault();
    checkPinStatus();
    void loadBackupStatus();

    // 1. Fase inicial: apenas a constelação flutuando sem fundo preto (1.35s)
    // 2. Fase Genie: a janela abre com a distorção estilo macOS (0.68s)
    const tOpen = setTimeout(() => {
      appStage = "genie-opening";
      setTimeout(() => {
        if (appStage === "genie-opening") appStage = "ready";
      }, 680);
    }, 1350);

    // Quando o usuário restaura a janela da barra de tarefas após minimizar, dispara o Genie Restore
    const handleRestore = () => {
      if (wasMinimized && !document.hidden) {
        wasMinimized = false;
        appStage = "genie-restoring";
        setTimeout(() => {
          if (appStage === "genie-restoring") appStage = "ready";
        }, 650);
      }
    };

    window.addEventListener("focus", handleRestore);
    document.addEventListener("visibilitychange", handleRestore);

    const timer = setInterval(syncVault, 6000);
    return () => {
      clearTimeout(tOpen);
      clearInterval(timer);
      window.removeEventListener("focus", handleRestore);
      document.removeEventListener("visibilitychange", handleRestore);
    };
  });
</script>

<svelte:window onpointerdown={onWindowPointerDown} onkeydown={onWindowKey} ondragover={blockFileDrop} ondrop={blockFileDrop} />

<!-- FILTRO SVG DE DISTORÇÃO LÍQUIDA ESTILO MACOS GENIE -->
<svg class="genie-svg-defs" width="0" height="0" aria-hidden="true">
  <defs>
    <filter id="macos-genie-warp" x="-20%" y="-20%" width="140%" height="140%">
      <feTurbulence type="fractalNoise" baseFrequency="0.012 0.04" numOctaves="1" result="warp" />
      <feDisplacementMap in="SourceGraphic" in2="warp" scale="18" xChannelSelector="R" yChannelSelector="G" />
    </filter>
  </defs>
</svg>

<!-- ANIMAÇÃO DE ENTRADA: CONSTELAÇÃO PURA SEM FUNDO PRETO -->
{#if appStage === "splash-constellation"}
  <div class="constellation-splash-stage">
    <div class="pure-constellation">
      <div class="pure-cosmic-halo"></div>
      <div class="pure-orbit-assembly">
        <div class="pure-light-streak"></div>
        <div class="pure-orbital-ring"></div>
        <div class="pure-core-star"></div>
        <span class="star-speck s1"></span>
        <span class="star-speck s2"></span>
        <span class="star-speck s3"></span>
      </div>
    </div>
  </div>
{/if}

<!-- VIEWPORT 3D COM EFEITO MACOS GENIE (RECOLHER / ABRIR COM DISTORÇÃO) -->
<div class="genie-viewport">
  <div class="window-frame stage-{appStage}">
  <!-- BARRA DE TOPO MINIMALISTA (ARRASTÁVEL + CONTROLES DISCRETOS) -->
  <!-- svelte-ignore a11y_no_static_element_interactions -->
  <header class="window-bar" onmousedown={startDrag} data-tauri-drag-region>
    <div class="gateway-indicator" title={gatewayOnline ? "Gateway Go Online em 127.0.0.1:8090" : "Gateway Offline"}>
      <span class="gw-dot {gatewayOnline ? 'online' : 'offline'}"></span>
      <span class="gw-label">{gatewayOnline ? "127.0.0.1:8090" : "gateway offline"}</span>
    </div>

    <div class="win-actions">
      <button class="win-btn" onclick={minimizeWin} aria-label="Minimizar">
        <svg width="10" height="2" viewBox="0 0 10 2" fill="none">
          <path d="M1 1H9" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" />
        </svg>
      </button>
      <button class="win-btn close" onclick={closeWin} aria-label="Fechar">
        <svg width="10" height="10" viewBox="0 0 10 10" fill="none">
          <path d="M1.5 1.5L8.5 8.5M8.5 1.5L1.5 8.5" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" />
        </svg>
      </button>
    </div>
  </header>

  {#if isLocked}
    <!-- ═══════════════════════════════════════════════════════════════════ -->
    <!-- TELA DE BLOQUEIO 6 DÍGITOS REAL (FIEL À REFERÊNCIA 3)              -->
    <!-- ═══════════════════════════════════════════════════════════════════ -->
    <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
    <!-- svelte-ignore a11y_no_static_element_interactions -->
    <section
      class="lock-screen"
      bind:this={pinContainerEl}
      tabindex="0"
      onkeydown={handlePinKeydown}
    >
      <div class="padlock-stage">
        <div class="ambient-blue-glow"></div>
        <div class="padlock-3d">
          <div class="padlock-shackle"></div>
          <div class="padlock-body">
            <div class="padlock-emblem">
              <svg width="26" height="26" viewBox="0 0 24 24" fill="none">
                <path d="M8 4L16 12L8 20" stroke="#1e293b" stroke-width="2.2" stroke-linecap="round" />
                <path d="M16 4L8 12L16 20" stroke="#1e293b" stroke-width="2.2" stroke-linecap="round" />
                <rect x="6" y="6" width="12" height="12" rx="2" stroke="#1e293b" stroke-width="1.8" />
              </svg>
            </div>
          </div>
          <div class="padlock-fade"></div>
        </div>
      </div>

      <h2 class="lock-title">
        {isSettingPin ? "Create 6 digit code" : "6 digit code"}
      </h2>
      <p class="lock-subtitle">
        {isSettingPin
          ? selagem.definirPin
          : "Digite o código de verificação para desbloquear o KeyHybrid"}
      </p>

      <div class="otp-row">
        {#each pinDigits as digit, idx}
          <!-- svelte-ignore a11y_click_events_have_key_events -->
          <div
            class="otp-slot {activePinSlot === idx ? 'active' : ''}"
            onclick={() => {
              activePinSlot = idx;
              pinContainerEl?.focus();
            }}
          >
            <span class="otp-char">{digit}</span>
            {#if activePinSlot === idx}
              <span class="otp-caret"></span>
            {/if}
          </div>
        {/each}
      </div>

      {#if pinError}
        <p class="lock-error">{pinError}</p>
      {:else if isSettingPin}
        <p class="lock-helper">
          Pressione números de 0 a 9 • <button class="inline-link" onclick={() => { isLocked = false; isSettingPin = false; }}>Cancelar</button>
        </p>
      {:else}
        <p class="lock-helper">
          {selagem.rodape}
        </p>
      {/if}
    </section>

  {:else if importOpen}
    <!-- ═══════════════════════════════════════════════════════════════════ -->
    <!-- IMPORTAÇÃO DE .ENV: o conteúdo colado fica mascarado e só na memória -->
    <!-- ═══════════════════════════════════════════════════════════════════ -->
    <section class="import-stage">
      <h2 class="import-title">Importar .env</h2>
      <p class="import-note">
        As chaves vão direto para o cofre cifrado, pelo mesmo caminho do cadastro manual.
      </p>

      {#if pending === null}
        <textarea
          class="env-drop"
          bind:value={envText}
          placeholder="Cole aqui o conteúdo do .env ou solte o arquivo"
          aria-label="Conteúdo do .env (fica mascarado)"
          spellcheck="false"
          autocomplete="off"
          ondragover={(e) => e.preventDefault()}
          ondrop={onEnvDrop}
        ></textarea>

        {#if importError}
          <p class="lock-error">{importError}</p>
        {/if}

        {#if plan.rows.length}
          <div class="import-list">
            {#each plan.rows as row (row.names[0])}
              <label class="import-row">
                <input
                  type="checkbox"
                  checked={!skipped.includes(row.names[0])}
                  onchange={() => toggleRow(row.names[0])}
                />
                <span class="key-alias">{row.alias}</span>
                <span class="linked-tag">
                  {row.kind === "service" ? `serviço · ${row.provider}` : row.provider}
                </span>
                <span class="import-vars">{row.names.join(", ")}</span>
                <span class="meta-text">{row.masked}</span>
              </label>
            {/each}
          </div>
        {:else if envText.trim()}
          <p class="import-note">Nenhuma chave conhecida neste .env.</p>
        {/if}

        {#if plan.leftOut.length}
          <p class="import-note">
            Ficam no .env (não são chaves conhecidas): {plan.leftOut.join(", ")}
          </p>
        {/if}

        <div class="import-actions">
          <button class="db-back-btn" onclick={closeImport}>Cancelar</button>
          <button
            class="db-copy-action"
            disabled={!selectedRows.length || isSaving}
            onclick={startImport}
          >
            Importar {selectedRows.length} {selectedRows.length === 1 ? "chave" : "chaves"}
          </button>
        </div>
      {:else if pending.length}
        {#if isSaving}
          <p class="import-note">Gravando no cofre…</p>
        {:else}
          <p class="lock-error">{importError}</p>
          <p class="import-note">
            {imported.length} de {imported.length + pending.length} gravadas. Faltam:
            {pending.map((r) => r.alias).join(", ")}
          </p>
          <div class="import-actions">
            <button class="db-back-btn" onclick={closeImport}>Cancelar</button>
            {#if hasPinConfigured}
              <button class="db-back-btn" onclick={openPinLockOrSetup}>Desbloquear</button>
            {/if}
            <button class="db-copy-action" onclick={runImport}>Tentar de novo</button>
          </div>
        {/if}
      {:else}
        <p class="import-ok">
          ✓ {imported.length} {imported.length === 1 ? "chave importada" : "chaves importadas"}:
          {imported.map((r) => r.alias).join(", ")}
        </p>
        <ul class="import-checklist">
          {#if leftOut.length}
            <li>
              <label><input type="checkbox" /> Antes de apagar, guarde o que ficou de fora: {leftOut.join(", ")}</label>
            </li>
          {/if}
          <li>
            <label><input type="checkbox" /> Apague o .env e as cópias dele (backup, pasta sincronizada)</label>
          </li>
          <li>
            <label>
              <input type="checkbox" /> A chave antiga passou pelo .env: no painel de cada provedor, gere
              uma nova, troque aqui no mesmo apelido e só então revogue a antiga
            </label>
          </li>
        </ul>
        <button
          class="access-row {copiedItem === 'run' ? 'active-row' : ''}"
          onclick={() => copyText("run", khRunCommand(imported))}
        >
          <span class="avatar-badge amber">&gt;_</span>
          <span class="access-label">Rodar o projeto sem o .env (kh run)</span>
          <span class="access-check">{copiedItem === "run" ? "✓" : "Copiar"}</span>
        </button>
        <div class="import-actions">
          <button class="db-copy-action" onclick={closeImport}>Concluir</button>
        </div>
      {/if}
    </section>

  {:else if backupOpen}
    <!-- ═══════════════════════════════════════════════════════════════════ -->
    <!-- BACKUP E RESTAURAÇÃO DO COFRE (#26): senhas só na memória, zeradas ao sair -->
    <!-- ═══════════════════════════════════════════════════════════════════ -->
    <section class="import-stage backup-stage">
      <h2 class="import-title" tabindex="-1" use:focusTitle bind:this={backupTitle}>Backup e restauração</h2>
      <p class="import-note">
        O backup é um arquivo único e cifrado. Guarde onde quiser: pendrive, HD externo ou o seu Drive. O KeyHybrid não envia nada pela internet e não fica sabendo onde o arquivo foi parar.
      </p>

      {#if backupError}
        <p class="lock-error" role="alert">{backupError}</p>
        {#if hasPinConfigured && backupError.startsWith("Cofre bloqueado")}
          <!-- O PIN vale 15 min; depois dele a etapa volta sozinha (backupOpen segue true) -->
          <div class="import-actions">
            <button class="db-back-btn" onclick={() => { backupError = ""; openPinLockOrSetup(); }}>Desbloquear</button>
          </div>
        {/if}
      {/if}
      <!-- Sempre no DOM: leitor de tela só anuncia mudança em região viva que já existia -->
      <p class="import-note backup-progress" role="status">{backupProgress}</p>

      {#if backupStep === "inicio"}
        {#if backupDone}
          <p class="import-ok" role="status" tabindex="-1" use:focusTitle>{backupDone}</p>
        {/if}
        <p class="import-note">
          {#if backupStatus?.last_backup}
            Último backup: {formatBackupDate(backupStatus.last_backup.at)}, com {backupStatus.last_backup.items} chaves, em {backupStatus.last_backup.path}.
          {:else}
            Nenhum backup feito ainda.
          {/if}
          {#if backupStatus?.last_restore}
            Última restauração: {formatBackupDate(backupStatus.last_restore.at)}, {backupStatus.last_restore.items} chaves ({backupStatus.last_restore.mode === "replace" ? "Substituir" : "Mesclar"}), de {backupStatus.last_restore.path}.
          {/if}
        </p>
        <div class="import-actions">
          <button class="db-copy-action" disabled={backupBusy} onclick={() => { backupDone = ""; backupError = ""; backupStep = "backup"; }}>Fazer backup</button>
          <button class="db-copy-action" disabled={backupBusy} onclick={escolherBackup}>Restaurar backup</button>
          <button class="db-copy-action" onclick={closeBackup}>Fechar</button>
        </div>

      {:else if backupStep === "backup"}
        <label class="backup-label" for="backup-senha">Senha do backup (pelo menos 12 caracteres; com menos de 16, misture 3 tipos)</label>
        <input id="backup-senha" class="backup-input" type="password" autocomplete="new-password" bind:value={backupPass} use:focusTitle />
        <label class="backup-label" for="backup-senha-2">Digite a senha de novo</label>
        <input id="backup-senha-2" class="backup-input" type="password" autocomplete="new-password" bind:value={backupPassConfirm} />
        <p class="backup-strength" aria-live="polite">Força: {passphraseStrength(backupPass).label}</p>
        <p class="import-note">Sem esta senha não há como recuperar o backup. Ela é diferente do PIN.</p>
        <div class="import-actions">
          <button class="db-copy-action" disabled={backupBusy} onclick={voltarBackup}>Voltar</button>
          <button class="db-copy-action" disabled={backupBusy} onclick={fazerBackup}>Escolher onde salvar</button>
        </div>

      {:else if backupStep === "restaurar-senha"}
        <p class="import-note">Arquivo escolhido: {restorePath}</p>
        <label class="backup-label" for="restore-senha">Senha do backup</label>
        <input id="restore-senha" class="backup-input" type="password" autocomplete="current-password" bind:value={backupPass} use:focusTitle />
        <div class="import-actions">
          <button class="db-copy-action" disabled={backupBusy} onclick={voltarBackup}>Voltar</button>
          <button class="db-copy-action" disabled={backupBusy} onclick={lerBackup}>Ler backup</button>
        </div>

      {:else if backupStep === "restaurar-previa" && restorePreview}
        <p class="import-note" tabindex="-1" use:focusTitle>
          Backup de {formatBackupDate(restorePreview.created_at)}, versão {restorePreview.app_version}: {restorePreview.total} chaves ({restorePreview.ai_keys} de IA, {restorePreview.service_keys} de serviço).
        </p>
        <p class="import-note">Provedores: {restorePreview.providers.join(", ") || "nenhum"}.</p>
        <p class="import-note">Apelidos: {restorePreview.aliases.join(", ") || "nenhum"}.</p>
        {#if restorePreview.conflicts.length}
          <p class="import-note">Já existem neste cofre: {restorePreview.conflicts.join(", ")}.</p>
        {/if}

        <fieldset class="backup-modes">
          <legend>Como restaurar</legend>
          <label class="backup-radio">
            <input type="radio" name="restore-mode" value="merge" bind:group={restoreMode} />
            Mesclar (padrão): acrescenta as chaves do backup ao cofre atual
          </label>
          <label class="backup-radio">
            <input type="radio" name="restore-mode" value="replace" bind:group={restoreMode} />
            Substituir tudo: o cofre atual é trocado pelo conteúdo do backup
          </label>
        </fieldset>

        {#if restoreMode === "replace"}
          <p class="import-note">Antes de substituir, o KeyHybrid guarda uma cópia do cofre atual na pasta backups/ do KeyHybrid, cifrada com a mesma senha deste backup.</p>
          <label class="backup-label" for="restore-confirm">Para confirmar, digite SUBSTITUIR</label>
          <input id="restore-confirm" class="backup-input" type="text" autocomplete="off" spellcheck="false" bind:value={restoreConfirm} />
        {/if}

        <div class="import-actions">
          <button class="db-copy-action" disabled={backupBusy} onclick={voltarBackup}>Voltar</button>
          <button
            class="db-copy-action"
            disabled={backupBusy || !backupPass || (restoreMode === "replace" && !canConfirmReplace(restoreConfirm))}
            onclick={restaurar}
          >Restaurar</button>
        </div>

      {:else if backupStep === "restaurar-resultado" && restoreResult}
        <p class="import-ok" role="status" tabindex="-1" use:focusTitle>
          Restauração concluída: {restoreResult.added.length} chaves adicionadas, {restoreResult.total_after} no cofre agora.
        </p>
        {#if restoreResult.mode === "replace"}
          <p class="import-note">Chaves anteriores removidas: {restoreResult.removed}.</p>
        {/if}
        {#if restoreResult.conflicts.length}
          <p class="import-note">Apelidos que já existiam: {restoreResult.conflicts.join(", ")}.</p>
        {/if}
        {#if restoreResult.safety_backup}
          <p class="import-note">Cópia de segurança do cofre anterior: {restoreResult.safety_backup}</p>
        {/if}
        <div class="import-actions">
          <button class="db-copy-action" onclick={closeBackup}>Concluir</button>
        </div>
      {/if}
    </section>

  {:else if showDaybridgeModal && selectedKey}
    <!-- ═══════════════════════════════════════════════════════════════════ -->
    <!-- CARD DE TOKEN VIRTUAL (FIEL À REFERÊNCIA 1 - DAYBRIDGE)            -->
    <!-- ═══════════════════════════════════════════════════════════════════ -->
    <section class="daybridge-stage">
      <div class="purple-orbit-lines"></div>

      <div class="daybridge-outer">
        <div class="daybridge-inner">
          <div class="db-top-meta">
            <span><small>PROVIDER</small> {selectedKey.provider.toUpperCase()}</span>
            <span><small>KEY</small> {selectedKey.masked_key}</span>
            <span><small>PWR</small> {selagem.selo}</span>
          </div>

          <div class="db-center-block">
            <div class="db-sparkle-icon">✦</div>
            <div class="db-invite-label">VIRTUAL ACCESS TOKEN</div>
            <div class="db-invite-code">{selectedKey.virtual_token.toUpperCase()}</div>
          </div>

          <div class="db-bottom-meta">
            <span>ALIAS</span> <strong>{selectedKey.alias.toUpperCase()}</strong>
          </div>
        </div>

        <div class="daybridge-footer">
          <button
            class="db-copy-action"
            onclick={() => copyText("token", selectedKey.virtual_token)}
          >
            {copiedItem === "token" ? "✓ Token copiado" : "Copiar Token Seguro"}
          </button>
          <button class="db-back-btn" onclick={() => (showDaybridgeModal = false)}>
            Voltar ao painel
          </button>
        </div>
      </div>
    </section>

  {:else if metaKey}
    {@const guia = Object.hasOwn(GUIA_VALIDADE, metaKey.provider) ? GUIA_VALIDADE[metaKey.provider] : undefined}
    <!-- VALIDADE E ESCOPO DA CHAVE NO PROVEDOR (#87): só informativos, o gateway não recusa a chave por eles -->
    <section class="import-stage">
      <h2 class="import-title" tabindex="-1" use:focusTitle>Validade de '{metaKey.alias}'</h2>
      <p class="import-note">
        Copie do painel do provedor a validade e o escopo desta chave. O KeyHybrid só avisa: não consulta o provedor e não recusa a chave vencida.
      </p>
      {#if metaErro}
        <p class="lock-error" role="alert">{metaErro}</p>
      {/if}
      <label class="backup-label" for="meta-expira">Validade no provedor (AAAA-MM-DD; vazio = sem validade)</label>
      <input id="meta-expira" class="backup-input" type="text" placeholder="AAAA-MM-DD" maxlength="10" autocomplete="off" spellcheck="false" bind:value={metaExpira} />
      <label class="backup-label" for="meta-escopo">Escopo no provedor (até 200 caracteres; nunca a chave)</label>
      <input id="meta-escopo" class="backup-input" type="text" maxlength="200" autocomplete="off" spellcheck="false" bind:value={metaEscopo} />
      {#if guia}
        <p class="import-note">
          Onde ver: {guia.onde}
          <button class="inline-link" onclick={() => abrirDoc(guia.doc)}>Doc oficial</button>
        </p>
      {/if}
      <div class="import-actions">
        <button class="db-copy-action" disabled={metaSalvando} onclick={fecharMeta}>Cancelar</button>
        <button class="db-copy-action" disabled={metaSalvando} onclick={salvarMeta}>Salvar</button>
      </div>
    </section>

  {:else}
    <!-- ═══════════════════════════════════════════════════════════════════ -->
    <!-- TELA PRINCIPAL (FIEL À REFERÊNCIA 2 - PLAN WISE + ANIMAÇÃO PINTEREST) -->
    <!-- ═══════════════════════════════════════════════════════════════════ -->
    <section class="planwise-stage">
      <!-- ÍCONE CENTRAL COM A ANIMAÇÃO DO PINTEREST (ESFERA ESCURA + FEIXE LUMINOSO) -->
      <!-- svelte-ignore a11y_no_static_element_interactions -->
      <div class="hero-header" onmousedown={startDrag}>
        <!-- svelte-ignore a11y_click_events_have_key_events -->
        <div
          class="orbital-squircle"
          title="Clique para rever a animação de abertura da Constelação + Genie"
          onclick={() => {
            appStage = "splash-constellation";
            setTimeout(() => {
              appStage = "genie-opening";
              setTimeout(() => {
                if (appStage === "genie-opening") appStage = "ready";
              }, 680);
            }, 1350);
          }}
        >
          <div class="sphere-shadow"></div>
          <div class="orbital-assembly">
            <div class="light-streak"></div>
            <div class="orbital-ring"></div>
            <div class="core-star"></div>
          </div>
        </div>

        <h1 class="main-title">KeyHybrid</h1>
        <p class="main-subtitle">
          Armazene suas chaves e use qualquer modelo no terminal ou Antigravity sem expor credenciais
        </p>
      </div>

      {#if reminder}
        <!-- Lembrete de backup (#53): o texto diz o estado; a cor só reforça -->
        <div class="backup-reminder" class:alert={reminder.alert}>
          {#if reminder.alert}<span aria-hidden="true">⚠</span>{/if}
          <span>{reminder.text}</span>
          <button class="inline-link" onclick={openBackup}>Fazer backup</button>
        </div>
      {/if}

      <!-- CONTAINER INTERNO DUPLO (EXATAMENTE COMO STEP 1 / STEP 2 DO PLAN WISE) -->
      <div class="inner-board">
        <!-- COLUNA 1: CHAVES SALVAS -->
        <div class="board-col left-col">
          <div class="col-step-row">
            <span class="step-tag">Step 1</span>
          </div>
          <div class="col-heading">
            <span class="dots-grid">⠿</span>
            <span>Suas chaves</span>
          </div>

          <div class="items-list">
            {#if keys.length === 0}
              <div class="empty-keys">
                <span>Nenhuma chave salva.</span>
                <small>
                  Adicione na barra abaixo ↓ ou
                  <button class="inline-link" onclick={() => (importOpen = true)}>importe um .env</button>
                </small>
              </div>
            {:else}
              {#each keys as k (k.id)}
                <!-- svelte-ignore a11y_click_events_have_key_events -->
                <!-- svelte-ignore a11y_no_static_element_interactions -->
                <div
                  class="key-row {selectedKey?.id === k.id ? 'selected' : ''}"
                  onclick={() => selectKey(k)}
                >
                  <div class="key-row-left">
                    {#if k.active}
                      <span class="check-lime">✓</span>
                    {:else}
                      <span class="prov-badge {k.provider}"></span>
                    {/if}
                    <span class="key-alias">{k.alias}</span>
                  </div>

                  <div class="key-row-right">
                    {#if k.aviso}
                      <span class="aviso-chave" role="img" aria-label="Aviso: {k.aviso}" title={k.aviso}>⚠</span>
                    {/if}
                    {#if usageRefused(k)}
                      <span class="usage-refused" title="o provedor recusou a chave">HTTP {k.last_status}</span>
                    {/if}
                    {#if k.kind === "service"}
                      <span class="linked-tag">serviço · {k.provider}</span>
                    {:else if k.active}
                      <span class="team-pill">ACTIVE</span>
                    {:else}
                      <span class="linked-tag">{k.provider}</span>
                    {/if}
                    {#if deletingId === k.id}
                      <span class="del-ask" title={k.alias}>Excluir '{k.alias}'?</span>
                      <button
                        class="del-confirm"
                        onclick={(e) => {
                          e.stopPropagation();
                          handleDeleteKey(k);
                        }}
                      >
                        Confirmar
                      </button>
                      <button
                        class="del-cancel"
                        use:focusTitle
                        onclick={(e) => {
                          e.stopPropagation();
                          deletingId = null;
                        }}
                      >
                        Cancelar
                      </button>
                    {:else}
                      <button
                        class="inline-link"
                        onclick={(e) => {
                          e.stopPropagation();
                          abrirMeta(k);
                        }}
                        title="Validade e escopo no provedor"
                        aria-label="Validade e escopo de {k.alias}"
                      >
                        validade
                      </button>
                      <button
                        class="del-micro"
                        onclick={(e) => {
                          e.stopPropagation();
                          deletingId = k.id;
                        }}
                        title="Remover chave"
                        aria-label="Remover chave {k.alias}"
                      >
                        ×
                      </button>
                    {/if}
                  </div>
                </div>
              {/each}
            {/if}
          </div>

          <div class="col-footer-meta">
            <span class="meta-square"></span>
            <span class="meta-text">
              {selectedKey ? `${selectedKey.masked_key}` : selagem.cofre}
            </span>
            {#if selectedKey?.auth_header && selectedKey.auth_header.toLowerCase() !== "authorization"}
              <span class="meta-text">cabeçalho {selectedKey.auth_header}</span>
            {/if}
            {#if selectedKey && usageLabel(selectedKey)}
              <span class="meta-text {usageRefused(selectedKey) ? 'usage-refused' : ''}">
                {usageLabel(selectedKey)}{usageRefused(selectedKey) ? " · o provedor recusou a chave" : ""}
              </span>
            {/if}
            {#if selectedKey?.aviso}
              <span class="meta-text aviso-chave">⚠ {selectedKey.aviso}</span>
            {/if}
          </div>
        </div>

        <!-- DIVISÓRIA VERTICAL -->
        <div class="board-divider"></div>

        <!-- COLUNA 2: ACESSO EXTERNO (COMO USAR SEM VAZAR A CHAVE) -->
        <div class="board-col right-col">
          <div class="col-step-row">
            <span class="step-tag">Step 2</span>
          </div>
          <div class="col-heading">
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="#71717a" stroke-width="2">
              <path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71" />
              <path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71" />
            </svg>
            <span>Acesso sem vazamento</span>
          </div>

          <div class="access-list">
            {#if selectedKey?.kind === "service"}
              <!-- Serviço: sem token virtual nem /v1; a chave só vai pelo kh run ou pelo proxy -->
              <button
                class="access-row {copiedItem === 'run' ? 'active-row' : ''}"
                onclick={() => selectedKey && copyText("run", getRunSnippet(selectedKey))}
              >
                <span class="avatar-badge amber">&gt;_</span>
                <span class="access-label">Comando kh run</span>
                <span class="access-check">
                  {copiedItem === "run" ? "✓" : "Copiar"}
                </span>
              </button>

              <button
                class="access-row {copiedItem === 'url' ? 'active-row' : ''}"
                onclick={() => selectedKey && copyText("url", getProxyUrl(selectedKey))}
              >
                <span class="avatar-badge blue">⇄</span>
                <span class="access-label">127.0.0.1:8090/proxy/{selectedKey.alias}/</span>
                <span class="access-check">
                  {copiedItem === "url" ? "✓" : "URL"}
                </span>
              </button>

              <button
                class="access-row {copiedItem === 'curl' ? 'active-row' : ''}"
                onclick={() => selectedKey && copyText("curl", getProxyCurlSnippet(selectedKey))}
              >
                <span class="avatar-badge purple">✦</span>
                <span class="access-label">Comando cURL (token local)</span>
                <span class="access-check">
                  {copiedItem === "curl" ? "✓" : "Copiar"}
                </span>
              </button>
            {:else}
            <!-- Item 1: Copiar Token Virtual -->
            <button
              class="access-row {copiedItem === 'token' ? 'active-row' : ''}"
              onclick={() =>
                selectedKey && copyText("token", selectedKey.virtual_token)}
              disabled={!selectedKey}
            >
              <span class="avatar-badge purple">✦</span>
              <span class="access-label">
                {selectedKey ? selectedKey.virtual_token : "kh-token"}
              </span>
              <span class="access-check">
                {copiedItem === "token" ? "✓" : "Copiar"}
              </span>
            </button>

            <!-- Item 2: Copiar Base URL OpenAI-compatible -->
            <button
              class="access-row {copiedItem === 'url' ? 'active-row' : ''}"
              onclick={() => copyText("url", "http://127.0.0.1:8090/v1")}
            >
              <span class="avatar-badge blue">⇄</span>
              <span class="access-label">127.0.0.1:8090/v1</span>
              <span class="access-check">
                {copiedItem === "url" ? "✓" : "URL"}
              </span>
            </button>

            <!-- Item 3: Copiar Comando cURL pronto para Antigravity / Terminal -->
            <button
              class="access-row {copiedItem === 'curl' ? 'active-row' : ''}"
              onclick={() => copyText("curl", getCurlSnippet(selectedKey))}
            >
              <span class="avatar-badge amber">&gt;_</span>
              <span class="access-label">Comando p/ IA / cURL</span>
              <span class="access-check">
                {copiedItem === "curl" ? "✓" : "Copiar"}
              </span>
            </button>

            <!-- Item 4: Abrir Card Daybridge do Token -->
            <button
              class="access-row"
              onclick={() => {
                if (selectedKey) showDaybridgeModal = true;
              }}
              disabled={!selectedKey}
            >
              <span class="avatar-badge dark">◈</span>
              <span class="access-label">Ver Card do Token</span>
              <span class="access-check">Abrir</span>
            </button>
            {/if}
          </div>
        </div>
      </div>

      <!-- FAIXA DE 3 PILLS ABAIXO DO QUADRO (EXATAMENTE COMO NO PLAN WISE) -->
      <div class="Quick-pills-row">
        <div class="provider-picker" bind:this={providerPickerEl}>
          <button
            type="button"
            class="config-pill provider-trigger"
            bind:this={providerTriggerEl}
            aria-haspopup="listbox"
            aria-expanded={providerMenuOpen}
            title="Provedor da nova chave"
            onclick={toggleProviderMenu}
            onkeydown={onProviderKey}
          >
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
              <rect x="3" y="4" width="18" height="16" rx="3" />
              <path d="M3 10h18" />
            </svg>
            <span>Provedor</span>
            <small>{newProvider}</small>
            <span class="pill-arrow">⌄</span>
          </button>

          {#if providerMenuOpen}
            <div
              class="provider-menu"
              role="listbox"
              tabindex="-1"
              aria-label="Provedor da nova chave"
              bind:this={providerMenuEl}
              onkeydown={onProviderKey}
            >
              {#each PROVIDER_GROUPS as group (group.label)}
                <div class="provider-group" role="group" aria-label={group.label}>
                  <div class="provider-group-title" aria-hidden="true">{group.label}</div>
                  {#each group.items as p (p)}
                    <button
                      type="button"
                      role="option"
                      class="provider-option"
                      aria-selected={newProvider === p}
                      onclick={() => pickProvider(p)}
                    >
                      <span>{p}</span>
                      {#if newProvider === p}<span class="provider-check">✓</span>{/if}
                    </button>
                  {/each}
                </div>
              {/each}
            </div>
          {/if}
        </div>


        <button class="config-pill" onclick={openPinLockOrSetup} title="Bloquear ou configurar PIN de 6 dígitos">
          <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
            <rect x="4" y="11" width="16" height="10" rx="2" />
            <path d="M8 11V7a4 4 0 0 1 8 0v4" />
          </svg>
          <span>{hasPinConfigured ? "Bloquear" : "Criar PIN"}</span>
          <small>6 dígitos</small>
        </button>
      </div>

      <!-- RODAPÉ INTEGRADO (TOOLBAR + DOCK COM ORBE VERDE LUMINOSA DO PLAN WISE) -->
      <div class="bottom-dock-container">
        <div class="dock-toolbar">
          <button
            class="tool-item active-tool"
            onclick={() => {
              setTimeout(() => aliasInputEl?.focus(), 40);
            }}
          >
            <span>+</span> Nova chave
          </button>
          <span class="tool-sep">|</span>
          <button class="tool-item" onclick={() => (importOpen = true)}>
            <span>⤓</span> Importar .env
          </button>
          <span class="tool-sep">|</span>
          <button class="tool-item" onclick={openBackup}>
            <span>◫</span> Backup
          </button>
          <span class="tool-sep">|</span>
          <button class="tool-item" onclick={syncVault}>
            <span>⟳</span> Sincronizar
          </button>
          {#if hasPinConfigured}
            <span class="tool-sep">|</span>
            <button class="tool-item" onclick={removePinProtection}>
              <span>🔓</span> Remover PIN
            </button>
          {/if}
          {#if statusNotice}
            <span class="notice-inline">{statusNotice}</span>
          {/if}
        </div>

        <div class="dock-input-bar">
          <div class="lime-orb"></div>

          <span class="cmd-prefix">/Key</span>
          <span class="cmd-pipe">|</span>

          <input
            bind:this={aliasInputEl}
            type="text"
            class="input-alias"
            placeholder="nome (ex: padrao)"
            bind:value={newAlias}
            onkeydown={(e) => {
              if (e.key === "Enter") handleSaveKey();
            }}
          />

          <input
            type="password"
            class="input-secret"
            placeholder={isServiceProvider ? "cole o token" : "cole a chave sk-or-v1-..."}
            bind:value={newSecret}
            onpaste={onSecretPaste}
            onkeydown={(e) => {
              if (e.key === "Enter") handleSaveKey();
            }}
          />

          <button
            class="dock-send-btn"
            onclick={handleSaveKey}
            disabled={isSaving || (!newAlias.trim() && !newSecret.trim())}
            title="Salvar chave no Cofre"
          >
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
              <line x1="22" y1="2" x2="11" y2="13"></line>
              <polygon points="22 2 15 22 11 13 2 9 22 2"></polygon>
            </svg>
          </button>
        </div>

        {#if isServiceProvider}
          <div class="dock-url-row">
            <label class="dock-url-label" for="novo-base-url">URL base</label>
            <input
              id="novo-base-url"
              type="text"
              class="input-secret"
              placeholder="https://api.exemplo.com"
              bind:value={newBaseUrl}
              onkeydown={(e) => {
                if (e.key === "Enter") handleSaveKey();
              }}
            />
          </div>
          <!-- Cabeçalho e prefixo da autenticação (#105): os dois vazios = Authorization: Bearer -->
          <div class="dock-url-row">
            <label class="dock-url-label" for="novo-auth-header">Cabeçalho</label>
            <input
              id="novo-auth-header"
              type="text"
              class="input-secret"
              placeholder="Authorization"
              maxlength="64"
              autocomplete="off"
              spellcheck="false"
              bind:value={newAuthHeader}
              onkeydown={(e) => {
                if (e.key === "Enter") handleSaveKey();
              }}
            />
            <label class="dock-url-label" for="novo-auth-prefix">Prefixo</label>
            <input
              id="novo-auth-prefix"
              type="text"
              class="input-secret"
              placeholder={newAuthHeader.trim() ? "sem prefixo" : "Bearer "}
              autocomplete="off"
              spellcheck="false"
              bind:value={newAuthPrefix}
              onkeydown={(e) => {
                if (e.key === "Enter") handleSaveKey();
              }}
            />
          </div>
        {/if}
      </div>
    </section>
  {/if}
  </div>
</div>

<style>
  :global(html, body) {
    margin: 0;
    padding: 0;
    background: transparent;
    color: #f4f4f5;
    font-family: "Inter", -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    overflow: hidden;
    user-select: none;
    -webkit-font-smoothing: antialiased;
  }

  .genie-svg-defs {
    position: absolute;
    width: 0;
    height: 0;
    pointer-events: none;
  }

  /* ═════════════════════════════════════════════════════════════════ */
  /* ANIMAÇÃO DE ENTRADA: CONSTELAÇÃO PURA FLUTUANDO SEM FUNDO PRETO   */
  /* ═════════════════════════════════════════════════════════════════ */
  .constellation-splash-stage {
    position: fixed;
    inset: 0;
    display: flex;
    align-items: center;
    justify-content: center;
    background: transparent;
    z-index: 9999;
    pointer-events: none;
  }

  .pure-constellation {
    width: 112px;
    height: 112px;
    position: relative;
    display: flex;
    align-items: center;
    justify-content: center;
    animation: constellationIntroFlight 1.35s cubic-bezier(0.22, 1, 0.36, 1) forwards;
  }

  .pure-cosmic-halo {
    position: absolute;
    width: 82px;
    height: 82px;
    border-radius: 50%;
    background: radial-gradient(
      circle,
      rgba(147, 197, 253, 0.28) 0%,
      rgba(99, 102, 241, 0.14) 48%,
      transparent 74%
    );
    filter: blur(8px);
    animation: haloBreathe 1.1s ease-in-out infinite alternate;
  }

  .pure-orbit-assembly {
    position: relative;
    width: 96px;
    height: 96px;
    display: flex;
    align-items: center;
    justify-content: center;
    transform: rotate(-38deg);
    animation: pureOrbitSpinIn 1.35s cubic-bezier(0.16, 1, 0.3, 1) forwards;
  }

  .pure-light-streak {
    position: absolute;
    width: 92px;
    height: 16px;
    border-radius: 50%;
    background: radial-gradient(
      ellipse at center,
      rgba(191, 219, 254, 0.72) 0%,
      rgba(96, 165, 250, 0.32) 45%,
      transparent 78%
    );
    filter: blur(3px);
  }

  .pure-orbital-ring {
    position: absolute;
    width: 86px;
    height: 22px;
    border-radius: 50%;
    border: 2.2px solid rgba(240, 249, 255, 0.96);
    box-shadow:
      0 0 14px rgba(186, 230, 253, 0.95),
      0 0 28px rgba(96, 165, 250, 0.65),
      inset 0 0 10px rgba(186, 230, 253, 0.75);
  }

  .pure-core-star {
    width: 24px;
    height: 24px;
    border-radius: 50%;
    background: radial-gradient(
      circle,
      #ffffff 0%,
      #f0f9ff 58%,
      rgba(147, 197, 253, 0.9) 100%
    );
    box-shadow:
      0 0 16px 5px rgba(255, 255, 255, 0.98),
      0 0 34px 12px rgba(147, 197, 253, 0.72);
  }

  .star-speck {
    position: absolute;
    border-radius: 50%;
    background: #ffffff;
    box-shadow: 0 0 8px #93c5fd;
  }

  .star-speck.s1 {
    width: 3px;
    height: 3px;
    top: 14px;
    left: 20px;
    animation: twinkleSpeck 0.7s ease-in-out infinite alternate;
  }

  .star-speck.s2 {
    width: 2.5px;
    height: 2.5px;
    bottom: 16px;
    right: 18px;
    animation: twinkleSpeck 0.9s ease-in-out 0.2s infinite alternate;
  }

  .star-speck.s3 {
    width: 2px;
    height: 2px;
    top: 22px;
    right: 26px;
    animation: twinkleSpeck 0.6s ease-in-out 0.35s infinite alternate;
  }

  @keyframes constellationIntroFlight {
    0% {
      opacity: 0;
      transform: scale(0.25) translateY(24px);
      filter: blur(8px);
    }
    28% {
      opacity: 1;
      transform: scale(1.12) translateY(0px);
      filter: blur(0px);
    }
    70% {
      opacity: 1;
      transform: scale(1) translateY(0px);
    }
    100% {
      opacity: 0.95;
      transform: translateY(-236px) scale(0.54);
    }
  }

  @keyframes pureOrbitSpinIn {
    0% {
      transform: rotate(-145deg) scaleX(0.4);
    }
    45% {
      transform: rotate(-32deg) scaleX(1.06);
    }
    100% {
      transform: rotate(-38deg) scaleX(1);
    }
  }

  @keyframes haloBreathe {
    from {
      transform: scale(0.88);
      opacity: 0.65;
    }
    to {
      transform: scale(1.22);
      opacity: 1;
    }
  }

  @keyframes twinkleSpeck {
    from {
      opacity: 0.25;
      transform: scale(0.7);
    }
    to {
      opacity: 1;
      transform: scale(1.35);
    }
  }

  /* ═════════════════════════════════════════════════════════════════ */
  /* VIEWPORT 3D + EFEITO MACOS GENIE DE DISTORÇÃO DE JANELA           */
  /* ═════════════════════════════════════════════════════════════════ */
  .genie-viewport {
    width: 100vw;
    height: 100vh;
    perspective: 920px;
    perspective-origin: 50% 88%;
    display: flex;
    align-items: center;
    justify-content: center;
    background: transparent;
  }

  /* MOLDURA PRINCIPAL DO CARD (A PRÓPRIA JANELA) */
  .window-frame {
    width: calc(100vw - 4px);
    height: calc(100vh - 4px);
    margin: 2px;
    box-sizing: border-box;
    background:
      radial-gradient(ellipse at 50% 0%, rgba(255, 255, 255, 0.055) 0%, transparent 58%),
      #111113;
    border: 1px solid rgba(255, 255, 255, 0.09);
    border-radius: 24px;
    display: flex;
    flex-direction: column;
    overflow: hidden;
    position: relative;
    box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.08);
    transform-origin: 50% 12%;
    will-change: transform, opacity, filter, clip-path;
  }

  /* Enquanto a constelação flutua sozinha, o card fica invisível (sem fundo preto) */
  .window-frame.stage-splash-constellation {
    opacity: 0;
    pointer-events: none;
    transform: translateY(-210px) scaleX(0.08) scaleY(0.04);
  }

  /* Abertura suave emergindo da constelação com distorção Genie */
  .window-frame.stage-genie-opening {
    transform-origin: 50% 10%;
    animation: macGenieUnfoldFromTop 0.68s cubic-bezier(0.19, 1, 0.22, 1) forwards;
  }

  /* Minimizar: suga e distorce a janela em funil para a barra inferior (macOS Genie) */
  .window-frame.stage-genie-minimizing {
    transform-origin: 50% 100%;
    pointer-events: none;
    animation: macGenieSuckDown 0.47s cubic-bezier(0.55, 0.06, 0.68, 0.19) forwards;
  }

  /* Restaurar da barra de tarefas: expande do funil inferior com distorção Genie */
  .window-frame.stage-genie-restoring {
    transform-origin: 50% 100%;
    animation: macGenieRestoreUp 0.64s cubic-bezier(0.19, 1, 0.22, 1) forwards;
  }

  /* Fechar: recolhe em direção à constelação central */
  .window-frame.stage-genie-closing {
    transform-origin: 50% 16%;
    pointer-events: none;
    animation: macGenieCloseCollapse 0.44s cubic-bezier(0.55, 0.06, 0.68, 0.19) forwards;
  }

  @keyframes macGenieUnfoldFromTop {
    0% {
      opacity: 0;
      transform: translateY(-195px) scaleX(0.11) scaleY(0.06) rotateX(42deg) skewX(-6deg);
      clip-path: polygon(42% 0%, 58% 0%, 68% 100%, 32% 100%);
      filter: url(#macos-genie-warp) blur(6px) brightness(1.4);
      border-radius: 80px;
    }
    38% {
      opacity: 0.92;
      transform: translateY(-45px) scaleX(0.52) scaleY(0.74) rotateX(20deg) skewX(3deg);
      clip-path: polygon(16% 0%, 84% 0%, 100% 100%, 0% 100%);
      filter: url(#macos-genie-warp) blur(1.5px) brightness(1.12);
      border-radius: 42px;
    }
    76% {
      opacity: 1;
      transform: translateY(4px) scaleX(1.015) scaleY(1.01) rotateX(-3deg) skewX(0deg);
      clip-path: polygon(0% 0%, 100% 0%, 100% 100%, 0% 100%);
      filter: none;
      border-radius: 24px;
    }
    100% {
      opacity: 1;
      transform: none;
      clip-path: polygon(0% 0%, 100% 0%, 100% 100%, 0% 100%);
      filter: none;
      border-radius: 24px;
    }
  }

  @keyframes macGenieSuckDown {
    0% {
      opacity: 1;
      transform: translateY(0) scaleX(1) scaleY(1) rotateX(0deg) skewX(0deg);
      clip-path: polygon(0% 0%, 100% 0%, 100% 100%, 0% 100%);
      filter: none;
    }
    35% {
      opacity: 0.96;
      transform: translateY(55px) scaleX(0.76) scaleY(0.84) rotateX(-22deg) skewX(-5deg);
      clip-path: polygon(0% 0%, 100% 0%, 72% 100%, 28% 100%);
      filter: url(#macos-genie-warp) blur(1px);
    }
    72% {
      opacity: 0.65;
      transform: translateY(210px) scaleX(0.24) scaleY(0.36) rotateX(-38deg) skewX(8deg);
      clip-path: polygon(12% 0%, 88% 0%, 56% 100%, 44% 100%);
      filter: url(#macos-genie-warp) blur(4px);
    }
    100% {
      opacity: 0;
      transform: translateY(360px) scaleX(0.04) scaleY(0.03) rotateX(-48deg) skewX(12deg);
      clip-path: polygon(45% 0%, 55% 0%, 51% 100%, 49% 100%);
      filter: blur(8px);
    }
  }

  @keyframes macGenieRestoreUp {
    0% {
      opacity: 0;
      transform: translateY(350px) scaleX(0.05) scaleY(0.04) rotateX(-46deg) skewX(-10deg);
      clip-path: polygon(44% 0%, 56% 0%, 51% 100%, 49% 100%);
      filter: url(#macos-genie-warp) blur(8px);
    }
    42% {
      opacity: 0.92;
      transform: translateY(85px) scaleX(0.58) scaleY(0.82) rotateX(-20deg) skewX(4deg);
      clip-path: polygon(4% 0%, 96% 0%, 76% 100%, 24% 100%);
      filter: url(#macos-genie-warp) blur(1.5px);
    }
    78% {
      opacity: 1;
      transform: translateY(-5px) scaleX(1.015) scaleY(1.01) rotateX(3deg) skewX(0deg);
      clip-path: polygon(0% 0%, 100% 0%, 100% 100%, 0% 100%);
      filter: none;
    }
    100% {
      opacity: 1;
      transform: none;
      clip-path: polygon(0% 0%, 100% 0%, 100% 100%, 0% 100%);
      filter: none;
    }
  }

  @keyframes macGenieCloseCollapse {
    0% {
      opacity: 1;
      transform: scale(1) rotateX(0deg);
      filter: none;
    }
    45% {
      opacity: 0.8;
      transform: translateY(-60px) scaleX(0.45) scaleY(0.52) rotateX(26deg) skewX(-6deg);
      clip-path: polygon(22% 0%, 78% 0%, 95% 100%, 5% 100%);
      filter: url(#macos-genie-warp) blur(3px) brightness(1.3);
    }
    100% {
      opacity: 0;
      transform: translateY(-210px) scaleX(0.04) scaleY(0.04) rotateX(45deg);
      clip-path: polygon(48% 0%, 52% 0%, 52% 100%, 48% 100%);
      filter: blur(10px) brightness(2);
    }
  }

  /* BARRA DE JANELA MINIMALISTA (SEM BOTÕES CLÁSSICOS DO WINDOWS) */
  .window-bar {
    height: 36px;
    padding: 0 16px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    cursor: grab;
    z-index: 20;
    flex-shrink: 0;
  }

  .window-bar:active {
    cursor: grabbing;
  }

  .gateway-indicator {
    display: flex;
    align-items: center;
    gap: 6px;
  }

  .gw-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
  }

  .gw-dot.online {
    background: #84cc16;
    box-shadow: 0 0 8px rgba(132, 204, 22, 0.7);
  }

  .gw-dot.offline {
    background: #ef4444;
  }

  .gw-label {
    font-size: 10.5px;
    color: #52525b;
    font-family: "SF Mono", Consolas, monospace;
    letter-spacing: 0.02em;
  }

  .win-actions {
    display: flex;
    align-items: center;
    gap: 4px;
  }

  .win-btn {
    width: 24px;
    height: 24px;
    border-radius: 6px;
    border: none;
    background: transparent;
    color: #52525b;
    display: flex;
    align-items: center;
    justify-content: center;
    cursor: pointer;
    transition: all 0.15s ease;
  }

  .win-btn:hover {
    color: #d4d4d8;
    background: rgba(255, 255, 255, 0.05);
  }

  .win-btn.close:hover {
    color: #f87171;
    background: rgba(239, 68, 68, 0.1);
  }

  /* ═════════════════════════════════════════════════════════════════ */
  /* LAYOUT PRINCIPAL (INSPIRADO NO PLAN WISE + PINTEREST VIDEO)      */
  /* ═════════════════════════════════════════════════════════════════ */

  .planwise-stage {
    flex: 1;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
    padding: 0 18px 16px 18px;
  }

  .hero-header {
    display: flex;
    flex-direction: column;
    align-items: center;
    text-align: center;
    margin-top: 2px;
    margin-bottom: 14px;
  }

  /* ANIMAÇÃO DO PINTEREST (ESFERA ESCURA + ANEL DE LUZ DIAGONAL + ESTRELA CENTRAL) */
  .orbital-squircle {
    width: 62px;
    height: 62px;
    border-radius: 18px;
    background: #060608;
    border: 1px solid rgba(255, 255, 255, 0.06);
    position: relative;
    display: flex;
    align-items: center;
    justify-content: center;
    overflow: hidden;
    box-shadow:
      0 12px 28px rgba(0, 0, 0, 0.7),
      inset 0 1px 0 rgba(255, 255, 255, 0.06);
    margin-bottom: 12px;
  }

  .sphere-shadow {
    position: absolute;
    width: 36px;
    height: 36px;
    border-radius: 50%;
    background: radial-gradient(circle at 32% 32%, #14161f 0%, #050507 78%);
    box-shadow: inset -4px -4px 10px rgba(0, 0, 0, 0.9);
    z-index: 1;
  }

  .orbital-assembly {
    position: relative;
    width: 56px;
    height: 56px;
    display: flex;
    align-items: center;
    justify-content: center;
    z-index: 2;
    animation: orbital-breathe 5.5s ease-in-out infinite;
  }

  .light-streak {
    position: absolute;
    width: 64px;
    height: 2px;
    background: linear-gradient(
      90deg,
      transparent 0%,
      rgba(59, 130, 246, 0.35) 20%,
      rgba(191, 219, 254, 0.95) 50%,
      rgba(59, 130, 246, 0.35) 80%,
      transparent 100%
    );
    filter: blur(0.6px);
    box-shadow: 0 0 12px rgba(96, 165, 250, 0.85);
  }

  .orbital-ring {
    position: absolute;
    width: 42px;
    height: 11px;
    border-radius: 50%;
    border: 2px solid rgba(219, 234, 254, 0.92);
    box-shadow:
      0 0 10px rgba(96, 165, 250, 0.85),
      inset 0 0 6px rgba(96, 165, 250, 0.5);
    animation: ring-tilt 5.5s ease-in-out infinite;
  }

  .core-star {
    width: 9px;
    height: 9px;
    border-radius: 50%;
    background: #ffffff;
    box-shadow:
      0 0 8px #ffffff,
      0 0 16px #60a5fa,
      0 0 26px #3b82f6;
    z-index: 3;
    animation: core-pulse 2.75s ease-in-out infinite;
  }

  @keyframes orbital-breathe {
    0%, 100% {
      transform: rotate(-52deg) scale(1);
    }
    50% {
      transform: rotate(-36deg) scale(1.04);
    }
  }

  @keyframes ring-tilt {
    0%, 100% {
      transform: scaleY(0.42);
    }
    50% {
      transform: scaleY(0.85);
    }
  }

  @keyframes core-pulse {
    0%, 100% {
      transform: scale(0.92);
      opacity: 0.9;
    }
    50% {
      transform: scale(1.18);
      opacity: 1;
    }
  }

  .main-title {
    margin: 0 0 5px 0;
    font-size: 20px;
    font-weight: 600;
    color: #fafafa;
    letter-spacing: -0.025em;
  }

  .main-subtitle {
    margin: 0;
    font-size: 12.5px;
    color: #71717a;
    line-height: 1.42;
    max-width: 310px;
  }

  /* Lembrete de backup (#53): discreto; em alerta ganha borda e texto âmbar (contraste AA sobre o fundo) */
  .backup-reminder {
    display: flex;
    align-items: center;
    justify-content: center;
    gap: 8px;
    margin: -6px 0 10px;
    padding: 5px 10px;
    border: 1px solid transparent;
    border-radius: 8px;
    font-size: 11.5px;
    color: #a1a1aa;
  }
  .backup-reminder.alert {
    border-color: rgba(251, 191, 36, 0.45);
    background: rgba(251, 191, 36, 0.08);
    color: #fbbf24;
  }
  .backup-reminder .inline-link:focus-visible {
    outline: 2px solid #a3e635;
    outline-offset: 2px;
  }

  /* QUADRO INTERNO BIPARTIDO (PLAN WISE) */
  .inner-board {
    background: #17171a;
    border: 1px solid rgba(255, 255, 255, 0.06);
    border-radius: 16px;
    padding: 12px 14px;
    display: grid;
    grid-template-columns: 1.05fr 1px 1fr;
    gap: 12px;
    min-height: 224px;
  }

  .board-divider {
    background: linear-gradient(
      180deg,
      transparent 0%,
      rgba(255, 255, 255, 0.07) 20%,
      rgba(255, 255, 255, 0.07) 80%,
      transparent 100%
    );
  }

  .board-col {
    display: flex;
    flex-direction: column;
    min-width: 0;
  }

  .col-step-row {
    display: flex;
    justify-content: flex-end;
    margin-bottom: 2px;
  }

  .step-tag {
    font-size: 10.5px;
    color: #52525b;
    font-weight: 500;
  }

  .col-heading {
    display: flex;
    align-items: center;
    gap: 6px;
    font-size: 12.5px;
    font-weight: 500;
    color: #f4f4f5;
    margin-bottom: 10px;
  }

  .dots-grid {
    color: #52525b;
    font-size: 12px;
  }

  .items-list {
    flex: 1;
    display: flex;
    flex-direction: column;
    gap: 5px;
    overflow-y: auto;
    max-height: 145px;
  }

  .empty-keys {
    flex: 1;
    display: flex;
    flex-direction: column;
    justify-content: center;
    color: #52525b;
    font-size: 11.5px;
    gap: 3px;
  }

  .empty-keys small {
    color: #3f3f46;
    font-size: 10.5px;
  }

  .key-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 6px 8px;
    border-radius: 8px;
    cursor: pointer;
    border: 1px solid transparent;
    transition: all 0.15s ease;
  }

  .key-row:hover {
    background: rgba(255, 255, 255, 0.03);
  }

  .key-row.selected {
    background: #232524;
    border-color: rgba(163, 230, 53, 0.14);
  }

  .key-row-left {
    display: flex;
    align-items: center;
    gap: 7px;
    min-width: 0;
    /* o nome da chave vence o espaço; quem encurta é a etiqueta do provedor */
    flex-shrink: 0;
    max-width: 55%;
  }

  .check-lime {
    color: #84cc16;
    font-size: 11px;
    font-weight: 700;
  }

  .prov-badge {
    width: 7px;
    height: 7px;
    border-radius: 2px;
    flex-shrink: 0;
  }

  .prov-badge.openrouter {
    background: #818cf8;
  }
  .prov-badge.gemini {
    background: #38bdf8;
  }
  .prov-badge.anthropic {
    background: #fb923c;
  }

  .key-alias {
    font-size: 12px;
    color: #d4d4d8;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .key-row.selected .key-alias {
    color: #ffffff;
    font-weight: 500;
  }

  .key-row-right {
    display: flex;
    align-items: center;
    gap: 5px;
    min-width: 0;
  }

  .team-pill {
    background: #84cc16;
    color: #090d04;
    font-size: 9px;
    font-weight: 800;
    padding: 2px 5px;
    border-radius: 4px;
    letter-spacing: 0.03em;
  }

  .linked-tag {
    font-size: 10px;
    color: #60a5fa;
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .del-micro {
    background: none;
    border: none;
    color: #52525b;
    font-size: 13px;
    padding: 0 2px;
    cursor: pointer;
    opacity: 0;
    transition: opacity 0.15s;
  }

  .key-row:hover .del-micro {
    opacity: 1;
  }

  .del-micro:hover {
    color: #f87171;
  }

  .del-ask {
    font-size: 11px;
    color: #f87171;
    max-width: 120px;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .del-confirm,
  .del-cancel {
    background: none;
    border: 1px solid #3f3f46;
    border-radius: 6px;
    color: #d4d4d8;
    font-size: 11px;
    padding: 1px 6px;
    cursor: pointer;
  }

  .del-confirm {
    border-color: #7f1d1d;
    color: #f87171;
  }

  .del-confirm:hover {
    background: rgba(248, 113, 113, 0.12);
  }

  .del-cancel:hover {
    background: rgba(255, 255, 255, 0.06);
  }

  .col-footer-meta {
    margin-top: 8px;
    padding-top: 6px;
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 7px;
    font-size: 11px;
    color: #71717a;
  }

  /* o aviso da chave ganha linha própria em vez de virar coluna estreita */
  .col-footer-meta .aviso-chave {
    flex-basis: 100%;
  }

  .meta-square {
    width: 11px;
    height: 11px;
    border: 1px solid #3f3f46;
    border-radius: 3px;
  }

  .meta-text {
    font-family: "SF Mono", Consolas, monospace;
    font-size: 10.5px;
  }

  .usage-refused {
    font-size: 10px;
    color: #f87171;
  }

  .aviso-chave {
    color: #fbbf24;
  }

  /* COLUNA DIREITA: AÇÕES DE ACESSO RÁPIDO */
  .access-list {
    display: flex;
    flex-direction: column;
    gap: 5px;
  }

  .access-row {
    width: 100%;
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 6px 8px;
    border-radius: 8px;
    background: transparent;
    border: 1px solid transparent;
    color: #a1a1aa;
    font-size: 11.5px;
    cursor: pointer;
    text-align: left;
    transition: all 0.15s ease;
  }

  .access-row:hover:not(:disabled) {
    background: #222226;
    color: #f4f4f5;
  }

  .access-row.active-row {
    background: #232524;
    border-color: rgba(132, 204, 22, 0.2);
    color: #ffffff;
  }

  .access-row:disabled {
    opacity: 0.4;
    cursor: not-allowed;
  }

  .avatar-badge {
    width: 20px;
    height: 20px;
    border-radius: 6px;
    display: flex;
    align-items: center;
    justify-content: center;
    font-size: 10px;
    font-weight: 700;
    flex-shrink: 0;
  }

  .avatar-badge.purple {
    background: rgba(168, 85, 247, 0.18);
    color: #c084fc;
  }
  .avatar-badge.blue {
    background: rgba(56, 189, 248, 0.16);
    color: #38bdf8;
  }
  .avatar-badge.amber {
    background: rgba(251, 146, 60, 0.16);
    color: #fb923c;
  }
  .avatar-badge.dark {
    background: rgba(255, 255, 255, 0.07);
    color: #d4d4d8;
  }

  .access-label {
    flex: 1;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .access-check {
    font-size: 10px;
    color: #84cc16;
    font-weight: 600;
  }

  /* FAIXA DE 3 PILLS DE CONFIGURAÇÃO (SCHEDULE / ACTIVE / PIN) */
  .Quick-pills-row {
    display: grid;
    grid-template-columns: repeat(3, 1fr);
    gap: 8px;
    margin: 10px 0;
  }

  .config-pill {
    background: #161618;
    border: 1px solid rgba(255, 255, 255, 0.06);
    border-radius: 10px;
    padding: 8px 10px;
    display: flex;
    align-items: center;
    gap: 5px;
    color: #a1a1aa;
    font-size: 11px;
    cursor: pointer;
    transition: all 0.15s ease;
    white-space: nowrap;
    overflow: hidden;
  }

  .config-pill:hover {
    border-color: rgba(255, 255, 255, 0.13);
    color: #f4f4f5;
    background: #1b1b1f;
  }

  .config-pill small {
    color: #52525b;
    font-size: 10.5px;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .provider-picker {
    position: relative;
    min-width: 0;
  }

  .provider-trigger {
    width: 100%;
  }

  .provider-menu {
    position: absolute;
    left: 0;
    bottom: calc(100% + 6px);
    z-index: 20;
    min-width: 170px;
    padding: 6px;
    background: #202024;
    border: 1px solid rgba(255, 255, 255, 0.08);
    border-radius: 10px;
    box-shadow: 0 10px 28px rgba(0, 0, 0, 0.55);
  }

  .provider-group + .provider-group {
    margin-top: 4px;
    padding-top: 4px;
    border-top: 1px solid rgba(255, 255, 255, 0.05);
  }

  .provider-group-title {
    padding: 4px 8px 2px;
    font-size: 9px;
    font-weight: 600;
    letter-spacing: 0.08em;
    text-transform: uppercase;
    color: #52525b;
  }

  .provider-option {
    width: 100%;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 6px 8px;
    background: none;
    border: none;
    border-radius: 6px;
    color: #a1a1aa;
    font-size: 11.5px;
    text-align: left;
    cursor: pointer;
    transition: background 0.12s, color 0.12s;
  }

  .provider-option:hover,
  .provider-option:focus-visible {
    background: #27272a;
    color: #f4f4f5;
    outline: none;
  }

  .provider-option[aria-selected="true"] {
    color: #f4f4f5;
  }

  .provider-check {
    color: #84cc16;
    font-size: 11px;
    font-weight: 700;
  }

  .pill-arrow {
    margin-left: auto;
    color: #52525b;
  }

  /* RODAPÉ INTEGRADO (TOOLBAR + DOCK PLAN WISE) */
  .bottom-dock-container {
    background: #18181b;
    border: 1px solid rgba(255, 255, 255, 0.06);
    border-radius: 16px;
    overflow: hidden;
  }

  .dock-toolbar {
    padding: 8px 14px;
    background: #202024;
    border-bottom: 1px solid rgba(255, 255, 255, 0.04);
    display: flex;
    align-items: center;
    gap: 10px;
    font-size: 11px;
    color: #71717a;
  }

  .tool-item {
    background: none;
    border: none;
    color: #71717a;
    font-size: 11px;
    padding: 0;
    cursor: pointer;
    display: flex;
    align-items: center;
    gap: 4px;
    transition: color 0.15s;
  }

  .tool-item:hover {
    color: #e4e4e7;
  }

  .tool-sep {
    color: #3f3f46;
  }

  .notice-inline {
    margin-left: auto;
    color: #a3e635;
    font-size: 10.5px;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
    max-width: 210px;
  }

  .dock-input-bar {
    padding: 10px 14px;
    background: #121214;
    display: flex;
    align-items: center;
    gap: 8px;
  }

  .lime-orb {
    width: 22px;
    height: 22px;
    border-radius: 50%;
    flex-shrink: 0;
    background: radial-gradient(
      circle at 32% 30%,
      #d9f99d 0%,
      #84cc16 48%,
      #15803d 85%,
      #052e16 100%
    );
    box-shadow: 0 0 14px rgba(132, 204, 22, 0.45);
  }

  .cmd-prefix {
    font-size: 12.5px;
    color: #52525b;
    font-weight: 500;
  }

  .cmd-pipe {
    color: #3f3f46;
    font-size: 13px;
  }

  .input-alias {
    width: 110px;
    background: transparent;
    border: none;
    color: #f4f4f5;
    font-size: 12.5px;
    outline: none;
  }

  .input-secret {
    flex: 1;
    min-width: 0;
    background: transparent;
    border: none;
    border-left: 1px solid #27272a;
    padding-left: 8px;
    color: #f4f4f5;
    font-size: 12.5px;
    outline: none;
  }

  .dock-url-row {
    padding: 8px 14px 4px 44px;
    background: #121214;
    border-top: 1px solid rgba(255, 255, 255, 0.04);
    display: flex;
    align-items: center;
    gap: 8px;
  }

  /* a linha de cabeçalho/prefixo cola na da URL base: a janela tem altura fixa */
  .dock-url-row + .dock-url-row {
    border-top: none;
    padding-top: 0;
    padding-bottom: 10px;
  }

  .dock-url-label {
    flex: 0 0 auto;
    font-size: 11px;
    color: #52525b;
  }

  .input-alias::placeholder,
  .input-secret::placeholder {
    color: #52525b;
  }

  .dock-send-btn {
    background: none;
    border: none;
    color: #71717a;
    cursor: pointer;
    padding: 4px;
    display: flex;
    align-items: center;
    justify-content: center;
    transition: color 0.15s, transform 0.15s;
  }

  .dock-send-btn:hover:not(:disabled) {
    color: #a3e635;
    transform: translateX(1px);
  }

  .dock-send-btn:disabled {
    opacity: 0.3;
    cursor: not-allowed;
  }

  /* ═════════════════════════════════════════════════════════════════ */
  /* TELA DE BLOQUEIO 6 DÍGITOS (REFERÊNCIA 3 - CADEADO METÁLICO)     */
  /* ═════════════════════════════════════════════════════════════════ */

  .lock-screen {
    flex: 1;
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    padding: 0 28px 24px 28px;
    outline: none;
    background:
      repeating-linear-gradient(
        0deg,
        rgba(255, 255, 255, 0.012) 0px,
        rgba(255, 255, 255, 0.012) 1px,
        transparent 1px,
        transparent 3px
      ),
      radial-gradient(circle at 65% 32%, rgba(30, 58, 138, 0.22) 0%, transparent 55%),
      #080b12;
  }

  .padlock-stage {
    position: relative;
    width: 140px;
    height: 170px;
    display: flex;
    justify-content: center;
    margin-bottom: 10px;
  }

  .ambient-blue-glow {
    position: absolute;
    width: 160px;
    height: 160px;
    background: radial-gradient(circle, rgba(59, 130, 246, 0.18) 0%, transparent 70%);
    top: 10px;
  }

  .padlock-3d {
    position: relative;
    display: flex;
    flex-direction: column;
    align-items: center;
    z-index: 2;
  }

  .padlock-shackle {
    width: 62px;
    height: 68px;
    border: 13px solid #1e2433;
    border-bottom: none;
    border-radius: 40px 40px 0 0;
    box-shadow:
      inset 0 2px 3px rgba(255, 255, 255, 0.28),
      inset 3px 0 4px rgba(147, 197, 253, 0.18),
      0 6px 16px rgba(0, 0, 0, 0.8);
  }

  .padlock-body {
    width: 112px;
    height: 92px;
    border-radius: 8px;
    background: linear-gradient(135deg, #252b3b 0%, #10141f 55%, #07090f 100%);
    border-top: 1px solid rgba(255, 255, 255, 0.15);
    display: flex;
    align-items: center;
    justify-content: center;
    box-shadow: 0 14px 30px rgba(0, 0, 0, 0.9);
  }

  .padlock-emblem {
    opacity: 0.7;
  }

  .padlock-fade {
    position: absolute;
    bottom: -4px;
    left: -10px;
    right: -10px;
    height: 44px;
    background: linear-gradient(180deg, transparent 0%, #080b12 92%);
  }

  .lock-title {
    margin: 0 0 6px 0;
    font-size: 20px;
    font-weight: 700;
    color: #ffffff;
    letter-spacing: -0.02em;
  }

  .lock-subtitle {
    margin: 0 0 22px 0;
    font-size: 11.5px;
    color: #64748b;
    text-align: center;
    line-height: 1.45;
    max-width: 260px;
  }

  .otp-row {
    display: flex;
    gap: 8px;
    margin-bottom: 20px;
  }

  .otp-slot {
    width: 44px;
    height: 50px;
    border-radius: 11px;
    background: rgba(15, 23, 42, 0.75);
    border: 1px solid rgba(255, 255, 255, 0.07);
    display: flex;
    align-items: center;
    justify-content: center;
    position: relative;
    cursor: pointer;
    box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.05);
    transition: all 0.15s ease;
  }

  .otp-slot.active {
    border-color: rgba(147, 197, 253, 0.75);
    box-shadow:
      0 0 14px rgba(59, 130, 246, 0.25),
      inset 0 0 8px rgba(59, 130, 246, 0.15);
  }

  .otp-char {
    font-size: 16px;
    font-weight: 700;
    color: #f8fafc;
  }

  .otp-caret {
    width: 1.5px;
    height: 18px;
    background: #3b82f6;
    margin-left: 1px;
    animation: caret-blink 1s step-end infinite;
  }

  @keyframes caret-blink {
    50% {
      opacity: 0;
    }
  }

  .lock-helper {
    font-size: 11px;
    color: #94a3b8;
    margin: 0;
  }

  .lock-error {
    font-size: 11.5px;
    color: #f87171;
    margin: 0;
  }

  .inline-link {
    background: none;
    border: none;
    color: #60a5fa;
    font-size: 11px;
    cursor: pointer;
    padding: 0;
    text-decoration: underline;
  }

  /* ═════════════════════════════════════════════════════════════════ */
  /* CARD DE TOKEN VIRTUAL (REFERÊNCIA 1 - DAYBRIDGE)                 */
  /* ═════════════════════════════════════════════════════════════════ */

  .daybridge-stage {
    flex: 1;
    display: flex;
    align-items: center;
    justify-content: center;
    position: relative;
    padding: 20px;
  }

  .purple-orbit-lines {
    position: absolute;
    width: 420px;
    height: 420px;
    border-radius: 50%;
    border: 1.5px solid rgba(139, 92, 246, 0.28);
    box-shadow: inset 0 0 40px rgba(139, 92, 246, 0.08);
    pointer-events: none;
  }

  .daybridge-outer {
    width: 340px;
    background: #17161d;
    border: 1px solid rgba(255, 255, 255, 0.07);
    border-radius: 24px;
    padding: 14px;
    z-index: 2;
    box-shadow: 0 24px 60px rgba(0, 0, 0, 0.85);
  }

  .daybridge-inner {
    background: radial-gradient(
      circle at 50% 35%,
      rgba(139, 92, 246, 0.18) 0%,
      rgba(30, 27, 46, 0.65) 55%,
      #1b1924 100%
    );
    border: 1px solid rgba(255, 255, 255, 0.08);
    border-radius: 18px;
    padding: 20px 18px;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
    min-height: 260px;
    text-align: center;
  }

  .db-top-meta {
    display: flex;
    justify-content: space-between;
    font-family: "SF Mono", Consolas, monospace;
    font-size: 10px;
    color: #e4e4e7;
    letter-spacing: 0.05em;
  }

  .db-top-meta small {
    color: #71717a;
    margin-right: 3px;
  }

  .db-center-block {
    margin: 28px 0;
  }

  .db-sparkle-icon {
    color: #c084fc;
    font-size: 14px;
    margin-bottom: 6px;
  }

  .db-invite-label {
    font-family: "SF Mono", Consolas, monospace;
    font-size: 10.5px;
    letter-spacing: 0.12em;
    color: #a855f7;
    margin-bottom: 10px;
  }

  .db-invite-code {
    font-family: "SF Mono", Consolas, monospace;
    font-size: 22px;
    font-weight: 600;
    letter-spacing: 0.08em;
    color: #ffffff;
  }

  .db-bottom-meta {
    font-family: "SF Mono", Consolas, monospace;
    font-size: 10.5px;
    color: #71717a;
    letter-spacing: 0.06em;
  }

  .db-bottom-meta strong {
    color: #f4f4f5;
    margin-left: 4px;
  }

  .daybridge-footer {
    display: flex;
    justify-content: space-between;
    align-items: center;
    padding: 14px 8px 4px 8px;
  }

  .db-copy-action {
    background: rgba(168, 85, 247, 0.16);
    border: 1px solid rgba(168, 85, 247, 0.35);
    color: #e9d5ff;
    font-size: 11.5px;
    font-weight: 500;
    padding: 6px 12px;
    border-radius: 8px;
    cursor: pointer;
  }

  .db-back-btn {
    background: none;
    border: none;
    color: #71717a;
    font-size: 11.5px;
    cursor: pointer;
  }

  .db-back-btn:hover {
    color: #d4d4d8;
  }

  .db-copy-action:disabled {
    opacity: 0.4;
    cursor: not-allowed;
  }

  /* ═════════════════════════════════════════════════════════════════ */
  /* IMPORTAÇÃO DE .ENV                                               */
  /* ═════════════════════════════════════════════════════════════════ */

  .import-stage {
    flex: 1;
    display: flex;
    flex-direction: column;
    gap: 10px;
    padding: 6px 22px 18px 22px;
    overflow-y: auto;
  }

  .import-title {
    margin: 0;
    font-size: 18px;
    font-weight: 600;
    color: #fafafa;
    letter-spacing: -0.02em;
  }

  .import-note {
    margin: 0;
    font-size: 11.5px;
    color: #71717a;
    line-height: 1.45;
  }

  /* Mascarado como o campo da chave no cadastro manual: o .env não aparece em claro na tela */
  .env-drop {
    min-height: 120px;
    resize: none;
    background: #17171a;
    border: 1px dashed rgba(255, 255, 255, 0.14);
    border-radius: 12px;
    padding: 10px 12px;
    color: #f4f4f5;
    font-family: "SF Mono", Consolas, monospace;
    font-size: 11.5px;
    outline: none;
    -webkit-text-security: disc;
  }

  .env-drop:focus {
    border-color: rgba(163, 230, 53, 0.35);
  }

  .env-drop::placeholder {
    color: #52525b;
  }

  .import-list {
    display: flex;
    flex-direction: column;
    gap: 4px;
    background: #17171a;
    border: 1px solid rgba(255, 255, 255, 0.06);
    border-radius: 12px;
    padding: 8px;
  }

  .import-row {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 5px 6px;
    border-radius: 8px;
    cursor: pointer;
  }

  .import-row:hover {
    background: rgba(255, 255, 255, 0.03);
  }

  .import-vars {
    flex: 1;
    min-width: 0;
    color: #52525b;
    font-size: 10.5px;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .import-ok {
    margin: 0;
    font-size: 12px;
    color: #a3e635;
    line-height: 1.45;
  }

  .import-checklist {
    margin: 0;
    padding: 0;
    list-style: none;
    display: flex;
    flex-direction: column;
    gap: 8px;
    font-size: 11.5px;
    color: #d4d4d8;
    line-height: 1.45;
  }

  .import-checklist label {
    display: flex;
    align-items: flex-start;
    gap: 8px;
    cursor: pointer;
  }

  .import-row input,
  .import-checklist input {
    margin: 0;
    accent-color: #84cc16;
    flex-shrink: 0;
  }

  .import-checklist input {
    margin-top: 2px;
  }

  .import-actions {
    display: flex;
    justify-content: flex-end;
    align-items: center;
    gap: 12px;
    margin-top: auto;
  }


  .tool-item.active-tool {
    color: #e4e4e7;
    font-weight: 500;
  }

  /* Backup do cofre (#26): texto em #a1a1aa para contraste AA, foco visível em tudo */
  .backup-stage .import-note {
    color: #a1a1aa;
  }
  .backup-label {
    display: block;
    margin-top: 12px;
    color: #d4d4d8;
    font-size: 13px;
  }
  .backup-input {
    width: 100%;
    box-sizing: border-box;
    margin-top: 6px;
    padding: 10px 12px;
    border-radius: 8px;
    border: 1px solid #3f3f46;
    background: #18181b;
    color: #fafafa;
    font: inherit;
  }
  .backup-progress:empty {
    margin: 0;
  }
  .backup-strength {
    margin: 8px 0 0;
    color: #d4d4d8;
    font-size: 13px;
  }
  .backup-modes {
    margin: 14px 0 0;
    padding: 0;
    border: 0;
    color: #d4d4d8;
  }
  .backup-modes legend {
    margin-bottom: 6px;
    font-size: 13px;
  }
  .backup-radio {
    display: flex;
    gap: 8px;
    align-items: flex-start;
    margin-bottom: 6px;
    font-size: 13px;
  }
  .backup-stage button:focus-visible,
  .backup-stage input:focus-visible {
    outline: 2px solid #a3e635;
    outline-offset: 2px;
  }
  .backup-stage [tabindex="-1"]:focus {
    outline: none;
  }
</style>