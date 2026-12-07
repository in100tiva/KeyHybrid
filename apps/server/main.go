package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"ganigeorgiev.com/pocketbase/pocketbase"
	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	"ganigeorgiev.com/pocketbase/pocketbase/cmd"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/hook"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/router"
)

var (
	jobIdRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

	// version é injetada no build de release (-ldflags "-X main.version=...")
	// e serve para suporte: `./keyhybrid-server --version`.
	version = "dev"
)

type KeyCreateRequest struct {
	Alias        string            `json:"alias"`
	Provider     string            `json:"provider"`
	SecretKey    string            `json:"secret_key"`
	BaseURL      string            `json:"base_url"`
	DefaultModel string            `json:"default_model"`
	Kind         string            `json:"kind"`
	AuthHeader   string            `json:"auth_header"`
	AuthPrefix   string            `json:"auth_prefix"`
	Namespace    string            `json:"namespace"`
	Tags         []string          `json:"tags"`
	ExtraHeaders map[string]string `json:"extra_headers"`
}

type KeySafeView struct {
	Id           string            `json:"id"`
	Alias        string            `json:"alias"`
	Provider     string            `json:"provider"`
	MaskedKey    string            `json:"masked_key"`
	VirtualToken string            `json:"virtual_token"`
	DefaultModel string            `json:"default_model"`
	Active       bool              `json:"active"`
	Kind         string            `json:"kind"`
	BaseURL      string            `json:"base_url"`
	AuthHeader   string            `json:"auth_header"`
	Namespace    string            `json:"namespace"`
	Tags         []string          `json:"tags,omitempty"`
	Version      int               `json:"version"`
	UpdatedAt    string            `json:"updated_at,omitempty"`
	ExtraHeaders map[string]string `json:"extra_headers,omitempty"`
	// Só com token autorizado e depois do primeiro uso desde que o gateway subiu (#55)
	LastUsedAt string `json:"last_used_at,omitempty"`
	LastStatus int    `json:"last_status,omitempty"`
	// Dias desde o último uso persistido ou a última gravação da chave, o que for mais recente (#87)
	DiasSemUso *int `json:"dias_sem_uso,omitempty"`
	// Validade e escopo DO PROVEDOR (#87): só informativos, o gateway não recusa por eles.
	// Não são os scopes/expires_at dos tokens kh_st_.
	ExpiraEm       string `json:"expira_em"`
	EscopoProvedor string `json:"escopo_provedor,omitempty"`
	Aviso          string `json:"aviso,omitempty"`
}

// O que a listagem mostra sem token: provider, base_url e auth_header dariam
// a qualquer processo local o mapa de como usar cada chave.
type KeyPublicView struct {
	Id        string `json:"id"`
	Alias     string `json:"alias"`
	Kind      string `json:"kind"`
	Namespace string `json:"namespace,omitempty"`
}

func recordKind(rec *core.Record) string {
	k := strings.ToLower(strings.TrimSpace(rec.GetString("kind")))
	switch k {
	case "service", "secret":
		return k
	default:
		return "ai"
	}
}

func isServiceKey(rec *core.Record) bool {
	return recordKind(rec) == "service"
}

func isSecretKey(rec *core.Record) bool {
	return recordKind(rec) == "secret"
}

func isAIKey(rec *core.Record) bool {
	return recordKind(rec) == "ai"
}

func recordVersion(rec *core.Record) int {
	v := int(rec.GetFloat("version"))
	if v <= 0 {
		return 1
	}
	return v
}

func getRecordStringMap(rec *core.Record, field string) map[string]string {
	raw := strings.TrimSpace(rec.GetString(field))
	if raw == "" || raw == "null" || raw == "{}" {
		return nil
	}
	var out map[string]string
	if err := json.Unmarshal([]byte(raw), &out); err != nil || len(out) == 0 {
		return nil
	}
	return out
}

// Erro de controle: a rota /v1 já respondeu (401/404) e o chamador só precisa parar.
var errV1Respondido = errors.New("resposta /v1 já enviada")

// Só chave de IA: usada por /v1 e auto-ativação
func onlyAI(recs []*core.Record) []*core.Record {
	var out []*core.Record
	for _, r := range recs {
		if isAIKey(r) {
			out = append(out, r)
		}
	}
	return out
}

func listView(rec *core.Record, authorized bool) any {
	if !authorized {
		return KeyPublicView{
			Id:        rec.Id,
			Alias:     rec.GetString("alias"),
			Kind:      recordKind(rec),
			Namespace: rec.GetString("namespace"),
		}
	}
	return keyView(rec)
}

func keyView(rec *core.Record) KeySafeView {
	masked := "••••••••"
	if rec.GetString("secret_key") != "" {
		// segredo que não decifra fica só com a máscara; quem usa o segredo responde 500
		if plain, err := decryptRecordSecret(rec); err == nil {
			masked = maskSecret(plain)
		}
	}
	kind := recordKind(rec)
	updatedAt := rec.GetString("updated_at")
	if updatedAt == "" {
		updatedAt = rec.GetString("updated")
	}
	v := KeySafeView{
		Id:         rec.Id,
		Alias:      rec.GetString("alias"),
		Provider:   rec.GetString("provider"),
		MaskedKey:  masked,
		Active:     rec.GetBool("active"),
		Kind:       kind,
		AuthHeader: rec.GetString("auth_header"),
		Namespace:  rec.GetString("namespace"),
		Tags:       getRecordStringSlice(rec, "tags"),
		Version:    recordVersion(rec),
		UpdatedAt:  updatedAt,
	}
	if u, ok := lastUsage(v.Alias); ok {
		v.LastUsedAt, v.LastStatus = u.at.Format(time.RFC3339), u.status
	}
	agora := time.Now()
	if d, ok := diasSemUso(rec, agora); ok {
		v.DiasSemUso = &d
	}
	v.ExpiraEm = rec.GetString("expira_em")
	v.EscopoProvedor = rec.GetString("escopo_provedor")
	v.Aviso = avisoDaChave(v.ExpiraEm, v.DiasSemUso, agora)
	if kind == "service" {
		v.BaseURL = rec.GetString("base_url")
		if eh := getRecordStringMap(rec, "extra_headers"); len(eh) > 0 {
			maskedHeaders := make(map[string]string, len(eh))
			for hk, hv := range eh {
				if strings.Contains(hv, "{{secret}}") {
					maskedHeaders[hk] = hv
				} else {
					maskedHeaders[hk] = maskSecret(hv)
				}
			}
			v.ExtraHeaders = maskedHeaders
		}
		return v
	}
	if kind == "secret" {
		return v
	}
	v.VirtualToken = "kh-" + strings.ToLower(v.Alias)
	v.DefaultModel = rec.GetString("default_model")
	return v
}

func maskSecret(secret string) string {
	s := strings.TrimSpace(secret)
	if len(s) <= 8 {
		return "••••••••"
	}
	if len(s) <= 12 {
		return "••••••••"
	}
	return "••••••••" + s[len(s)-4:]
}

// Chave mestra local de 256 bits (AES-256-GCM em repouso no SQLite), lida uma vez e mantida em memória
var (
	chaveMestraMu sync.RWMutex
	chaveMestra   []byte
)

// carregarChaveMestra roda no boot (e ao abrir o cofre pela CLI), já com o dataDir real.
// Sem a chave e com <dataDir>/data.db no disco, recusa: chave nova deixaria o cofre inteiro ilegível.
func carregarChaveMestra(dataDir string) error {
	dir := filepath.Join(homeDir(), ".keyhybrid")
	if !chaveNoDisco(dir) && existeOuIncerto(filepath.Join(dataDir, "data.db")) {
		// o vault-apply também cai aqui: restaurar o .khvault exige tirar o cofre ilegível do caminho
		return fmt.Errorf("chave mestra ausente em %s; o cofre existente em %s não pode ser decifrado; restaure o arquivo .master.key.wrapped nessa pasta, ou mova a pasta %s para outro lugar e restaure o backup .khvault pelo app", dir, dataDir, dataDir)
	}
	_ = os.MkdirAll(dir, 0700)
	_ = os.Chmod(dir, 0700)
	k, err := loadOrCreateMasterKey(dir)
	if err != nil {
		return err
	}
	chaveMestraMu.Lock()
	chaveMestra = k
	chaveMestraMu.Unlock()
	return nil
}

// Na dúvida (erro que não é "não existe"), conta como existente: melhor recusar que criar chave nova
func existeOuIncerto(path string) bool {
	_, err := os.Stat(path)
	return !errors.Is(err, fs.ErrNotExist)
}

func chaveNoDisco(dir string) bool {
	return existeOuIncerto(filepath.Join(dir, ".master.key.wrapped")) || existeOuIncerto(filepath.Join(dir, ".master.key"))
}

func chaveMestraAtual() ([]byte, error) {
	chaveMestraMu.RLock()
	defer chaveMestraMu.RUnlock()
	if chaveMestra == nil {
		return nil, errors.New("chave mestra não carregada")
	}
	return chaveMestra, nil
}

// Só gera chave nova se o arquivo NÃO existe: trocar uma chave ilegível
// deixaria todos os segredos já cifrados irrecuperáveis.
// No Windows a chave é selada por DPAPI; no Linux fica no chaveiro do sistema
// (Secret Service) ou KEK headless (#40).
func loadOrCreateMasterKey(pathOrDir string) ([]byte, error) {
	dir := pathOrDir
	if fi, err := os.Stat(pathOrDir); err == nil && !fi.IsDir() {
		dir = filepath.Dir(pathOrDir)
	} else if strings.HasSuffix(pathOrDir, ".key") || strings.HasSuffix(pathOrDir, ".wrapped") {
		dir = filepath.Dir(pathOrDir)
	}

	wrappedPath := filepath.Join(dir, ".master.key.wrapped")
	legacyPath := filepath.Join(dir, ".master.key")

	// 1. Chave selada pelo SO (no Linux, o marcador do chaveiro ou envelope KEK)
	wrappedData, err := os.ReadFile(wrappedPath)
	if err == nil {
		defer clear(wrappedData)
		if len(wrappedData) == 0 {
			return nil, fmt.Errorf("arquivo da chave mestra vazio em %s; se ainda não existe cofre (data.db), apague esse arquivo e suba de novo; se existe, restaure o backup .khvault pelo app", wrappedPath)
		}
		k, err := abrirChaveSelada(dir, wrappedData)
		if err != nil {
			return nil, fmt.Errorf("falha ao abrir a chave mestra de %s: %w", wrappedPath, err)
		}
		if len(k) != 32 {
			clear(k)
			return nil, fmt.Errorf("chave mestra de %s com tamanho inválido (%d bytes)", wrappedPath, len(k))
		}
		_ = os.Remove(legacyPath)
		return k, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("falha ao ler a chave mestra de %s: %w", wrappedPath, err)
	}

	// 2. Migração: se existir .master.key legada em claro, selar no SO e só então remover o arquivo em claro
	legacyData, err := os.ReadFile(legacyPath)
	if err == nil {
		if len(legacyData) != 32 {
			return nil, fmt.Errorf("chave mestra legada em %s com tamanho inválido (%d bytes)", legacyPath, len(legacyData))
		}
		wrapped, err := selarChave(dir, legacyData)
		if err != nil {
			return nil, fmt.Errorf("falha ao selar a chave mestra legada: %w", err)
		}
		if err := os.WriteFile(wrappedPath, wrapped, 0600); err != nil {
			return nil, fmt.Errorf("falha ao salvar a chave mestra selada: %w", err)
		}
		_ = os.Remove(legacyPath)
		return legacyData, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("falha ao ler a chave mestra legada de %s: %w", legacyPath, err)
	}

	// 3. Chave nova. O arquivo é reservado ANTES de selar: duas instâncias ao mesmo tempo
	// nunca deixam no chaveiro uma chave diferente da que ficou em uso.
	newKey := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, newKey); err != nil {
		return nil, fmt.Errorf("falha ao gerar chave mestra: %w", err)
	}
	f, err := os.OpenFile(wrappedPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if errors.Is(err, fs.ErrExist) {
		return nil, fmt.Errorf("a chave mestra em %s foi criada por outra instância ao mesmo tempo; suba de novo", wrappedPath)
	}
	if err != nil {
		return nil, fmt.Errorf("falha ao gravar chave mestra selada: %w", err)
	}
	wrapped, err := selarChave(dir, newKey)
	if err == nil {
		_, err = f.Write(wrapped)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(wrappedPath) // criado agora por esta instância, com O_EXCL
		return nil, fmt.Errorf("falha ao gravar chave mestra nova em %s: %w", wrappedPath, err)
	}
	return newKey, nil
}

// O cofre mora em ~/.keyhybrid/pb_data, não ao lado do binário: cada launcher
// (app, run_linux.sh, systemd) subia uma cópia diferente e abria um cofre vazio.
// --dir continua valendo por cima.
func dataDir() string { return dataDirCriando(true) }

// criar=false só resolve o caminho: quem só lê o cofre não pode criar um vazio
// (numa instalação antiga, a pasta nova vazia passaria a esconder o cofre de verdade)
func dataDirCriando(criar bool) string {
	home := homeDir()
	dir := filepath.Join(home, ".keyhybrid", "pb_data")
	if _, err := os.Stat(dir); err == nil {
		return dir
	}
	// Instalação antiga: cofre ao lado do binário. Segue usando até ser movido.
	if exe, err := os.Executable(); err == nil {
		legado := filepath.Join(filepath.Dir(exe), "pb_data")
		if _, err := os.Stat(filepath.Join(legado, "data.db")); err == nil {
			log.Println("[KeyHybrid] usando cofre antigo em", legado, "- mova para", dir)
			return legado
		}
	}
	if criar {
		_ = os.MkdirAll(dir, 0700)
	}
	return dir
}

func secretAAD(recordID, alias, namespace string) []byte {
	return []byte(recordID + ":" + alias + ":" + namespace)
}

func encryptSecretAtRestWithAAD(plain, recordID, alias, namespace string) (string, error) {
	plain = strings.TrimSpace(plain)
	if plain == "" || strings.HasPrefix(plain, "enc:v1:") || strings.HasPrefix(plain, "enc:v2:") {
		return plain, nil
	}
	key, err := chaveMestraAtual()
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nonce, nonce, []byte(plain), secretAAD(recordID, alias, namespace))
	return "enc:v2:" + base64.StdEncoding.EncodeToString(sealed), nil
}

func encryptSecretAtRest(plain string) (string, error) {
	plain = strings.TrimSpace(plain)
	if plain == "" || strings.HasPrefix(plain, "enc:v1:") || strings.HasPrefix(plain, "enc:v2:") {
		return plain, nil
	}
	key, err := chaveMestraAtual()
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nonce, nonce, []byte(plain), nil)
	return "enc:v1:" + base64.StdEncoding.EncodeToString(sealed), nil
}

func wipeBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func decryptSecretAtRestWithAADBytes(stored, recordID, alias, namespace string) ([]byte, error) {
	stored = strings.TrimSpace(stored)
	if stored == "" {
		return []byte{}, nil
	}
	var b64 string
	var aad []byte
	switch {
	case strings.HasPrefix(stored, "enc:v2:"):
		b64 = strings.TrimPrefix(stored, "enc:v2:")
		aad = secretAAD(recordID, alias, namespace)
	case strings.HasPrefix(stored, "enc:v1:"):
		b64 = strings.TrimPrefix(stored, "enc:v1:")
		aad = nil
	default:
		// Texto puro só existe antes da migração do boot; em runtime, sem prefixo é erro
		return nil, errors.New("segredo sem o prefixo enc:v1: ou enc:v2:")
	}

	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, err
	}
	key, err := chaveMestraAtual()
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil || len(raw) < gcm.NonceSize() {
		return nil, errors.New("formato de cifra inválido")
	}
	nonce := raw[:gcm.NonceSize()]
	ciphertext := raw[gcm.NonceSize():]
	plain, err := gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, err
	}
	return plain, nil
}

func decryptSecretAtRestBytes(stored string) ([]byte, error) {
	return decryptSecretAtRestWithAADBytes(stored, "", "", "")
}

func decryptSecretAtRest(stored string) (string, error) {
	b, err := decryptSecretAtRestBytes(stored)
	if err != nil {
		return "", err
	}
	defer wipeBytes(b)
	return string(b), nil
}

func decryptRecordSecretBytes(rec *core.Record) ([]byte, error) {
	if rec == nil {
		return nil, errors.New("registro ausente")
	}
	return decryptSecretAtRestWithAADBytes(
		rec.GetString("secret_key"),
		rec.Id,
		rec.GetString("alias"),
		rec.GetString("namespace"),
	)
}

func decryptRecordSecret(rec *core.Record) (string, error) {
	b, err := decryptRecordSecretBytes(rec)
	if err != nil {
		return "", err
	}
	defer wipeBytes(b)
	return string(b), nil
}

// A resposta 500 já foi escrita quando este erro volta: o handler só o devolve
var errSegredoIlegivel = errors.New("segredo não decifra")

// segredoDoRegistro decifra ou responde 500 claro; nunca entrega string vazia para ir ao provedor
func segredoDoRegistro(evt *core.RequestEvent, rec *core.Record) (string, error) {
	s, err := decryptRecordSecret(rec)
	if err == nil {
		marcarUso(evt.App, rec)
		return s, nil
	}
	alias := rec.GetString("alias")
	log.Printf("[KeyHybrid] o segredo do alias %s não decifra: %v\n", alias, err)
	if jerr := evt.JSON(http.StatusInternalServerError, map[string]string{
		"error": "o segredo do alias " + alias + " não decifra (chave mestra trocada?)",
	}); jerr != nil {
		return "", jerr
	}
	return "", errSegredoIlegivel
}

// A API da Anthropic usa o id puro ("claude-…"), sem o prefixo de roteamento da OpenRouter
func anthropicModel(v any) string {
	m, _ := v.(string)
	m = strings.TrimPrefix(strings.TrimSpace(m), "anthropic/")
	if !strings.HasPrefix(m, "claude-") {
		return "claude-haiku-5-5"
	}
	return m
}

func resolveProviderURL(provider string, customURL string) string {
	if customURL != "" {
		if !strings.HasSuffix(customURL, "/chat/completions") {
			return strings.TrimRight(customURL, "/") + "/chat/completions"
		}
		return customURL
	}
	switch strings.ToLower(provider) {
	case "gemini":
		return "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions"
	case "anthropic":
		// camada compatível com OpenAI da própria Anthropic; nunca mandar sk-ant- a terceiros
		return "https://api.anthropic.com/v1/chat/completions"
	default:
		return "https://openrouter.ai/api/v1/chat/completions"
	}
}

// Coleções "vault_keys", "service_tokens" e "audit_events" no bootstrap; o CLI também usa este hook.
func vincularBootstrapVaultKeys(app core.App) {
	app.OnBootstrap().BindFunc(func(e *core.BootstrapEvent) error {
		if err := e.Next(); err != nil {
			return err
		}
		precisaSemear := false

		_, err := app.FindCollectionByNameOrId("vault_keys")
		if err != nil {
			log.Println("[KeyHybrid] Criando coleção 'vault_keys'...")
			collection := core.NewBaseCollection("vault_keys")

			collection.Fields.Add(&core.TextField{
				Name:     "provider",
				Required: true,
			})
			collection.Fields.Add(&core.TextField{
				Name:     "alias",
				Required: true,
			})
			collection.Fields.Add(&core.TextField{
				Name:     "secret_key",
				Required: true,
				Hidden:   true, // Jamais exposto na API padrão
			})
			collection.Fields.Add(&core.TextField{
				Name: "base_url",
			})
			collection.Fields.Add(&core.TextField{
				Name: "default_model",
			})
			collection.Fields.Add(&core.BoolField{
				Name: "active",
			})
			collection.Fields.Add(&core.TextField{
				Name: "kind",
			})
			collection.Fields.Add(&core.TextField{
				Name: "auth_header",
			})
			collection.Fields.Add(&core.TextField{
				Name: "auth_prefix",
			})
			collection.Fields.Add(&core.TextField{
				Name: "namespace",
			})
			collection.Fields.Add(&core.JSONField{
				Name: "tags",
			})
			collection.Fields.Add(&core.NumberField{
				Name:    "version",
				OnlyInt: true,
			})
			collection.Fields.Add(&core.TextField{
				Name: "updated_at",
			})
			collection.Fields.Add(&core.JSONField{
				Name: "extra_headers",
			})
			collection.Fields.Add(&core.TextField{
				Name: "ultimo_uso_em", // RFC3339 UTC, interno: sai na API só como dias_sem_uso
			})
			collection.Fields.Add(&core.TextField{
				Name: "expira_em", // AAAA-MM-DD, informativo: a validade do provedor, o gateway não recusa por ela (#87)
			})
			collection.Fields.Add(&core.TextField{
				Name: "escopo_provedor", // texto livre, informativo; nunca sai com o token sem autorização (#87)
			})

			collection.AddIndex("idx_vault_namespace_alias", true, "LOWER(namespace), LOWER(alias)", "")

			if err := app.Save(collection); err != nil {
				log.Printf("[KeyHybrid] Erro ao criar coleção vault_keys: %v\n", err)
			}
		} else {
			col, err := app.FindCollectionByNameOrId("vault_keys")
			if err == nil {
				changed := false
				if col.Fields.GetByName("masked_key") != nil {
					col.Fields.RemoveByName("masked_key")
					changed = true
				}
				for _, name := range []string{"kind", "auth_header", "auth_prefix", "namespace", "updated_at", "expira_em", "escopo_provedor"} {
					if col.Fields.GetByName(name) == nil {
						col.Fields.Add(&core.TextField{Name: name})
						changed = true
					}
				}
				for _, name := range []string{"tags", "extra_headers"} {
					if col.Fields.GetByName(name) == nil {
						col.Fields.Add(&core.JSONField{Name: name})
						changed = true
					}
				}
				if col.Fields.GetByName("version") == nil {
					col.Fields.Add(&core.NumberField{Name: "version", OnlyInt: true})
					changed = true
				}
				if col.GetIndex("idx_vault_provider_alias") != "" {
					col.RemoveIndex("idx_vault_provider_alias")
					changed = true
				}
				if col.GetIndex("idx_vault_namespace_alias") == "" {
					col.AddIndex("idx_vault_namespace_alias", true, "LOWER(namespace), LOWER(alias)", "")
					changed = true
				}
				if col.Fields.GetByName("ultimo_uso_em") == nil {
					col.Fields.Add(&core.TextField{Name: "ultimo_uso_em"})
					changed = true
					precisaSemear = true
				}
				if changed {
					if err := app.Save(col); err != nil {
						log.Printf("[KeyHybrid] Erro ao atualizar coleção vault_keys: %v\n", err)
						precisaSemear = false
					}
				}
			}
		}

		// Migrar automaticamente quaisquer chaves em texto puro no SQLite para AES-256-GCM (enc:v2:...)
		if recs, err := app.FindAllRecords("vault_keys"); err == nil {
			now := time.Now().UTC().Format(time.RFC3339)
			for _, r := range recs {
				r.IgnoreUnchangedFields(true) // grava só as colunas migradas: não desfaz rotação feita por outro processo
				dirty := false
				if int(r.GetFloat("version")) <= 0 {
					r.Set("version", 1)
					dirty = true
				}
				if r.GetString("updated_at") == "" {
					ts := r.GetString("updated")
					if ts == "" {
						ts = now
					}
					r.Set("updated_at", ts)
					dirty = true
				}
				raw := r.GetString("secret_key")
				if raw != "" && !strings.HasPrefix(raw, "enc:v1:") && !strings.HasPrefix(raw, "enc:v2:") {
					enc, err := encryptSecretAtRestWithAAD(raw, r.Id, r.GetString("alias"), r.GetString("namespace"))
					if err != nil {
						log.Fatalf("[KeyHybrid] erro ao cifrar chave na migração: %v", err)
					}
					r.Set("secret_key", enc)
					dirty = true
				}
				// A contagem de "sem uso" começa no upgrade: o uso anterior não foi registrado
				// simplificação: se o boot cair no meio deste laço, ou se o FindAllRecords falhar logo depois de criar a coluna, as chaves que faltaram não são semeadas no boot seguinte e contam do updated_at; trocar por RunInTransaction (Save da coleção + laço) se aparecer cofre com ultimo_uso_em vazio depois do upgrade
				semear := precisaSemear && r.GetString("ultimo_uso_em") == ""
				if semear {
					r.Set("ultimo_uso_em", now)
				}
				if dirty {
					if err := app.Save(r); err != nil {
						log.Fatalf("[KeyHybrid] erro ao salvar chave na migração: %v", err)
					}
				} else if semear {
					// registro antigo que não passa na validação atual não derruba o boot por causa da telemetria
					if err := app.SaveNoValidate(r); err != nil {
						log.Fatalf("[KeyHybrid] erro ao salvar chave na migração: %v", err)
					}
				}
			}
		} else {
			log.Printf("[KeyHybrid] migração de vault_keys não rodou (semear ultimo_uso_em=%v): %v\n", precisaSemear, err)
		}

		return nil
	})
	vincularBootstrapServiceTokens(app)
	vincularBootstrapAuditEvents(app)
}

// validarChave normaliza e valida o cadastro; o POST e o vault-apply aplicam a mesma regra
func validarChave(req *KeyCreateRequest) (baseURL, authHeader, authPrefix string, err error) {
	req.Alias = strings.TrimSpace(req.Alias)
	req.SecretKey = strings.TrimSpace(req.SecretKey)
	req.Provider = strings.TrimSpace(strings.ToLower(req.Provider))
	req.Kind = strings.TrimSpace(strings.ToLower(req.Kind))
	if req.Kind == "" {
		req.Kind = "ai"
	}
	if req.Kind != "ai" && req.Kind != "service" && req.Kind != "secret" {
		return "", "", "", errors.New("Tipo de chave inválido: use ai, service ou secret")
	}
	if req.Alias == "" || req.SecretKey == "" {
		return "", "", "", errors.New("O nome (alias) e a chave secreta são obrigatórios")
	}
	ns, nsErr := validateNamespace(req.Namespace)
	if nsErr != nil {
		return "", "", "", nsErr
	}
	req.Namespace = ns

	// O dump sai em claro: segredo já cifrado viria de outra chave mestra e nunca decifraria aqui
	if strings.HasPrefix(req.SecretKey, "enc:v1:") || strings.HasPrefix(req.SecretKey, "enc:v2:") {
		return "", "", "", errors.New("a chave secreta já vem cifrada; use o valor em claro")
	}
	if len(req.Tags) > 32 {
		return "", "", "", errors.New("máximo de 32 tags por chave")
	}
	if len(req.Tags) > 0 {
		var cleanTags []string
		for _, t := range req.Tags {
			t = strings.TrimSpace(t)
			if t == "" {
				continue
			}
			if len(t) > 64 {
				return "", "", "", errors.New("tag muito longa (máximo 64 caracteres)")
			}
			if !slices.Contains(cleanTags, t) {
				cleanTags = append(cleanTags, t)
			}
		}
		req.Tags = cleanTags
	}

	if req.Provider == "" {
		switch req.Kind {
		case "service":
			req.Provider = "outro"
		case "secret":
			req.Provider = "secret"
		default:
			req.Provider = "openrouter"
		}
	}
	if req.Kind == "ai" && req.DefaultModel == "" {
		req.DefaultModel = "openrouter/auto"
	}
	if req.Kind != "ai" {
		req.DefaultModel = "" // modelo só existe para IA
	}

	if req.Kind != "service" && len(req.ExtraHeaders) > 0 {
		return "", "", "", errors.New("extra_headers só é permitido em chaves kind=service")
	}

	baseURL = req.BaseURL
	switch req.Kind {
	case "service":
		// só pontos ("." ou "..") viraria segmento de caminho na URL do proxy
		if !aliasRe.MatchString(req.Alias) || strings.Trim(req.Alias, ".") == "" {
			return "", "", "", errors.New("Alias inválido: use letras, números, ponto, traço ou sublinhado (até 64)")
		}
		base, errURL := validateServiceBaseURL(req.BaseURL)
		if errURL != nil {
			return "", "", "", errURL
		}
		baseURL = base
		authHeader = strings.TrimSpace(req.AuthHeader)
		authPrefix = req.AuthPrefix
		if authHeader == "" {
			authHeader, authPrefix = "Authorization", "Bearer "
		} else if !isAllowedAuthHeader(authHeader) {
			return "", "", "", errors.New("Cabeçalho de autenticação proibido ou inválido")
		}
		if !isSafeHeaderValue(authPrefix) {
			return "", "", "", errors.New("Prefixo de autenticação inválido")
		}
		if len(req.ExtraHeaders) > 16 {
			return "", "", "", errors.New("máximo de 16 extra_headers permitidos")
		}
		if len(req.ExtraHeaders) > 0 {
			cleanHeaders := make(map[string]string, len(req.ExtraHeaders))
			for hk, hv := range req.ExtraHeaders {
				hk = strings.TrimSpace(hk)
				if !isAllowedAuthHeader(hk) {
					return "", "", "", fmt.Errorf("extra_headers contém cabeçalho proibido ou inválido: %q", hk)
				}
				if strings.EqualFold(hk, authHeader) {
					return "", "", "", fmt.Errorf("extra_headers não pode colidir com auth_header (%s)", authHeader)
				}
				if !isSafeHeaderValue(hv) {
					return "", "", "", fmt.Errorf("extra_headers %q contém caracteres inválidos", hk)
				}
				cleanHeaders[hk] = hv
			}
			req.ExtraHeaders = cleanHeaders
		}
	case "secret":
		if !aliasRe.MatchString(req.Alias) || strings.Trim(req.Alias, ".") == "" {
			return "", "", "", errors.New("Alias inválido: use letras, números, ponto, traço ou sublinhado (até 64)")
		}
		baseURL = ""
	}
	return baseURL, authHeader, authPrefix, nil
}

// O gateway usa "Authorization: Bearer kh-<alias>" (e o token local), que não é token do
// PocketBase. Desde a v0.42 um middleware global responde 401 a todo Authorization que não
// carrega um registro de auth: sem isto, todo cliente do /v1 e do kh run seria recusado.
func liberarAuthorizationProprio(r *router.Router[*core.RequestEvent]) {
	r.Unbind(apis.DefaultRejectUnknownTokenMiddlewareId)
}

func computeRevealETag(ns string, recs []*core.Record) string {
	sorted := make([]*core.Record, len(recs))
	copy(sorted, recs)
	sort.Slice(sorted, func(i, j int) bool {
		return strings.ToLower(sorted[i].GetString("alias")) < strings.ToLower(sorted[j].GetString("alias"))
	})
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "ns=%s\n", strings.ToLower(ns))
	for _, r := range sorted {
		_, _ = fmt.Fprintf(h, "%s:%s:%d:%s\n",
			r.Id,
			strings.ToLower(r.GetString("alias")),
			recordVersion(r),
			r.GetString("updated_at"),
		)
	}
	sum := hex.EncodeToString(h.Sum(nil))
	return `"` + sum[:32] + `"`
}

func etagMatches(ifNoneMatch, etag string) bool {
	if strings.TrimSpace(ifNoneMatch) == "" {
		return false
	}
	normTarget := strings.TrimPrefix(strings.TrimSpace(etag), "W/")
	for _, part := range strings.Split(ifNoneMatch, ",") {
		cand := strings.TrimSpace(part)
		if cand == "*" {
			return true
		}
		if strings.TrimPrefix(cand, "W/") == normTarget {
			return true
		}
	}
	return false
}

// revealHandler: o /reveal sem .cli.token e no modo direto, como antes do #86.
func revealHandler(app core.App, revealToken string) func(*core.RequestEvent) error {
	return revealHandlerWithConfig(app, "", revealToken, ServerConfig{}, novasAprovacoes())
}

// Segredos em claro só para o kh run / Cais (#44): exige o .reveal.token ou kh_st_* com escopo reveal.
// No modo direto nunca aceita o .cli.token local do proxy; no modo aprovação (#86) ele só abre pedido pendente.
// Modo aprovação: pedido local (.cli.token ou .reveal.token) espera o app decidir; kh_st_ com escopo reveal segue direto.
func revealHandlerWithConfig(app core.App, cliToken, revealToken string, cfg ServerConfig, a *aprovacoes) func(*core.RequestEvent) error {
	return func(evt *core.RequestEvent) error {
		emAprovacao := a.modoAprovacao // uma leitura por pedido: autorizar o .cli.token e abrir o pedido decidem pelo mesmo modo
		if evt.Request.Header.Get("Origin") != "" {
			recordAudit(app, evt, "browser", "", "reveal", "", "", http.StatusForbidden)
			return evt.ForbiddenError("Reveal não aceita requisição de navegador", nil)
		}
		actor, scopedTok, st, errMsg := authorizeRequest(app, evt.Request, cliToken, revealToken, emAprovacao && !cfg.RequireScopedTokens, "reveal")
		if st != 0 {
			recordAudit(app, evt, actor, tokenIDOf(scopedTok), "reveal", "", "", st)
			if st == http.StatusTooManyRequests {
				return evt.Error(http.StatusTooManyRequests, errMsg, nil)
			}
			if st == http.StatusForbidden {
				return evt.ForbiddenError(errMsg, nil)
			}
			return evt.UnauthorizedError("Token de revelação inválido", nil)
		}

		var req struct {
			Aliases   []string          `json:"aliases"`
			Namespace string            `json:"namespace"`
			All       bool              `json:"all"`
			Comando   *comandoDeclarado `json:"comando"`
		}
		if err := json.NewDecoder(io.LimitReader(evt.Request.Body, 64<<10)).Decode(&req); err != nil {
			return evt.BadRequestError("JSON inválido", err)
		}
		ns, err := validateNamespace(req.Namespace)
		if err != nil {
			return evt.BadRequestError(err.Error(), nil)
		}
		if scopedTok != nil && !scopedTok.AllowsNamespace(ns) {
			recordAudit(app, evt, actor, scopedTok.ID, "reveal", ns, "", http.StatusForbidden)
			return evt.ForbiddenError("Token sem permissão para o namespace solicitado", nil)
		}
		var pedido *pedidoRevelacao
		if emAprovacao && scopedTok == nil { // kh_st_ com reveal NÃO passa pela aprovação (decisão 21)
			if req.All || req.Comando == nil {
				return evt.BadRequestError("No modo aprovação o pedido local leva os aliases um a um e o comando (atualize o kh)", nil)
			}
			if pedido, err = novoPedido(actor, ns, req.Aliases, *req.Comando); err != nil {
				if errors.Is(err, errPedidoInvalido) {
					return evt.BadRequestError(err.Error(), nil)
				}
				return evt.InternalServerError("Falha ao abrir o pedido", err)
			}
		}

		allRecords, _ := app.FindAllRecords("vault_keys")

		type resolvedItem struct {
			keyName string
			rec     *core.Record
		}
		var resolved []resolvedItem
		var missing []string

		wantAll := req.All || slices.Contains(req.Aliases, "*") || (req.Aliases == nil && ns != "")
		if wantAll {
			for _, r := range allRecords {
				if !strings.EqualFold(r.GetString("namespace"), ns) {
					continue
				}
				alias := r.GetString("alias")
				if scopedTok != nil && !scopedTok.AllowsAlias(alias) {
					continue
				}
				resolved = append(resolved, resolvedItem{keyName: alias, rec: r})
			}
		} else {
			for _, alias := range req.Aliases {
				if scopedTok != nil && !scopedTok.AllowsAlias(alias) {
					recordAudit(app, evt, actor, scopedTok.ID, "reveal", ns, alias, http.StatusForbidden)
					return evt.ForbiddenError("Token sem permissão para o alias "+alias, nil)
				}
				var rec *core.Record
				for _, r := range allRecords {
					if strings.EqualFold(r.GetString("namespace"), ns) && strings.EqualFold(r.GetString("alias"), alias) {
						rec = r
						break
					}
				}
				if rec == nil {
					missing = append(missing, alias)
					continue
				}
				resolved = append(resolved, resolvedItem{keyName: alias, rec: rec})
			}
		}

		evt.Response.Header().Set("Cache-Control", "no-store")
		if len(missing) > 0 {
			log.Printf("[KeyHybrid] reveal: alias não cadastrado: %s\n", strings.Join(missing, ", "))
			recordAudit(app, evt, actor, tokenIDOf(scopedTok), "reveal", ns, strings.Join(missing, ","), http.StatusNotFound)
			return evt.JSON(http.StatusNotFound, map[string]any{"message": "Alias não cadastrado", "missing": missing})
		}
		if pedido != nil {
			if seguir, err := a.esperarDecisao(evt, pedido); !seguir {
				return err
			}
			// relê depois da espera: a chave pode ter sido apagada ou rotacionada enquanto o dono decidia
			for i, item := range resolved {
				rec, err := app.FindRecordById("vault_keys", item.rec.Id)
				if err != nil {
					recordAudit(app, evt, actor, "", "reveal", ns, item.keyName, http.StatusNotFound)
					return evt.JSON(http.StatusNotFound, map[string]any{"message": "Alias apagado durante a espera", "missing": []string{item.keyName}})
				}
				resolved[i].rec = rec
			}
		}

		recs := make([]*core.Record, 0, len(resolved))
		for _, item := range resolved {
			recs = append(recs, item.rec)
		}
		etag := computeRevealETag(ns, recs)
		evt.Response.Header().Set("ETag", etag)

		if etagMatches(evt.Request.Header.Get("If-None-Match"), etag) {
			// o cliente segue usando o segredo em cache: conta como uso, e o audit diz de quais chaves
			nomes := make([]string, 0, len(resolved))
			for _, item := range resolved {
				marcarUso(app, item.rec)
				nomes = append(nomes, item.keyName)
			}
			recordAudit(app, evt, actor, tokenIDOf(scopedTok), "reveal", ns, strings.Join(nomes, ","), http.StatusNotModified)
			return evt.NoContent(http.StatusNotModified)
		}

		secrets := make(map[string]string, len(resolved))
		versions := make(map[string]int, len(resolved))
		revealedNames := make([]string, 0, len(resolved))
		for _, item := range resolved {
			secret, err := segredoDoRegistro(evt, item.rec)
			if err != nil {
				return err
			}
			secrets[item.keyName] = secret
			versions[item.keyName] = recordVersion(item.rec)
			revealedNames = append(revealedNames, item.keyName)
		}

		recordAudit(app, evt, actor, tokenIDOf(scopedTok), "reveal", ns, strings.Join(revealedNames, ","), http.StatusOK)
		log.Printf("[KeyHybrid] reveal ns=%q: %s\n", ns, strings.Join(revealedNames, ", "))
		return evt.JSON(http.StatusOK, map[string]any{
			"secrets":   secrets,
			"namespace": ns,
			"versions":  versions,
		})
	}
}

func bindUnixSocketListener(sockPath string) (net.Listener, error) {
	if err := os.MkdirAll(filepath.Dir(sockPath), 0750); err != nil {
		return nil, fmt.Errorf("falha ao criar diretório do socket %s: %w", sockPath, err)
	}
	if fi, err := os.Lstat(sockPath); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("caminho %s já existe e não é um Unix socket", sockPath)
		}
		conn, derr := net.DialTimeout("unix", sockPath, 300*time.Millisecond)
		if derr == nil {
			_ = conn.Close()
			return nil, fmt.Errorf("Unix socket %s já está em uso por outra instância", sockPath)
		}
		if rerr := os.Remove(sockPath); rerr != nil {
			return nil, fmt.Errorf("falha ao remover socket órfão %s: %w", sockPath, rerr)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("falha ao inspecionar socket %s: %w", sockPath, err)
	}
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, fmt.Errorf("falha ao escutar no Unix socket %s: %w", sockPath, err)
	}
	if err := os.Chmod(sockPath, 0660); err != nil {
		_ = ln.Close()
		return nil, fmt.Errorf("falha ao definir permissão 0660 em %s: %w", sockPath, err)
	}
	return ln, nil
}

func buildServerTLSConfig(cfg ServerConfig) (*tls.Config, error) {
	if (cfg.TLSCert != "") != (cfg.TLSKey != "") {
		return nil, errors.New("--tls-cert e --tls-key devem ser informados juntos")
	}
	if cfg.TLSClientCA != "" && cfg.TLSCert == "" {
		return nil, errors.New("--tls-client-ca requer --tls-cert e --tls-key")
	}
	if cfg.TLSCert == "" {
		return nil, nil
	}
	cert, err := tls.LoadX509KeyPair(cfg.TLSCert, cfg.TLSKey)
	if err != nil {
		return nil, fmt.Errorf("falha ao carregar certificado TLS: %w", err)
	}
	tlsCfg := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
	}
	if cfg.TLSClientCA != "" {
		caPEM, err := os.ReadFile(cfg.TLSClientCA)
		if err != nil {
			return nil, fmt.Errorf("falha ao ler CA de cliente mTLS %s: %w", cfg.TLSClientCA, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, fmt.Errorf("nenhum certificado PEM válido encontrado em %s", cfg.TLSClientCA)
		}
		tlsCfg.ClientCAs = pool
		tlsCfg.ClientAuth = tls.RequireAndVerifyClientCert
	}
	return tlsCfg, nil
}

// Abre a porta ANTES de rotacionar os tokens locais (#37, #44). O PocketBase só faz o net.Listen
// depois dos handlers de OnServe: sem isto, uma segunda instância que ia falhar no bind
// sobrescrevia o .cli.token da instância que está atendendo e o kh run passava a ser recusado.
func reservarPortaEToken(e *core.ServeEvent) (cliToken, revealToken string, _ error) {
	cli, rev, _, err := reservarPortaETokenWithConfig(e, ServerConfig{}, true, false)
	return cli, rev, err
}

func reservarPortaETokenWithConfig(
	e *core.ServeEvent,
	cfg ServerConfig,
	useTCP bool,
	hasHTTPS bool,
) (cliToken, revealToken string, extraUnixLn net.Listener, _ error) {
	tlsCfg, err := buildServerTLSConfig(cfg)
	if err != nil {
		return "", "", nil, err
	}

	var unixLn net.Listener
	if cfg.UnixSocket != "" {
		unixLn, err = bindUnixSocketListener(cfg.UnixSocket)
		if err != nil {
			return "", "", nil, err
		}
	}

	if useTCP && e.Server != nil && e.Listener == nil && e.Server.Addr != "" {
		ln, err := net.Listen("tcp", e.Server.Addr)
		if err != nil {
			if unixLn != nil {
				_ = unixLn.Close()
			}
			return "", "", nil, fmt.Errorf("porta %s ocupada (outro KeyHybrid já está rodando?); tokens locais mantidos: %w", e.Server.Addr, err)
		}
		if tlsCfg != nil {
			e.Server.TLSConfig = tlsCfg
			if !hasHTTPS {
				// Quando o usuário usa --http=<addr> --tls-cert=..., apis.Serve chama Server.Serve(listener);
				// envolvemos aqui com tls.NewListener para servir TLS/mTLS nesse listener.
				ln = tls.NewListener(ln, tlsCfg)
			}
		}
		e.Listener = ln
		extraUnixLn = unixLn
	} else if unixLn != nil && e.Listener == nil {
		// Apenas --unix-socket (no lugar de --http)
		e.Listener = unixLn
		if e.Server != nil {
			e.Server.Addr = ""
		}
	}

	return loadOrCreateCLIToken(), loadOrCreateRevealToken(), extraUnixLn, nil
}

// As APIs nativas do PocketBase (/api/collections, /api/superusers, /api/files...) e o
// painel /_/ não têm uso no gateway: tudo fora de rotaPermitida responde 404 antes de
// qualquer middleware do PocketBase (auth, logger, CORS).
func bloquearRotasNativas(r *router.Router[*core.RequestEvent]) {
	r.Bind(&hook.Handler[*core.RequestEvent]{
		Id:       "keyhybridBloquearRotasNativas",
		Priority: apis.DefaultWWWRedirectMiddlewarePriority - 1,
		Func: func(e *core.RequestEvent) error {
			if !rotaPermitida(e.Request.URL.Path) {
				return e.NotFoundError("Rota não encontrada", nil)
			}
			return e.Next()
		},
	})
}

func envBool(name string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(name))) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func parseAllowedHostsCSV(raw string) []string {
	var out []string
	for _, item := range strings.Split(raw, ",") {
		item = strings.TrimSpace(item)
		if item != "" {
			out = append(out, item)
		}
	}
	return out
}

func main() {
	desligarCoreDump() // antes de tudo: vale para o servidor e para os filhos do kh run

	// "run" é o kh run: não pode abrir pb_data ao lado do binário
	if len(os.Args) > 1 && os.Args[1] == "run" {
		os.Exit(runCmd(os.Args[2:]))
	}
	// "list" também só fala com o gateway: aliases sem segredo, para o agente descobrir o que existe
	if len(os.Args) > 1 && os.Args[1] == "list" {
		os.Exit(listCmd(os.Args[2:], os.Stdout))
	}
	// "token" gerencia scoped tokens no gateway (create|list|revoke)
	if len(os.Args) > 1 && os.Args[1] == "token" {
		os.Exit(tokenCmd(os.Args[2:], os.Stdout))
	}

	// vault-dump e vault-apply: backup portátil do cofre pela CLI, sem rota HTTP
	if len(os.Args) > 1 && os.Args[1] == "vault-dump" {
		os.Exit(vaultDumpCmd(os.Args[2:]))
	}
	if len(os.Args) > 1 && os.Args[1] == "vault-apply" {
		os.Exit(vaultApplyCmd(os.Args[2:]))
	}

	if len(os.Args) == 2 && (os.Args[1] == "--version" || os.Args[1] == "-v") {
		log.Printf("keyhybrid-server %s", version)
		return
	}

	log.Printf("[KeyHybrid] keyhybrid-server %s", version)

	cfg := configDoAmbiente()
	var allowedHostsCSV string

	// NewWithConfig já lê o --dir: a chave sai depois, com o dataDir real, e uma chave ilegível para o boot
	app := pocketbase.NewWithConfig(pocketbase.Config{DefaultDataDir: dataDir()})
	app.RootCmd.PersistentFlags().StringVar(&cfg.UnixSocket, "unix-socket", cfg.UnixSocket, "Caminho de Unix Domain Socket para escutar (0660)")
	app.RootCmd.PersistentFlags().StringVar(&allowedHostsCSV, "allowed-hosts", strings.Join(cfg.AllowedHosts, ","), "Hosts extras permitidos no header Host (CSV)")
	app.RootCmd.PersistentFlags().BoolVar(&cfg.RequireScopedTokens, "require-scoped-tokens", cfg.RequireScopedTokens, "Ativa modo estrito multi-app exigindo tokens escopados kh_st_*")
	app.RootCmd.PersistentFlags().BoolVar(&cfg.RemoteMinimal, "remote-minimal", cfg.RemoteMinimal, "Pedido de fora (Host não loopback, cabeçalho de encaminhamento ou par TCP fora de loopback) só alcança /proxy, /v1, a listagem e o health; os três primeiros só com kh_st_*")
	app.RootCmd.PersistentFlags().StringVar(&cfg.TLSCert, "tls-cert", cfg.TLSCert, "Caminho do certificado TLS do servidor (PEM)")
	app.RootCmd.PersistentFlags().StringVar(&cfg.TLSKey, "tls-key", cfg.TLSKey, "Caminho da chave privada TLS do servidor (PEM)")
	app.RootCmd.PersistentFlags().StringVar(&cfg.TLSClientCA, "tls-client-ca", cfg.TLSClientCA, "Caminho da CA para autenticar clientes mTLS (PEM)")
	_ = app.RootCmd.ParseFlags(os.Args[1:])
	if allowedHostsCSV != "" {
		cfg.AllowedHosts = parseAllowedHostsCSV(allowedHostsCSV)
	}

	if err := carregarChaveMestra(app.DataDir()); err != nil {
		log.Fatal("[KeyHybrid] ", err)
	}

	// 1. Inicializar coleções no SQLite
	vincularBootstrapVaultKeys(app)
	broker := newSecretBroker()

	app.RootCmd.AddCommand(cmd.NewSuperuserCommand(app))
	serveCmd := cmd.NewServeCommand(app, true)
	app.RootCmd.AddCommand(serveCmd)

	// 2. Rotas do Gateway e Gerenciamento Seguro de Chaves
	app.OnServe().BindFunc(func(e *core.ServeEvent) error {
		if app.RootCmd.PersistentFlags().Changed("allowed-hosts") || allowedHostsCSV != "" {
			cfg.AllowedHosts = parseAllowedHostsCSV(allowedHostsCSV)
		}
		if aviso := avisoDeExposicao(cfg); aviso != "" {
			log.Println("[KeyHybrid] AVISO:", aviso)
		}
		if e.Server != nil {
			e.Server.ReadHeaderTimeout = 5 * time.Second
			e.Server.ReadTimeout = 30 * time.Second
			e.Server.IdleTimeout = 60 * time.Second
		}

		httpChanged := serveCmd.Flags().Changed("http")
		httpsChanged := serveCmd.Flags().Changed("https")
		httpVal, _ := serveCmd.Flags().GetString("http")
		httpsVal, _ := serveCmd.Flags().GetString("https")

		useTCP := true
		if cfg.UnixSocket != "" && !httpChanged && !httpsChanged {
			useTCP = false
		}
		if httpChanged && (httpVal == "" || httpVal == "none" || httpVal == "off") && !httpsChanged {
			useTCP = false
		}

		cliToken, revealToken, extraUnixLn, err := reservarPortaETokenWithConfig(e, cfg, useTCP, httpsVal != "")
		if err != nil {
			return err
		}

		if cfg.UnixSocket != "" {
			sockPath := cfg.UnixSocket
			e.StartBannerFunc = func(baseURL string) {
				if useTCP {
					log.Printf("[KeyHybrid] escutando em %s e unix://%s", baseURL, sockPath)
				} else {
					log.Printf("[KeyHybrid] escutando em unix://%s", sockPath)
				}
			}
			app.OnTerminate().BindFunc(func(te *core.TerminateEvent) error {
				_ = os.Remove(sockPath)
				return te.Next()
			})
		}

		liberarAuthorizationProprio(e.Router)
		bloquearRotasNativas(e.Router)

		// Configurar CORS estrito do PocketBase (anti CSRF / Origin evil)
		apis.DefaultCORSConfig.AllowOrigins = []string{
			"tauri://localhost",
			"http://tauri.localhost",
			"https://tauri.localhost",
			"http://localhost:1420",
			"http://127.0.0.1:1420",
		}
		apis.DefaultCORSConfig.AllowOriginFunc = func(origin string) (bool, error) {
			return originAllowedWithConfig(origin, "127.0.0.1:8090", cfg), nil
		}

		registrarRotasDoGateway(e.Router, app, cliToken, revealToken, cfg, broker)

		proxyChatHandler := proxyChatWithConfig(app, cliToken, cfg)

		// Expor tanto no padrão OpenAI (/v1/chat/completions) quanto na rota interna
		e.Router.POST("/v1/chat/completions", proxyChatHandler)
		e.Router.POST("/api/ai/proxy/chat", proxyChatHandler)

		// Helper para resolver a chave secreta real de IA
		resolveVaultSecret := func(evt *core.RequestEvent) (string, error) {
			allRecords, _ := app.FindAllRecords("vault_keys")
			allRecords = onlyAI(allRecords)

			explicitNS := ""
			hasExplicitNS := false
			if rawNS := strings.TrimSpace(evt.Request.Header.Get("X-KeyHybrid-Namespace")); rawNS != "" {
				norm, err := validateNamespace(rawNS)
				if err != nil {
					return "", evt.BadRequestError(err.Error(), nil)
				}
				explicitNS = norm
				hasExplicitNS = true
			}

			requestedAlias, scopedTok, st, errBody := v1AuthWithConfig(evt.Request, app, cliToken, allRecords, cfg)
			if st != 0 {
				recordAudit(app, evt, actorOfV1(scopedTok), tokenIDOf(scopedTok), "v1.request", explicitNS, requestedAlias, st)
				if err := evt.JSON(st, errBody); err != nil {
					return "", err
				}
				return "", errV1Respondido // resposta já escrita: o PocketBase ignora o erro
			}
			if hasExplicitNS && scopedTok != nil && !scopedTok.AllowsNamespace(explicitNS) {
				recordAudit(app, evt, actorOfV1(scopedTok), scopedTok.ID, "v1.request", explicitNS, requestedAlias, http.StatusForbidden)
				return "", evt.ForbiddenError("Token sem permissão para o namespace solicitado", nil)
			}

			candidates := filterAIRecordsForV1(allRecords, scopedTok, explicitNS, hasExplicitNS)
			var matchedRecord *core.Record
			if requestedAlias != "" {
				matchedRecord = pickRecordByAlias(candidates, requestedAlias)
			} else {
				for _, r := range candidates {
					if r.GetBool("active") {
						matchedRecord = r
						break
					}
				}
			}
			if matchedRecord == nil {
				recordAudit(app, evt, actorOfV1(scopedTok), tokenIDOf(scopedTok), "v1.request", explicitNS, requestedAlias, http.StatusBadRequest)
				return "", evt.BadRequestError("Nenhuma chave cadastrada no KeyHybrid", nil)
			}
			if scopedTok != nil && (!scopedTok.AllowsNamespace(matchedRecord.GetString("namespace")) || !scopedTok.AllowsAlias(matchedRecord.GetString("alias"))) {
				recordAudit(app, evt, actorOfV1(scopedTok), scopedTok.ID, "v1.request", matchedRecord.GetString("namespace"), matchedRecord.GetString("alias"), http.StatusForbidden)
				return "", evt.ForbiddenError("Token sem permissão para a chave solicitada", nil)
			}
			secret, err := segredoDoRegistro(evt, matchedRecord)
			if err != nil {
				return "", err
			}
			if secret == "" {
				return "", evt.BadRequestError("Nenhuma chave cadastrada no KeyHybrid", nil)
			}
			recordAudit(app, evt, actorOfV1(scopedTok), tokenIDOf(scopedTok), "v1.request", matchedRecord.GetString("namespace"), matchedRecord.GetString("alias"), http.StatusOK)
			return secret, nil
		}

		// Proxy Universal para Text-to-Speech (HeyGen Voice Turbo, ElevenLabs, etc.) -> POST /v1/audio/speech
		e.Router.POST("/v1/audio/speech", func(evt *core.RequestEvent) error {
			secretKey, err := resolveVaultSecret(evt)
			if err != nil {
				return err
			}
			evt.Request.Body = http.MaxBytesReader(evt.Response, evt.Request.Body, 1<<20)
			bodyBytes, err := io.ReadAll(evt.Request.Body)
			if err != nil {
				var maxErr *http.MaxBytesError
				if errors.As(err, &maxErr) {
					return evt.Error(http.StatusRequestEntityTooLarge, "Corpo excede limite", err)
				}
				return evt.BadRequestError("Falha ao ler corpo", err)
			}
			bodyBytes = bytes.TrimPrefix(bodyBytes, []byte("\xef\xbb\xbf"))

			httpReq, err := http.NewRequestWithContext(
				evt.Request.Context(),
				http.MethodPost,
				"https://openrouter.ai/api/v1/audio/speech",
				bytes.NewReader(bodyBytes),
			)
			if err != nil {
				return evt.InternalServerError("Erro ao criar requisição de áudio", err)
			}
			httpReq.Header.Set("Authorization", "Bearer "+secretKey)
			httpReq.Header.Set("Content-Type", "application/json")
			httpReq.Header.Set("HTTP-Referer", "https://keyhybrid.local")
			httpReq.Header.Set("X-Title", "KeyHybrid Vault Gateway")

			resp, err := v1HTTPClient.Do(httpReq)
			if err != nil {
				return evt.InternalServerError("Erro na chamada de áudio da OpenRouter", err)
			}
			defer resp.Body.Close()

			for k, v := range resp.Header {
				evt.Response.Header()[k] = v
			}
			evt.Response.WriteHeader(resp.StatusCode)
			_, err = io.Copy(evt.Response, resp.Body)
			return err
		})

		// Proxy Universal para Geração de Vídeo Assíncrona (HeyGen Video, Veo, Seedance, Wan) -> POST /v1/videos
		e.Router.POST("/v1/videos", func(evt *core.RequestEvent) error {
			secretKey, err := resolveVaultSecret(evt)
			if err != nil {
				return err
			}
			evt.Request.Body = http.MaxBytesReader(evt.Response, evt.Request.Body, 1<<20)
			bodyBytes, err := io.ReadAll(evt.Request.Body)
			if err != nil {
				var maxErr *http.MaxBytesError
				if errors.As(err, &maxErr) {
					return evt.Error(http.StatusRequestEntityTooLarge, "Corpo excede limite", err)
				}
				return evt.BadRequestError("Falha ao ler corpo", err)
			}
			bodyBytes = bytes.TrimPrefix(bodyBytes, []byte("\xef\xbb\xbf"))

			httpReq, err := http.NewRequestWithContext(
				evt.Request.Context(),
				http.MethodPost,
				"https://openrouter.ai/api/v1/videos",
				bytes.NewReader(bodyBytes),
			)
			if err != nil {
				return evt.InternalServerError("Erro ao criar requisição de vídeo", err)
			}
			httpReq.Header.Set("Authorization", "Bearer "+secretKey)
			httpReq.Header.Set("Content-Type", "application/json")
			httpReq.Header.Set("HTTP-Referer", "https://keyhybrid.local")
			httpReq.Header.Set("X-Title", "KeyHybrid Vault Gateway")

			resp, err := v1HTTPClient.Do(httpReq)
			if err != nil {
				return evt.InternalServerError("Erro na chamada de vídeo da OpenRouter", err)
			}
			defer resp.Body.Close()

			for k, v := range resp.Header {
				evt.Response.Header()[k] = v
			}
			evt.Response.WriteHeader(resp.StatusCode)
			_, err = io.Copy(evt.Response, resp.Body)
			return err
		})

		// Consulta de Status de Vídeo Assíncrono -> GET /v1/videos/{id}
		e.Router.GET("/v1/videos/{id}", func(evt *core.RequestEvent) error {
			secretKey, err := resolveVaultSecret(evt)
			if err != nil {
				return err
			}
			jobId := evt.Request.PathValue("id")
			if !jobIdRe.MatchString(jobId) {
				return evt.BadRequestError("ID de vídeo inválido", nil)
			}
			jobId = url.PathEscape(jobId)
			httpReq, err := http.NewRequestWithContext(
				evt.Request.Context(),
				http.MethodGet,
				"https://openrouter.ai/api/v1/videos/"+jobId,
				nil,
			)
			if err != nil {
				return evt.InternalServerError("Erro ao consultar vídeo", err)
			}
			httpReq.Header.Set("Authorization", "Bearer "+secretKey)
			httpReq.Header.Set("HTTP-Referer", "https://keyhybrid.local")
			httpReq.Header.Set("X-Title", "KeyHybrid Vault Gateway")

			resp, err := v1HTTPClient.Do(httpReq)
			if err != nil {
				return evt.InternalServerError("Erro ao consultar status do vídeo na OpenRouter", err)
			}
			defer resp.Body.Close()

			for k, v := range resp.Header {
				evt.Response.Header()[k] = v
			}
			evt.Response.WriteHeader(resp.StatusCode)
			_, err = io.Copy(evt.Response, resp.Body)
			return err
		})

		// Download do arquivo binário de vídeo gerado (.mp4) -> GET /v1/videos/{id}/content
		e.Router.GET("/v1/videos/{id}/content", func(evt *core.RequestEvent) error {
			secretKey, err := resolveVaultSecret(evt)
			if err != nil {
				return err
			}
			jobId := evt.Request.PathValue("id")
			if !jobIdRe.MatchString(jobId) {
				return evt.BadRequestError("ID de vídeo inválido", nil)
			}
			jobId = url.PathEscape(jobId)
			query := evt.Request.URL.Query().Encode()
			target := "https://openrouter.ai/api/v1/videos/" + jobId + "/content"
			if query != "" {
				target += "?" + query
			}
			httpReq, err := http.NewRequestWithContext(
				evt.Request.Context(),
				http.MethodGet,
				target,
				nil,
			)
			if err != nil {
				return evt.InternalServerError("Erro ao baixar vídeo", err)
			}
			httpReq.Header.Set("Authorization", "Bearer "+secretKey)
			httpReq.Header.Set("HTTP-Referer", "https://keyhybrid.local")
			httpReq.Header.Set("X-Title", "KeyHybrid Vault Gateway")

			resp, err := v1HTTPClient.Do(httpReq)
			if err != nil {
				return evt.InternalServerError("Erro ao baixar vídeo da OpenRouter", err)
			}
			defer resp.Body.Close()

			for k, v := range resp.Header {
				evt.Response.Header()[k] = v
			}
			evt.Response.WriteHeader(resp.StatusCode)
			_, err = io.Copy(evt.Response, resp.Body)
			return err
		})

		// Listagem agregada dos modelos permitidos pelos provedores habilitados -> GET /v1/models
		e.Router.GET("/v1/models", func(evt *core.RequestEvent) error {
			allRecords, _ := app.FindAllRecords("vault_keys")
			allRecords = onlyAI(allRecords)
			_, scopedTok, st, errBody := v1AuthWithConfig(evt.Request, app, cliToken, allRecords, cfg)
			if st != 0 {
				recordAudit(app, evt, actorOfV1(scopedTok), tokenIDOf(scopedTok), "v1.models", "", "", st)
				return evt.JSON(st, errBody)
			}
			filtered := filterAIRecordsForV1(allRecords, scopedTok, "", false)
			if len(filtered) == 0 {
				return evt.JSON(http.StatusOK, ModelListResponse{
					Object: "list",
					Data:   []ModelData{},
				})
			}
			modelsResp := aggregateEnabledModels(evt.Request.Context(), filtered)
			recordAudit(app, evt, actorOfV1(scopedTok), tokenIDOf(scopedTok), "v1.models", "", "", http.StatusOK)
			return evt.JSON(http.StatusOK, modelsResp)
		})

		if err := e.Next(); err != nil {
			return err
		}

		// Se houver listener Unix secundário (além do TCP), sobe compartilhando o Handler já compilado.
		if extraUnixLn != nil && e.Server != nil && e.Server.Handler != nil {
			unixSrv := &http.Server{
				Handler:           e.Server.Handler,
				ReadHeaderTimeout: e.Server.ReadHeaderTimeout,
				ReadTimeout:       e.Server.ReadTimeout,
				IdleTimeout:       e.Server.IdleTimeout,
				BaseContext:       e.Server.BaseContext,
			}
			go func() {
				if serr := unixSrv.Serve(extraUnixLn); serr != nil && !errors.Is(serr, http.ErrServerClosed) {
					log.Printf("[KeyHybrid] erro no listener Unix socket: %v", serr)
				}
			}()
			app.OnTerminate().BindFunc(func(te *core.TerminateEvent) error {
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				_ = unixSrv.Shutdown(ctx)
				_ = extraUnixLn.Close()
				return te.Next()
			})
		}
		return nil
	})

	if err := app.Execute(); err != nil {
		log.Fatal(err)
	}
}

// configDoAmbiente lê as opções do gateway das variáveis KEYHYBRID_*; as flags do serve entram por cima.
func configDoAmbiente() ServerConfig {
	return ServerConfig{
		UnixSocket:          strings.TrimSpace(os.Getenv("KEYHYBRID_UNIX_SOCKET")),
		AllowedHosts:        parseAllowedHostsCSV(os.Getenv("KEYHYBRID_ALLOWED_HOSTS")),
		RequireScopedTokens: envBool("KEYHYBRID_REQUIRE_SCOPED_TOKENS"),
		RemoteMinimal:       envBool("KEYHYBRID_REMOTE_MINIMAL"),
		TLSCert:             strings.TrimSpace(os.Getenv("KEYHYBRID_TLS_CERT")),
		TLSKey:              strings.TrimSpace(os.Getenv("KEYHYBRID_TLS_KEY")),
		TLSClientCA:         strings.TrimSpace(os.Getenv("KEYHYBRID_TLS_CLIENT_CA")),
	}
}

// registrarRotasDoGateway liga a guarda de entrada e as rotas que dependem do cfg. O servidor de teste (fullTestServer)
// chama a mesma função: uma rota registrada sem o cfg, como o /proxy antes do #105, quebra os testes do modo estrito.
func registrarRotasDoGateway(r *router.Router[*core.RequestEvent], app core.App, cliToken, revealToken string, cfg ServerConfig, broker *secretBroker) {
	// Guarda de entrada: Host permitido (Unix socket, loopback ou --allowed-hosts) e Origin seguro
	bindGatewaySecurityMiddleware(r, cfg)

	// Health Check
	r.GET("/api/keyhybrid/health", func(evt *core.RequestEvent) error {
		return evt.JSON(http.StatusOK, map[string]any{
			"status":                "healthy",
			"app":                   "KeyHybrid Gateway",
			"require_scoped_tokens": cfg.RequireScopedTokens,
			// sem isto, quem olha o health de fora vê só o "false" acima e conclui que o gateway está aberto (#105)
			"remote_minimal": cfg.RemoteMinimal,
			"timestamp":      time.Now().Format(time.RFC3339),
		})
	})

	registrarRotasDeChavesWithConfig(r, app, cliToken, cfg, broker)
	bindTokenRoutes(
		app,
		cliToken,
		revealToken,
		func(p string, h func(*core.RequestEvent) error) { r.GET(p, h) },
		func(p string, h func(*core.RequestEvent) error) { r.POST(p, h) },
		func(p string, h func(*core.RequestEvent) error) { r.DELETE(p, h) },
	)
	bindAuditRoutes(app, cliToken, revealToken, func(p string, h func(*core.RequestEvent) error) { r.GET(p, h) })
	r.GET("/api/keyhybrid/events", eventsHandler(app, cliToken, cfg, broker))

	// Proxy de chave de serviço: o cliente chama /proxy/<alias>/... e a chave entra só no cabeçalho
	r.Any("/proxy/{alias}/{path...}", proxyServiceHandlerWithConfig(app, cliToken, cfg))

	// Segredos em claro só para o kh run / scoped tokens com escopo reveal; o modo aprovação ainda não liga fora dos testes
	aprov := novasAprovacoes()
	bindAprovacaoRoutes(app, revealToken, aprov,
		func(p string, h func(*core.RequestEvent) error) { r.GET(p, h) },
		func(p string, h func(*core.RequestEvent) error) { r.POST(p, h) },
	)
	r.POST("/api/keyhybrid/reveal", revealHandlerWithConfig(app, cliToken, revealToken, cfg, aprov))
}

// avisoDeExposicao: --allowed-hosts sem --remote-minimal deixa cadastro, tokens, auditoria e /reveal alcançáveis pelo host extra.
func avisoDeExposicao(cfg ServerConfig) string {
	if len(cfg.AllowedHosts) == 0 || cfg.RemoteMinimal {
		return ""
	}
	return "--allowed-hosts sem --remote-minimal: as rotas de cadastro, tokens, auditoria e /reveal atendem também pelos hosts extras (" +
		strings.Join(cfg.AllowedHosts, ", ") + "). Se o gateway fica exposto fora da máquina, ligue --remote-minimal (docs/USAGE.md, seção Agentes em VM remota)"
}

func bindGatewaySecurityMiddleware(r *router.Router[*core.RequestEvent], cfg ServerConfig) {
	r.BindFunc(func(evt *core.RequestEvent) error {
		if !requestHostAllowed(evt.Request, cfg) {
			evt.Response.Header().Del("Access-Control-Allow-Origin")
			return evt.ForbiddenError("Host não permitido", nil)
		}
		// O preflight OPTIONS não passa aqui: no servidor real o CORS do PocketBase responde 204 antes, sem rodar handler
		if cfg.RemoteMinimal && !pedidoLocal(evt.Request) && !rotaRemotaPermitida(evt.Request.Method, evt.Request.URL.Path) {
			evt.Response.Header().Del("Access-Control-Allow-Origin")
			// só no log: esta recusa não precisa de token e não deve somar linha em audit_events (o 401 de /proxy, /v1 e da listagem soma)
			log.Printf("[KeyHybrid] remote-minimal: %s %q barrado (pedido de fora)\n", evt.Request.Method, evt.Request.URL.Path)
			return evt.ForbiddenError("Rota só atende a pedido local: Host de loopback, sem cabeçalho de encaminhamento, por Unix socket ou TCP de loopback", nil)
		}
		origin := evt.Request.Header.Get("Origin")
		if origin != "" && !originAllowedWithConfig(origin, evt.Request.Host, cfg) {
			evt.Response.Header().Del("Access-Control-Allow-Origin")
			return evt.ForbiddenError("Origem não permitida", nil)
		}

		evt.Response.Header().Set("Cross-Origin-Resource-Policy", "same-origin")

		secFetchSite := evt.Request.Header.Get("Sec-Fetch-Site")
		if (secFetchSite == "cross-site" || secFetchSite == "same-site") &&
			evt.Request.Method != http.MethodGet && evt.Request.Method != http.MethodHead && evt.Request.Method != http.MethodOptions {
			evt.Response.Header().Del("Access-Control-Allow-Origin")
			return evt.ForbiddenError("Sec-Fetch-Site não permitido", nil)
		}

		if origin != "" {
			evt.Response.Header().Set("Access-Control-Allow-Origin", origin)
		}
		evt.Response.Header().Add("Vary", "Origin")
		evt.Response.Header().Set("Access-Control-Allow-Methods", "GET, POST, PATCH, DELETE, OPTIONS")
		evt.Response.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-KeyHybrid-Token, X-KeyHybrid-Namespace")
		if evt.Request.Method == http.MethodOptions {
			return evt.NoContent(http.StatusNoContent)
		}
		return evt.Next()
	})
}

func actorOfV1(tok *ServiceToken) string {
	if tok != nil {
		return "scoped-token:" + tok.Name
	}
	return "v1-client"
}

func filterAIRecordsForV1(recs []*core.Record, tok *ServiceToken, explicitNS string, hasExplicitNS bool) []*core.Record {
	var out []*core.Record
	for _, r := range recs {
		ns := r.GetString("namespace")
		if hasExplicitNS && !strings.EqualFold(ns, explicitNS) {
			continue
		}
		if tok != nil && (!tok.AllowsNamespace(ns) || !tok.AllowsAlias(r.GetString("alias"))) {
			continue
		}
		out = append(out, r)
	}
	return out
}

func pickRecordByAlias(recs []*core.Record, alias string) *core.Record {
	// Prioriza namespace vazio quando o caller não especificou namespace.
	for _, r := range recs {
		if r.GetString("namespace") == "" && strings.EqualFold(r.GetString("alias"), alias) {
			return r
		}
	}
	for _, r := range recs {
		if strings.EqualFold(r.GetString("alias"), alias) {
			return r
		}
	}
	return nil
}

// decodificarTolerante decodifica '+' e os %XX válidos e mantém o resto como veio, como o PHP faz. O url.QueryUnescape
// recusa o texto inteiro por um escape inválido, e "_method%00%zz" passaria sem ser lido como _method.
func decodificarTolerante(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '+':
			b.WriteByte(' ')
		case s[i] == '%' && i+2 < len(s):
			if c, err := hex.DecodeString(s[i+1 : i+3]); err == nil {
				b.WriteByte(c[0])
				i += 2
				continue
			}
			b.WriteByte('%')
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func proxyServiceHandler(app core.App, cliToken string) func(*core.RequestEvent) error {
	return proxyServiceHandlerWithConfig(app, cliToken, ServerConfig{})
}

func proxyServiceHandlerWithConfig(app core.App, cliToken string, cfg ServerConfig) func(*core.RequestEvent) error {
	return func(evt *core.RequestEvent) error {
		alias := evt.Request.PathValue("alias")
		// A resposta do TRACE reflete os campos recebidos (RFC 9110 §9.3.8): ecoaria a chave injetada
		// TRACK é o eco do IIS; o net/http não normaliza a caixa do método e há servidor que aceita "trace"
		// O override segue ao provedor, e um provedor que o honre faria TRACE.
		metodos := []string{evt.Request.Method}
		trocaDeRota := false // X-Original-URL e X-Rewrite-URL: há pilha no provedor que roteia por eles no lugar do caminho
		for k, vs := range evt.Request.Header {
			n := strings.ReplaceAll(strings.ToLower(k), "_", "-")
			if n == "x-http-method-override" || n == "x-http-method" || n == "x-method-override" {
				metodos = append(metodos, vs...)
			}
			trocaDeRota = trocaDeRota || n == "x-original-url" || n == "x-rewrite-url"
		}
		// o provedor recebe a query crua; Query() descarta pares com ';' e diferencia caixa
		for _, par := range strings.FieldsFunc(evt.Request.URL.RawQuery, func(c rune) bool { return c == '&' || c == ';' }) {
			k, v, _ := strings.Cut(par, "=")
			k, v = decodificarTolerante(k), decodificarTolerante(v)
			// O PHP lê " _method", ".method" e "_method\x00x" como _method: tira espaço à esquerda, troca '.' e ' ' por '_' e corta no NUL
			k, _, _ = strings.Cut(strings.TrimLeft(k, " "), "\x00")
			if strings.EqualFold(strings.NewReplacer(".", "_", " ", "_").Replace(k), "_method") {
				metodos = append(metodos, v)
			}
		}
		for _, v := range metodos {
			for _, m := range strings.Split(v, ",") {
				if m = strings.ToUpper(strings.TrimSpace(m)); m == http.MethodTrace || m == http.MethodConnect || m == "TRACK" {
					recordAudit(app, evt, "anonymous", "", "proxy", "", alias, http.StatusMethodNotAllowed)
					return evt.Error(http.StatusMethodNotAllowed, "Método não permitido no proxy", nil)
				}
			}
		}
		// Modo estrito, ou pedido de fora no --remote-minimal: o .cli.token não vale no /proxy (#105)
		estrito := soEscopado(cfg, evt.Request)
		actor, scopedTok, st, errMsg := authorizeRequest(app, evt.Request, cliToken, "", !estrito, "proxy")
		if st == http.StatusUnauthorized && extractRequestToken(evt.Request) == "" {
			actor, scopedTok, st, errMsg = tokenNoCabecalhoDoAlias(app, evt.Request, alias)
		}
		if st != 0 {
			recordAudit(app, evt, actor, tokenIDOf(scopedTok), "proxy", "", alias, st)
			if st == http.StatusTooManyRequests {
				return evt.Error(http.StatusTooManyRequests, errMsg, nil)
			}
			if st == http.StatusForbidden {
				return evt.ForbiddenError(errMsg, nil)
			}
			if estrito {
				return evt.UnauthorizedError("Informe um token escopado kh_st_* válido com escopo proxy", nil)
			}
			return evt.UnauthorizedError("Token local inválido", nil)
		}
		if scopedTok != nil && !scopedTok.AllowsAlias(alias) {
			recordAudit(app, evt, actor, scopedTok.ID, "proxy", "", alias, http.StatusForbidden)
			return evt.ForbiddenError("Token sem permissão para o alias solicitado", nil)
		}
		// Token com allowed_methods: o método real e todo override que seguiria ao provedor precisam estar na lista,
		// senão um GET com X-HTTP-Method-Override: DELETE fura o somente leitura. Vale para os dois caminhos de autenticação acima.
		if scopedTok != nil {
			for _, v := range metodos {
				for _, m := range strings.Split(v, ",") {
					if !scopedTok.AllowsMethod(m) {
						recordAudit(app, evt, actor, scopedTok.ID, "proxy", "", alias, http.StatusForbidden)
						return evt.ForbiddenError("Token restrito a "+strings.Join(scopedTok.AllowedMethods, ", ")+": verbo HTTP recusado", nil)
					}
				}
			}
		}

		hasExplicitNS := evt.Request.Header.Get("X-KeyHybrid-Namespace") != "" || evt.Request.URL.Query().Has("namespace")
		explicitNS := evt.Request.Header.Get("X-KeyHybrid-Namespace")
		if explicitNS == "" {
			explicitNS = evt.Request.URL.Query().Get("namespace")
		}
		if hasExplicitNS {
			norm, err := validateNamespace(explicitNS)
			if err != nil {
				return evt.BadRequestError(err.Error(), nil)
			}
			explicitNS = norm
			if scopedTok != nil && !scopedTok.AllowsNamespace(explicitNS) {
				recordAudit(app, evt, actor, scopedTok.ID, "proxy", explicitNS, alias, http.StatusForbidden)
				return evt.ForbiddenError("Token sem permissão para o namespace solicitado", nil)
			}
		}

		allRecords, _ := app.FindAllRecords("vault_keys")
		var matches []*core.Record
		for _, r := range allRecords {
			if !isServiceKey(r) || !strings.EqualFold(r.GetString("alias"), alias) {
				continue
			}
			ns := r.GetString("namespace")
			if hasExplicitNS {
				if strings.EqualFold(ns, explicitNS) {
					matches = append(matches, r)
				}
				continue
			}
			if scopedTok != nil && !scopedTok.AllowsNamespace(ns) {
				continue
			}
			matches = append(matches, r)
		}

		var rec *core.Record
		if len(matches) == 1 {
			rec = matches[0]
		} else if len(matches) > 1 {
			// Retrocompatibilidade: prefere namespace "" se existir
			for _, m := range matches {
				if m.GetString("namespace") == "" {
					rec = m
					break
				}
			}
			if rec == nil {
				return evt.BadRequestError("Alias existe em múltiplos namespaces; informe X-KeyHybrid-Namespace", nil)
			}
		}

		if rec == nil {
			recordAudit(app, evt, actor, tokenIDOf(scopedTok), "proxy", explicitNS, alias, http.StatusNotFound)
			return evt.NotFoundError("Chave de serviço não encontrada", nil)
		}
		ns := rec.GetString("namespace")
		if scopedTok != nil && !scopedTok.Allows("proxy", ns, rec.GetString("alias")) {
			recordAudit(app, evt, actor, scopedTok.ID, "proxy", ns, alias, http.StatusForbidden)
			return evt.ForbiddenError("Token sem permissão para esta chave", nil)
		}

		parts := strings.SplitN(evt.Request.URL.EscapedPath(), "/", 4)
		rest := ""
		if len(parts) == 4 {
			rest = parts[3]
		}
		target, err := buildProxyTarget(rec.GetString("base_url"), rest, evt.Request.URL.RawQuery)
		if err != nil {
			recordAudit(app, evt, actor, tokenIDOf(scopedTok), "proxy", ns, alias, http.StatusBadRequest)
			return evt.BadRequestError("Caminho fora do destino da chave", err)
		}
		// Depois do buildProxyTarget, que já barrou "..", "//" e %2f/%2e/%5c: aqui rest é o caminho que vai ao provedor
		if scopedTok != nil && (!scopedTok.AllowsPath(rest) || trocaDeRota && len(scopedTok.AllowedPaths) > 0) {
			recordAudit(app, evt, actor, scopedTok.ID, "proxy", ns, alias, http.StatusForbidden)
			return evt.ForbiddenError("Token restrito a prefixos de rota: este não está na lista", nil)
		}

		authName, authPrefix := rec.GetString("auth_header"), rec.GetString("auth_prefix")
		if authName == "" {
			authName, authPrefix = "Authorization", "Bearer "
		}
		extraHeaders := getRecordStringMap(rec, "extra_headers")
		if scopedTok != nil && tokenEscopadoVazaria(evt.Request, authName, extraHeaders) {
			recordAudit(app, evt, actor, scopedTok.ID, "proxy", ns, alias, http.StatusBadRequest)
			return evt.BadRequestError("Token escopado iria para o provedor, ou a query tem escape inválido: mande o token só no cabeçalho de autenticação", nil)
		}
		secret, err := segredoDoRegistro(evt, rec)
		if err != nil {
			recordAudit(app, evt, actor, tokenIDOf(scopedTok), "proxy", ns, alias, http.StatusInternalServerError)
			return err
		}

		if len(extraHeaders) > 0 {
			resolvedHeaders := make(map[string]string, len(extraHeaders))
			for hk, hv := range extraHeaders {
				resolvedHeaders[hk] = strings.ReplaceAll(hv, "{{secret}}", secret)
			}
			extraHeaders = resolvedHeaders
		}

		status := forwardToServiceWithHeaders(evt.Response, evt.Request, target, authName, authPrefix+secret, extraHeaders)
		recordUsage(rec.GetString("alias"), status)
		recordAudit(app, evt, actor, tokenIDOf(scopedTok), "proxy", ns, rec.GetString("alias"), status)
		log.Printf("[KeyHybrid] proxy %s %s /%s -> %d\n", alias, evt.Request.Method, rest, status)
		return nil
	}
}

// Rotas de cadastro, listagem, ativação e exclusão de chaves (fora do main para os testes)
func registrarRotasDeChaves(r *router.Router[*core.RequestEvent], app core.App, cliToken string) {
	registrarRotasDeChavesWithConfig(r, app, cliToken, ServerConfig{}, nil)
}

func registrarRotasDeChavesWithConfig(r *router.Router[*core.RequestEvent], app core.App, cliToken string, cfg ServerConfig, broker *secretBroker) {
	// Listar chaves salvas usando FindAllRecords (100% imune a erros de coluna/filtro)
	r.GET("/api/keyhybrid/keys", func(evt *core.RequestEvent) error {
		q := evt.Request.URL.Query()
		hasNS := q.Has("namespace")
		nsFilter := ""
		if hasNS {
			norm, err := validateNamespace(q.Get("namespace"))
			if err != nil {
				return evt.BadRequestError(err.Error(), nil)
			}
			nsFilter = norm
		}

		// De fora, no --remote-minimal, a listagem só sai com kh_st_ de escopo list: nem o token local nem a vista pública
		deFora := cfg.RemoteMinimal && !pedidoLocal(evt.Request)
		var scopedTok *ServiceToken
		authorized := false
		if !deFora && tokenValid(evt.Request, cliToken) {
			authorized = true
		} else if candidate := extractRequestToken(evt.Request); strings.HasPrefix(candidate, scopedTokenPrefix) {
			tok, st, errMsg := authenticateScopedToken(app, candidate)
			if st != 0 {
				recordAudit(app, evt, "scoped-token", "", "keys.list", nsFilter, "", st)
				if st == http.StatusTooManyRequests {
					return evt.Error(http.StatusTooManyRequests, errMsg, nil)
				}
				return evt.UnauthorizedError(errMsg, nil)
			}
			if !tok.HasScope("list") {
				recordAudit(app, evt, "scoped-token:"+tok.Name, tok.ID, "keys.list", nsFilter, "", http.StatusForbidden)
				return evt.ForbiddenError("Token sem escopo list", nil)
			}
			if hasNS && !tok.AllowsNamespace(nsFilter) {
				recordAudit(app, evt, "scoped-token:"+tok.Name, tok.ID, "keys.list", nsFilter, "", http.StatusForbidden)
				return evt.ForbiddenError("Token sem permissão para o namespace solicitado", nil)
			}
			scopedTok = tok
			authorized = true
		} else if cfg.RequireScopedTokens || deFora {
			recordAudit(app, evt, "anonymous", "", "keys.list", nsFilter, "", http.StatusUnauthorized)
			return evt.UnauthorizedError("Autenticação obrigatória no modo estrito", nil)
		}

		records, err := app.FindAllRecords("vault_keys")
		if err != nil {
			log.Printf("[KeyHybrid] Erro ao listar vault_keys: %v\n", err)
			return evt.JSON(http.StatusOK, []KeySafeView{})
		}

		// Só leitura: listar nunca ativa chave nem regrava default_model
		// Ordenar: chave ativa primeiro, depois por namespace e alias
		sort.SliceStable(records, func(i, j int) bool {
			ai := records[i].GetBool("active")
			aj := records[j].GetBool("active")
			if ai != aj {
				return ai
			}
			ni := records[i].GetString("namespace")
			nj := records[j].GetString("namespace")
			if ni != nj {
				return ni < nj
			}
			return records[i].GetString("alias") < records[j].GetString("alias")
		})

		result := make([]any, 0, len(records))
		for _, rec := range records {
			ns := rec.GetString("namespace")
			alias := rec.GetString("alias")
			if hasNS && !strings.EqualFold(ns, nsFilter) {
				continue
			}
			if scopedTok != nil && (!scopedTok.AllowsNamespace(ns) || !scopedTok.AllowsAlias(alias)) {
				continue
			}
			result = append(result, listView(rec, authorized))
		}

		return evt.JSON(http.StatusOK, result)
	})

	// Cadastrar ou atualizar uma chave pelo par (namespace, alias): "ai" (padrão), "service" ou "secret"
	r.POST("/api/keyhybrid/keys", func(evt *core.RequestEvent) error {
		actor, scopedTok, st, errMsg := authorizeRequest(app, evt.Request, cliToken, "", true, "write")
		if st != 0 {
			recordAudit(app, evt, actor, tokenIDOf(scopedTok), "keys.write", "", "", st)
			if st == http.StatusTooManyRequests {
				return evt.Error(http.StatusTooManyRequests, errMsg, nil)
			}
			if st == http.StatusForbidden {
				return evt.ForbiddenError(errMsg, nil)
			}
			return evt.UnauthorizedError("Token local inválido", nil)
		}

		evt.Request.Body = http.MaxBytesReader(evt.Response, evt.Request.Body, 1<<20)
		var req KeyCreateRequest
		if err := evt.BindBody(&req); err != nil {
			return evt.BadRequestError("Dados inválidos", err)
		}

		baseURL, authHeader, authPrefix, err := validarChave(&req)
		if err != nil {
			return evt.BadRequestError(err.Error(), nil)
		}
		if scopedTok != nil && !scopedTok.Allows("write", req.Namespace, req.Alias) {
			recordAudit(app, evt, actor, scopedTok.ID, "keys.write", req.Namespace, req.Alias, http.StatusForbidden)
			return evt.ForbiddenError("Token sem permissão para escrever neste namespace/alias", nil)
		}

		collection, err := app.FindCollectionByNameOrId("vault_keys")
		if err != nil {
			return evt.InternalServerError("Coleção vault_keys não encontrada", err)
		}

		now := time.Now().UTC().Format(time.RFC3339)
		var savedRec *core.Record
		var action string
		var newVersion int

		txErr := app.RunInTransaction(func(tx core.App) error {
			allRecords, err := tx.FindAllRecords("vault_keys")
			if err != nil {
				return err
			}
			var record *core.Record
			for _, r := range allRecords {
				if strings.EqualFold(r.GetString("namespace"), req.Namespace) && strings.EqualFold(r.GetString("alias"), req.Alias) {
					record = r
				} else if r.GetBool("active") && req.Kind == "ai" {
					r.Set("active", false)
					if err := tx.Save(r); err != nil {
						return err
					}
				}
			}

			if record == nil {
				id, err := generateRecordID()
				if err != nil {
					return err
				}
				record = core.NewRecord(collection)
				record.Id = id
				newVersion = 1
				action = "created"
			} else {
				newVersion = recordVersion(record) + 1
				action = "updated"
			}

			encSecret, err := encryptSecretAtRestWithAAD(req.SecretKey, record.Id, req.Alias, req.Namespace)
			if err != nil {
				return err
			}

			record.Set("alias", req.Alias)
			record.Set("provider", req.Provider)
			record.Set("kind", req.Kind)
			record.Set("secret_key", encSecret)
			record.Set("base_url", baseURL)
			record.Set("auth_header", authHeader)
			record.Set("auth_prefix", authPrefix)
			record.Set("default_model", req.DefaultModel)
			record.Set("active", req.Kind == "ai") // "ativo" é só de IA
			record.Set("namespace", req.Namespace)
			if len(req.Tags) > 0 {
				record.Set("tags", req.Tags)
			} else {
				record.Set("tags", []string{})
			}
			if len(req.ExtraHeaders) > 0 {
				record.Set("extra_headers", req.ExtraHeaders)
			} else {
				record.Set("extra_headers", map[string]string{})
			}
			record.Set("version", newVersion)
			record.Set("updated_at", now)

			if err := tx.Save(record); err != nil {
				return err
			}
			savedRec = record
			return nil
		})
		if txErr != nil {
			recordAudit(app, evt, actor, tokenIDOf(scopedTok), "keys.write", req.Namespace, req.Alias, http.StatusInternalServerError)
			return evt.InternalServerError("Erro ao salvar chave no cofre", txErr)
		}

		auditAction := "keys.create"
		if action == "updated" {
			auditAction = "keys.update"
		}
		recordAudit(app, evt, actor, tokenIDOf(scopedTok), auditAction, req.Namespace, req.Alias, http.StatusOK)
		broker.publish(SecretEvent{
			Event:     "secret.updated",
			Namespace: req.Namespace,
			Alias:     req.Alias,
			Version:   newVersion,
			Action:    action,
			Timestamp: now,
		})

		return evt.JSON(http.StatusOK, keyView(savedRec))
	})

	// Ativar uma chave específica como padrão (só IA), dentro de transação DB
	r.POST("/api/keyhybrid/keys/{id}/activate", func(evt *core.RequestEvent) error {
		actor, scopedTok, st, errMsg := authorizeRequest(app, evt.Request, cliToken, "", true, "write")
		if st != 0 {
			recordAudit(app, evt, actor, tokenIDOf(scopedTok), "keys.activate", "", "", st)
			if st == http.StatusTooManyRequests {
				return evt.Error(http.StatusTooManyRequests, errMsg, nil)
			}
			if st == http.StatusForbidden {
				return evt.ForbiddenError(errMsg, nil)
			}
			return evt.UnauthorizedError("Token local inválido", nil)
		}
		id := evt.Request.PathValue("id")
		target, err := app.FindRecordById("vault_keys", id)
		if err != nil {
			return evt.NotFoundError("Chave não encontrada", err)
		}
		if scopedTok != nil && !scopedTok.Allows("write", target.GetString("namespace"), target.GetString("alias")) {
			recordAudit(app, evt, actor, scopedTok.ID, "keys.activate", target.GetString("namespace"), target.GetString("alias"), http.StatusForbidden)
			return evt.ForbiddenError("Token sem permissão para ativar esta chave", nil)
		}
		if !isAIKey(target) {
			return evt.BadRequestError("Apenas chaves de IA podem ser ativadas como padrão", nil)
		}

		txErr := app.RunInTransaction(func(tx core.App) error {
			allRecords, err := tx.FindAllRecords("vault_keys")
			if err != nil {
				return err
			}
			for _, r := range onlyAI(allRecords) {
				shouldBeActive := r.Id == target.Id
				if r.GetBool("active") != shouldBeActive {
					r.Set("active", shouldBeActive)
					if err := tx.Save(r); err != nil {
						return err
					}
				}
			}
			return nil
		})
		if txErr != nil {
			return evt.InternalServerError("Falha ao ativar chave", txErr)
		}

		recordAudit(app, evt, actor, tokenIDOf(scopedTok), "keys.activate", target.GetString("namespace"), target.GetString("alias"), http.StatusOK)
		return evt.JSON(http.StatusOK, map[string]any{"status": "activated", "id": target.Id, "alias": target.GetString("alias")})
	})

	// Validade e escopo da chave no provedor (#87), sem reenviar o segredo. Só campos informativos: campo que
	// restringe ou libera uso (programa permitido, aprovação) não entra aqui, porque esta rota aceita o .cli.token
	r.POST("/api/keyhybrid/keys/{id}/meta", func(evt *core.RequestEvent) error {
		actor, scopedTok, st, errMsg := authorizeRequest(app, evt.Request, cliToken, "", true, "write")
		if st != 0 {
			recordAudit(app, evt, actor, tokenIDOf(scopedTok), "keys.meta", "", "", st)
			if st == http.StatusTooManyRequests {
				return evt.Error(http.StatusTooManyRequests, errMsg, nil)
			}
			if st == http.StatusForbidden {
				return evt.ForbiddenError(errMsg, nil)
			}
			return evt.UnauthorizedError("Token local inválido", nil)
		}

		evt.Request.Body = http.MaxBytesReader(evt.Response, evt.Request.Body, 1<<20)
		var req struct {
			ExpiraEm       string `json:"expira_em"`
			EscopoProvedor string `json:"escopo_provedor"`
		}
		if err := evt.BindBody(&req); err != nil {
			return evt.BadRequestError("Dados inválidos", err)
		}
		target, err := app.FindRecordById("vault_keys", evt.Request.PathValue("id"))
		if err != nil {
			return evt.NotFoundError("Chave não encontrada", err)
		}
		if scopedTok != nil && !scopedTok.Allows("write", target.GetString("namespace"), target.GetString("alias")) {
			recordAudit(app, evt, actor, scopedTok.ID, "keys.meta", target.GetString("namespace"), target.GetString("alias"), http.StatusForbidden)
			return evt.ForbiddenError("Token sem permissão para editar esta chave", nil)
		}
		// sem as colunas o Save volta nil sem gravar (como no marcarUso): falha alto em vez de responder 200
		if target.Collection().Fields.GetByName("expira_em") == nil || target.Collection().Fields.GetByName("escopo_provedor") == nil {
			recordAudit(app, evt, actor, tokenIDOf(scopedTok), "keys.meta", target.GetString("namespace"), target.GetString("alias"), http.StatusInternalServerError)
			return evt.InternalServerError("Cofre sem as colunas de validade; reinicie o KeyHybrid", nil)
		}
		// Limite por chave: sem ele a recusa por "contém a chave" testa palpites em massa com o token local, que não passa por limitador
		if !globalTokenLimiter.allow("keys.meta:"+target.Id, 6, time.Now()) {
			recordAudit(app, evt, actor, tokenIDOf(scopedTok), "keys.meta", target.GetString("namespace"), target.GetString("alias"), http.StatusTooManyRequests)
			return evt.Error(http.StatusTooManyRequests, "Muitas edições desta chave; tente de novo em 1 minuto", nil)
		}
		// Não marca uso. Segredo que não decifra deixa a chave inutilizável: só a comparação é pulada
		segredo, _ := decryptRecordSecret(target)
		expira, escopo, err := validarMetaChave(req.ExpiraEm, req.EscopoProvedor, segredo)
		if err != nil {
			recordAudit(app, evt, actor, tokenIDOf(scopedTok), "keys.meta", target.GetString("namespace"), target.GetString("alias"), http.StatusBadRequest)
			return evt.BadRequestError(err.Error(), nil)
		}

		// sem isto o Save regrava todas as colunas, inclusive o segredo de um registro lido antes de uma rotação
		target.IgnoreUnchangedFields(true)
		target.Set("expira_em", expira)
		target.Set("escopo_provedor", escopo)
		if err := app.Save(target); err != nil {
			recordAudit(app, evt, actor, tokenIDOf(scopedTok), "keys.meta", target.GetString("namespace"), target.GetString("alias"), http.StatusInternalServerError)
			return evt.InternalServerError("Falha ao gravar a validade da chave", err)
		}

		recordAudit(app, evt, actor, tokenIDOf(scopedTok), "keys.meta", target.GetString("namespace"), target.GetString("alias"), http.StatusOK)
		// Resposta mínima, como a do /activate: kh_st_ só com write não lista, então não recebe máscara nem cabeçalhos
		v := keyView(target)
		return evt.JSON(http.StatusOK, map[string]any{"id": v.Id, "alias": v.Alias, "expira_em": v.ExpiraEm, "escopo_provedor": v.EscopoProvedor, "aviso": v.Aviso})
	})

	// Remover uma chave do cofre (dentro de transação DB)
	r.DELETE("/api/keyhybrid/keys/{id}", func(evt *core.RequestEvent) error {
		actor, scopedTok, st, errMsg := authorizeRequest(app, evt.Request, cliToken, "", true, "write")
		if st != 0 {
			recordAudit(app, evt, actor, tokenIDOf(scopedTok), "keys.delete", "", "", st)
			if st == http.StatusTooManyRequests {
				return evt.Error(http.StatusTooManyRequests, errMsg, nil)
			}
			if st == http.StatusForbidden {
				return evt.ForbiddenError(errMsg, nil)
			}
			return evt.UnauthorizedError("Token local inválido", nil)
		}
		id := evt.Request.PathValue("id")
		target, err := app.FindRecordById("vault_keys", id)
		if err != nil {
			return evt.NotFoundError("Chave não encontrada", err)
		}
		ns := target.GetString("namespace")
		alias := target.GetString("alias")
		ver := recordVersion(target)
		if scopedTok != nil && !scopedTok.Allows("write", ns, alias) {
			recordAudit(app, evt, actor, scopedTok.ID, "keys.delete", ns, alias, http.StatusForbidden)
			return evt.ForbiddenError("Token sem permissão para excluir esta chave", nil)
		}

		txErr := app.RunInTransaction(func(tx core.App) error {
			tRec, err := tx.FindRecordById("vault_keys", id)
			if err != nil {
				return err
			}
			wasActiveAI := tRec.GetBool("active") && isAIKey(tRec)
			if err := tx.Delete(tRec); err != nil {
				return err
			}
			// A ativa saiu: a próxima de IA (ordem por alias) assume
			if wasActiveAI {
				restantes, err := tx.FindAllRecords("vault_keys")
				if err != nil {
					return err
				}
				ia := onlyAI(restantes)
				sort.SliceStable(ia, func(i, j int) bool { return ia[i].GetString("alias") < ia[j].GetString("alias") })
				if len(ia) > 0 {
					ia[0].Set("active", true)
					if err := tx.Save(ia[0]); err != nil {
						return err
					}
				}
			}
			return nil
		})
		if txErr != nil {
			return evt.InternalServerError("Falha ao excluir chave", txErr)
		}

		recordAudit(app, evt, actor, tokenIDOf(scopedTok), "keys.delete", ns, alias, http.StatusOK)
		broker.publish(SecretEvent{
			Event:     "secret.updated",
			Namespace: ns,
			Alias:     alias,
			Version:   ver,
			Action:    "deleted",
			Timestamp: time.Now().UTC().Format(time.RFC3339),
		})
		return evt.JSON(http.StatusOK, map[string]any{"status": "deleted", "id": id})
	})
}

// Handler universal compatível com OpenAI / OpenRouter (/v1/chat/completions e /api/ai/proxy/chat)
func proxyChat(app core.App, cliToken string) func(*core.RequestEvent) error {
	return proxyChatWithConfig(app, cliToken, ServerConfig{})
}

func proxyChatWithConfig(app core.App, cliToken string, cfg ServerConfig) func(*core.RequestEvent) error {
	return func(evt *core.RequestEvent) (retErr error) {
		// Uma linha de log por requisição e último uso/status do alias (#55).
		// usedAlias só vem da chave encontrada: o Bearer do cliente pode ser um segredo colado por engano.
		start := time.Now()
		var usedAlias, usedNamespace, requestedModel, returnedModel string
		var scopedTok *ServiceToken
		status := 0
		defer func() {
			if status == 0 {
				status = errStatus(retErr)
			}
			finishV1(usedAlias, requestedModel, returnedModel, status, start)
			if usedAlias != "" || status != 0 {
				recordAudit(app, evt, actorOfV1(scopedTok), tokenIDOf(scopedTok), "v1.chat", usedNamespace, usedAlias, status)
			}
		}()

		evt.Request.Body = http.MaxBytesReader(evt.Response, evt.Request.Body, 4<<20)
		bodyBytes, err := io.ReadAll(evt.Request.Body)
		if err != nil {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				return evt.Error(http.StatusRequestEntityTooLarge, "Corpo da requisição excede o limite permitido", err)
			}
			return evt.BadRequestError("Falha ao ler corpo da requisição", err)
		}
		bodyBytes = bytes.TrimPrefix(bodyBytes, []byte("\xef\xbb\xbf"))

		var payload map[string]any
		if err := json.Unmarshal(bodyBytes, &payload); err != nil {
			return evt.BadRequestError("JSON inválido", err)
		}

		explicitNS := ""
		hasExplicitNS := false
		if rawNS := strings.TrimSpace(evt.Request.Header.Get("X-KeyHybrid-Namespace")); rawNS != "" {
			norm, err := validateNamespace(rawNS)
			if err != nil {
				return evt.BadRequestError(err.Error(), nil)
			}
			explicitNS = norm
			hasExplicitNS = true
			usedNamespace = norm
		}

		allRecords, _ := app.FindAllRecords("vault_keys")
		allRecords = onlyAI(allRecords)

		var requestedAlias string
		var st int
		var errBody map[string]any
		requestedAlias, scopedTok, st, errBody = v1AuthWithConfig(evt.Request, app, cliToken, allRecords, cfg)
		if st != 0 {
			status = st
			return evt.JSON(st, errBody)
		}
		if hasExplicitNS && scopedTok != nil && !scopedTok.AllowsNamespace(explicitNS) {
			status = http.StatusForbidden
			return evt.JSON(http.StatusForbidden, map[string]any{"error": "Token sem permissão para o namespace solicitado"})
		}

		if a, ok := payload["alias"].(string); ok && a != "" {
			cleanA := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(a)), "kh-")
			if scopedTok != nil && cleanA != "default" && !scopedTok.AllowsAlias(cleanA) {
				status = http.StatusForbidden
				return evt.JSON(http.StatusForbidden, map[string]any{"error": "Token sem permissão para o alias solicitado"})
			}
			requestedAlias, st, errBody = v1AliasWithList(cleanA, allRecords, !soEscopado(cfg, evt.Request))
			if st != 0 {
				status = st
				return evt.JSON(st, errBody)
			}
			delete(payload, "alias")
		}

		candidates := filterAIRecordsForV1(allRecords, scopedTok, explicitNS, hasExplicitNS)
		headerProvider := strings.TrimSpace(evt.Request.Header.Get("X-Provider"))
		if len(candidates) == 0 {
			return evt.BadRequestError(
				"Nenhuma chave cadastrada no KeyHybrid. Adicione sua chave na interface do KeyHybrid.",
				nil,
			)
		}

		// Obter o modelo solicitado
		requestedModel, _ = payload["model"].(string)

		matchedRecord, cleanModel, provider := resolveAIProvider(
			requestedAlias,
			headerProvider,
			requestedModel,
			candidates,
		)

		if matchedRecord == nil {
			return evt.NotFoundError("Chave ou provedor não encontrado no cofre", nil)
		}
		if scopedTok != nil && (!scopedTok.AllowsNamespace(matchedRecord.GetString("namespace")) || !scopedTok.AllowsAlias(matchedRecord.GetString("alias"))) {
			status = http.StatusForbidden
			return evt.JSON(http.StatusForbidden, map[string]any{"error": "Token sem permissão para a chave selecionada"})
		}

		usedAlias = matchedRecord.GetString("alias")
		usedNamespace = matchedRecord.GetString("namespace")

		secretKey, err := segredoDoRegistro(evt, matchedRecord)
		if err != nil {
			return err
		}
		baseURL := matchedRecord.GetString("base_url")
		defaultModel := matchedRecord.GetString("default_model")

		if secretKey == "" {
			return evt.BadRequestError(
				"Nenhuma chave cadastrada no KeyHybrid. Adicione sua chave na interface do KeyHybrid.",
				nil,
			)
		}

		// Modelo padrão só quando o cliente não mandou nenhum: o pedido explícito nunca é trocado
		if cleanModel == "" {
			if defaultModel != "" {
				cleanModel = defaultModel
			} else if provider == ProviderAnthropic {
				cleanModel = "claude-3-5-sonnet-20241022"
			} else {
				cleanModel = "openrouter/auto"
			}
		}

		// Remover campo interno 'provider' apenas se for string de roteamento do KeyHybrid
		if _, isStr := payload["provider"].(string); isStr {
			delete(payload, "provider")
		}

		targetURL := resolveProviderChatURL(provider, baseURL)
		isStream, _ := payload["stream"].(bool)

		// 1. Tradução específica para Anthropic (/v1/messages)
		if provider == ProviderAnthropic {
			anthropicReq, trErr := translateOpenAIToAnthropic(payload, cleanModel)
			if trErr != nil {
				return evt.BadRequestError("Falha na tradução do payload para Anthropic", trErr)
			}
			reqBytes, mErr := json.Marshal(anthropicReq)
			if mErr != nil {
				return evt.InternalServerError("Falha ao serializar requisição Anthropic", mErr)
			}

			httpReq, rErr := http.NewRequestWithContext(
				evt.Request.Context(),
				http.MethodPost,
				targetURL,
				bytes.NewReader(reqBytes),
			)
			if rErr != nil {
				return evt.InternalServerError("Falha ao criar requisição Anthropic", rErr)
			}
			httpReq.Header.Set("x-api-key", secretKey)
			httpReq.Header.Set("anthropic-version", "2023-06-01")
			httpReq.Header.Set("Content-Type", "application/json")

			upstreamResp, err := v1HTTPClient.Do(httpReq)
			if err != nil {
				return evt.InternalServerError("Erro de conexão com Anthropic", err)
			}
			defer upstreamResp.Body.Close()

			if upstreamResp.StatusCode != http.StatusOK {
				status = upstreamResp.StatusCode
				for k, v := range upstreamResp.Header {
					evt.Response.Header()[k] = v
				}
				evt.Response.WriteHeader(upstreamResp.StatusCode)
				_, _ = io.Copy(evt.Response, upstreamResp.Body)
				return nil
			}

			if isStream {
				status = http.StatusOK
				return pipeAnthropicStreamToOpenAI(evt.Request.Context(), evt.Response, upstreamResp.Body, requestedModel)
			}

			bodyResp, readErr := io.ReadAll(upstreamResp.Body)
			if readErr != nil {
				return evt.InternalServerError("Falha ao ler resposta da Anthropic", readErr)
			}
			var antResp AnthropicResponse
			if err := json.Unmarshal(bodyResp, &antResp); err != nil {
				return evt.InternalServerError("Falha ao decodificar resposta da Anthropic", err)
			}
			openaiResp := translateAnthropicToOpenAI(&antResp, requestedModel)
			status, returnedModel = http.StatusOK, antResp.Model
			return evt.JSON(http.StatusOK, openaiResp)
		}

		// 2. Provedores no padrão OpenAI (OpenAI, Groq, Gemini, OpenRouter)
		if provider == ProviderOpenRouter {
			payload["model"] = requestedModel
		} else {
			payload["model"] = cleanModel
		}

		doUpstream := func(bodyMap map[string]any) (*http.Response, error) {
			forwardBytes, mErr := json.Marshal(bodyMap)
			if mErr != nil {
				return nil, mErr
			}
			httpReq, rErr := http.NewRequestWithContext(
				evt.Request.Context(),
				http.MethodPost,
				targetURL,
				bytes.NewReader(forwardBytes),
			)
			if rErr != nil {
				return nil, rErr
			}
			// Injeta a chave real de forma invisível para o terminal/cliente
			httpReq.Header.Set("Authorization", "Bearer "+secretKey)
			httpReq.Header.Set("Content-Type", "application/json")
			httpReq.Header.Set("HTTP-Referer", "https://keyhybrid.local")
			httpReq.Header.Set("X-Title", "KeyHybrid Vault Gateway")

			return v1HTTPClient.Do(httpReq)
		}

		upstreamResp, err := doUpstream(payload)
		if err != nil {
			return evt.InternalServerError("Erro de conexão com o provedor de IA", err)
		}

		// Status do provedor (404 inclusive) volta ao cliente como veio: trocar de modelo em silêncio é proibido
		defer upstreamResp.Body.Close()

		for k, v := range upstreamResp.Header {
			evt.Response.Header()[k] = v
		}
		evt.Response.WriteHeader(upstreamResp.StatusCode)
		status = upstreamResp.StatusCode

		if isStream {
			flusher, isFlusher := evt.Response.(http.Flusher)
			buf := make([]byte, 1024)
			for {
				n, readErr := upstreamResp.Body.Read(buf)
				if n > 0 {
					if _, writeErr := evt.Response.Write(buf[:n]); writeErr != nil {
						break
					}
					if isFlusher {
						flusher.Flush()
					}
				}
				if readErr != nil {
					break
				}
			}
			return nil
		}

		// Sem streaming o corpo é lido inteiro para extrair só o campo "model" do log
		respBody, err := io.ReadAll(upstreamResp.Body)
		returnedModel = modelFromBody(respBody)
		if _, wErr := evt.Response.Write(respBody); err == nil {
			err = wErr
		}
		return err
	}
}
