package main

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

var (
	aliasRe      = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	authHeaderRe = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)
	envNameRe    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	namespaceRe  = regexp.MustCompile(`^[A-Za-z0-9._/-]{1,128}$`)
)

// ServerConfig agrupa as opções de transporte e segurança em modo servidor/multi-app.
type ServerConfig struct {
	UnixSocket          string
	AllowedHosts        []string
	RequireScopedTokens bool
	RemoteMinimal       bool // #105: pedido que não é local só alcança /proxy, /v1, a listagem e o health; os três primeiros só com kh_st_
	TLSCert             string
	TLSKey              string
	TLSClientCA         string
}

func homeDir() string {
	if h := os.Getenv("KEYHYBRID_HOME"); h != "" {
		return h
	}
	if h := os.Getenv("HOME"); h != "" {
		return h
	}
	if h := os.Getenv("USERPROFILE"); h != "" {
		return h
	}
	if h, err := os.UserHomeDir(); err == nil && h != "" {
		return h
	}
	return "."
}

func isAllowedAuthHeader(h string) bool {
	if !authHeaderRe.MatchString(h) {
		return false
	}
	lh := strings.ToLower(strings.TrimSpace(h))
	switch lh {
	case "host", "content-length", "transfer-encoding", "connection", "te", "trailer",
		"upgrade", "content-encoding", "expect", "forwarded":
		return false
	}
	if strings.HasPrefix(lh, "proxy-") || strings.HasPrefix(lh, "x-forwarded-") || strings.HasPrefix(lh, "x-keyhybrid-") {
		return false
	}
	return true
}

func isSafeHeaderValue(v string) bool {
	return !strings.ContainsAny(v, "\r\n\x00")
}

func validateNamespace(raw string) (string, error) {
	ns := strings.TrimSpace(raw)
	if ns == "" {
		return "", nil
	}
	ns = strings.Trim(ns, "/")
	if ns == "" {
		return "", errors.New("namespace inválido")
	}
	if !namespaceRe.MatchString(ns) || strings.Contains(ns, "//") || strings.Contains(ns, "..") {
		return "", errors.New("namespace inválido: use letras, números, ponto, traço, sublinhado ou / (sem ..)")
	}
	for _, seg := range strings.Split(ns, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", errors.New("namespace inválido")
		}
	}
	return ns, nil
}

// Origens do WebView (Tauri) e da interface local; qualquer outra leva 403
var allowedOrigins = map[string]bool{
	"tauri://localhost":       true,
	"http://tauri.localhost":  true,
	"https://tauri.localhost": true,
	"http://localhost:1420":   true,
	"http://127.0.0.1:1420":   true,
}

// rotaPermitida diz se o caminho é do gateway: /api/keyhybrid/*, /v1/*, /proxy/*, o chat
// legado /api/ai/proxy/chat e o /api/health do healthcheck do container.
//
// A rota liberada precisa estar também no caminho como chegou (cru): o roteador separa os segmentos antes de decodificar,
// então em /api/collections/x/..%2F..%2F..%2Fv1%2Fy ele casa a rota nativa e o path.Clean, sozinho, veria /v1/y.
func rotaPermitida(p string) bool {
	cru := p
	p = path.Clean("/" + p)
	switch p {
	case "/v1", "/api/health", "/api/ai/proxy/chat":
		return p == strings.TrimSuffix(cru, "/")
	}
	for _, prefixo := range []string{"/api/keyhybrid/", "/v1/", "/proxy/"} {
		if strings.HasPrefix(p, prefixo) {
			return strings.HasPrefix(cru, prefixo)
		}
	}
	return false
}

func isUnixSocketRequest(r *http.Request) bool {
	if r == nil {
		return false
	}
	if addr, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok && addr != nil && addr.Network() == "unix" {
		return true
	}
	return false
}

func normalizeHostName(host string) string {
	name := strings.TrimSpace(host)
	if h, _, err := net.SplitHostPort(name); err == nil {
		name = h
	}
	name = strings.Trim(name, "[]")
	return strings.ToLower(name)
}

// Barra DNS rebinding: o Host precisa ser loopback
func hostAllowed(host string) bool {
	name := normalizeHostName(host)
	return name == "127.0.0.1" || name == "localhost" || name == "::1"
}

func hostAllowedWithExtras(host string, extras []string) bool {
	if hostAllowed(host) {
		return true
	}
	name := normalizeHostName(host)
	if name == "" {
		return false
	}
	for _, extra := range extras {
		norm := normalizeHostName(extra)
		if norm == "" || norm == "*" {
			continue
		}
		if name == norm {
			return true
		}
	}
	return false
}

func requestHostAllowed(r *http.Request, cfg ServerConfig) bool {
	if isUnixSocketRequest(r) {
		return true
	}
	return hostAllowedWithExtras(r.Host, cfg.AllowedHosts)
}

// Cabeçalhos que proxy reverso e túnel acrescentam ao repassar um pedido de fora
var cabecalhosDeEncaminhamento = map[string]bool{
	"forwarded": true, "via": true, "x-real-ip": true, "true-client-ip": true, "cf-connecting-ip": true,
}

// pedidoLocal diz se o pedido nasceu na máquina do gateway: Host loopback, nenhum cabeçalho de encaminhamento e
// Unix socket ou par TCP loopback. Proxy reverso na mesma máquina também chega de 127.0.0.1 (ou pelo socket): o que o
// denuncia é o Host de fora ou o cabeçalho que ele acrescenta. Na dúvida o pedido é de fora.
// Limite: um encaminhador que não acrescenta cabeçalho (túnel TCP, proxy sem X-Forwarded-For) repassa o Host que o
// cliente escolher, e o pedido de fora com Host loopback passa por local. Está no SECURITY.md.
func pedidoLocal(r *http.Request) bool {
	if r == nil || !hostAllowed(r.Host) {
		return false
	}
	for k := range r.Header {
		if lk := strings.ToLower(k); cabecalhosDeEncaminhamento[lk] || strings.HasPrefix(lk, "x-forwarded-") {
			return false
		}
	}
	if isUnixSocketRequest(r) {
		return true
	}
	par, err := netip.ParseAddrPort(r.RemoteAddr)
	return err == nil && par.Addr().Unmap().IsLoopback()
}

// rotaRemotaPermitida é a superfície do --remote-minimal para quem vem de fora: /proxy, /v1, health e a listagem
// (GET /api/keyhybrid/keys). Cadastro, tokens, auditoria, eventos, aprovações, /reveal e o chat legado ficam só locais.
// Como em rotaPermitida, a rota liberada precisa estar no caminho cru: /api/keyhybrid/tokens/..%2F..%2F..%2Fv1%2Fx não passa.
func rotaRemotaPermitida(metodo, p string) bool {
	cru := p
	p = path.Clean("/" + p)
	if p == strings.TrimSuffix(cru, "/") {
		switch p {
		case "/v1", "/api/health", "/api/keyhybrid/health":
			return true
		case "/api/keyhybrid/keys":
			return metodo == http.MethodGet
		}
	}
	for _, prefixo := range []string{"/v1/", "/proxy/"} {
		if strings.HasPrefix(p, prefixo) {
			return strings.HasPrefix(cru, prefixo)
		}
	}
	return false
}

// soEscopado: modo estrito, ou pedido de fora no --remote-minimal. Nos dois o token local e o Bearer kh-<alias> não valem.
func soEscopado(cfg ServerConfig, r *http.Request) bool {
	return cfg.RequireScopedTokens || (cfg.RemoteMinimal && !pedidoLocal(r))
}

func originAllowed(origin, host string) bool {
	return allowedOrigins[origin] || origin == "http://"+host
}

func originAllowedWithConfig(origin, host string, cfg ServerConfig) bool {
	if originAllowed(origin, host) {
		return true
	}
	if host != "" && (cfg.TLSCert != "" || len(cfg.AllowedHosts) > 0) {
		return origin == "https://"+host
	}
	return false
}

// No serviço de sistema o token de uso mora fora do KEYHYBRID_HOME (ex.: /run/keyhybrid/cli.token), legível pelo grupo do serviço
func cliTokenPath() string {
	if p := strings.TrimSpace(os.Getenv("KEYHYBRID_CLI_TOKEN_FILE")); p != "" {
		return p
	}
	return filepath.Join(homeDir(), ".keyhybrid", ".cli.token")
}

// Token só do /reveal, do kh run e do vault-dump/vault-apply (#44): o .cli.token do proxy não revela segredo
func revealTokenPath() string {
	return filepath.Join(homeDir(), ".keyhybrid", ".reveal.token")
}

// Token local de 32 bytes em hex: rotacionado a cada boot do gateway (KH-12).
// Quem não lê o arquivo do token (~/.keyhybrid, ou KEYHYBRID_CLI_TOKEN_FILE no serviço) não usa o cofre por HTTP.
func loadOrCreateCLIToken() string {
	path := cliTokenPath()
	if strings.TrimSpace(os.Getenv("KEYHYBRID_CLI_TOKEN_FILE")) != "" {
		tok := os.Getenv("KEYHYBRID_FORCE_TOKEN")
		if len(tok) != 64 {
			tok = novoTokenLocal()
		}
		if err := gravarTokenDoGrupo(path, tok); err != nil {
			log.Fatal("[KeyHybrid] ", err)
		}
		return tok
	}
	if force := os.Getenv("KEYHYBRID_FORCE_TOKEN"); len(force) == 64 {
		_ = os.MkdirAll(filepath.Dir(path), 0700)
		_ = os.WriteFile(path, []byte(force), 0600)
		return force
	}
	return rotacionarToken(path)
}

// Rotacionado no mesmo boot que o .cli.token, sempre aleatório
func loadOrCreateRevealToken() string {
	return rotacionarToken(revealTokenPath())
}

func rotacionarToken(path string) string {
	_ = os.MkdirAll(filepath.Dir(path), 0700)
	tok := novoTokenLocal()
	if err := os.WriteFile(path, []byte(tok), 0600); err != nil {
		log.Fatal("[KeyHybrid] falha ao gravar token local: ", err)
	}
	return tok
}

func novoTokenLocal() string {
	raw := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, raw); err != nil {
		log.Fatal("[KeyHybrid] falha ao gerar token local: ", err) // nunca semente fixa
	}
	return hex.EncodeToString(raw)
}

// temporário + rename troca um link plantado no caminho em vez de segui-lo, e o 0640 vai no handle (fchmod não sofre o umask) antes de o arquivo aparecer
func gravarTokenDoGrupo(path, tok string) error {
	// dentro do KEYHYBRID_HOME ficam a chave mestra, o cofre e o token de revelação: o rename os trocaria
	// caminho relativo precisa virar absoluto: o Rel com base absoluta e dir relativo falha e pularia a trava
	dir, err := filepath.Abs(filepath.Dir(path))
	if err == nil {
		dir, err = filepath.EvalSymlinks(dir)
	}
	if err != nil {
		return fmt.Errorf("falha ao gravar o token de uso do serviço em %s: %w", path, err)
	}
	base, _ := filepath.Abs(filepath.Join(homeDir(), ".keyhybrid"))
	if resolved, err := filepath.EvalSymlinks(base); err == nil {
		base = resolved
	}
	if rel, err := filepath.Rel(base, dir); err != nil || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))) {
		return fmt.Errorf("KEYHYBRID_CLI_TOKEN_FILE=%s fica dentro de %s, onde moram a chave mestra selada, o cofre e o token de revelação; use um caminho fora dela (ex.: /run/keyhybrid/cli.token)", path, base)
	}
	var tmp string
	f, err := os.CreateTemp(dir, ".cli.token.tmp-*")
	if err == nil {
		tmp = f.Name()
		err = f.Chmod(0640)
		if err == nil {
			_, err = f.WriteString(tok)
		}
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err == nil {
			err = os.Rename(f.Name(), path)
		}
	}
	if err != nil {
		if tmp != "" {
			_ = os.Remove(tmp)
		}
		return fmt.Errorf("falha ao gravar o token de uso do serviço em %s: %w", path, err)
	}
	return nil
}

// Só o cabeçalho próprio, em tempo constante; Authorization e X-KeyHybrid-Token não valem aqui
func revealTokenValid(r *http.Request, token string) bool {
	got := r.Header.Get("X-KeyHybrid-Reveal-Token")
	return token != "" && subtle.ConstantTimeCompare([]byte(got), []byte(token)) == 1
}

// canalDoApp exige o token de revelação no cabeçalho próprio e nenhum Origin. Prova só a posse do .reveal.token: o kh run e o kh token create também o enviam.
// Passam por aqui o escopo reveal no POST /tokens e o detail do GET /audit.
func canalDoApp(r *http.Request, revealToken string) bool {
	return revealTokenValid(r, revealToken) && r.Header.Get("Origin") == ""
}

func tokenValid(r *http.Request, token string) bool {
	if token == "" {
		return false
	}
	got := r.Header.Get("X-KeyHybrid-Token")
	if subtle.ConstantTimeCompare([]byte(got), []byte(token)) == 1 {
		return true
	}
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if strings.HasPrefix(strings.ToLower(auth), "bearer ") {
		bearerTok := strings.TrimSpace(auth[7:])
		if subtle.ConstantTimeCompare([]byte(bearerTok), []byte(token)) == 1 {
			return true
		}
	}
	return false
}

// extractRequestToken extrai o token explícito (X-KeyHybrid-Token ou Bearer que não seja kh-<alias>).
func extractRequestToken(r *http.Request) string {
	if got := strings.TrimSpace(r.Header.Get("X-KeyHybrid-Token")); got != "" {
		return got
	}
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if strings.HasPrefix(strings.ToLower(auth), "bearer ") {
		bearer := strings.TrimSpace(auth[7:])
		if !strings.HasPrefix(strings.ToLower(bearer), "kh-") {
			return bearer
		}
	}
	return ""
}

func tokenIDOf(tok *ServiceToken) string {
	if tok == nil {
		return ""
	}
	return tok.ID
}

// authorizeRequest autentica token local (.cli.token / .reveal.token) ou scoped token (kh_st_*).
func authorizeRequest(
	app core.App,
	r *http.Request,
	cliToken, revealToken string,
	allowCLIToken bool,
	acceptedScopes ...string,
) (actor string, scopedTok *ServiceToken, status int, msg string) {
	if revealToken != "" && revealTokenValid(r, revealToken) {
		return "local-reveal", nil, 0, ""
	}
	if allowCLIToken && tokenValid(r, cliToken) {
		return "local-cli", nil, 0, ""
	}
	candidate := extractRequestToken(r)
	if strings.HasPrefix(candidate, scopedTokenPrefix) {
		stTok, st, errMsg := authenticateScopedToken(app, candidate)
		if st != 0 {
			return "scoped-token", nil, st, errMsg
		}
		allowedScope := false
		for _, s := range acceptedScopes {
			if stTok.HasScope(s) {
				allowedScope = true
				break
			}
		}
		if !allowedScope {
			return "scoped-token:" + stTok.Name, stTok, http.StatusForbidden, "Token sem escopo permitido para esta operação"
		}
		return "scoped-token:" + stTok.Name, stTok, 0, ""
	}
	return "anonymous", nil, http.StatusUnauthorized, "Token inválido ou ausente"
}

// tokenNoCabecalhoDoAlias aceita o kh_st_ no cabeçalho de autenticação do próprio alias (ex.: x-api-key,
// x-goog-api-key), onde alguns SDKs põem a chave. Navegador não usa este caminho e o .cli.token nunca vale aqui.
func tokenNoCabecalhoDoAlias(app core.App, r *http.Request, alias string) (actor string, scopedTok *ServiceToken, status int, msg string) {
	if r.Header.Get("Origin") != "" || r.Header.Get("Sec-Fetch-Site") != "" {
		return "anonymous", nil, http.StatusForbidden, "Token no cabeçalho do provedor não vale para navegador"
	}
	recs, err := app.FindAllRecords("vault_keys")
	if err != nil {
		log.Printf("[KeyHybrid] proxy: falha ao ler o cofre para o token no cabeçalho do alias %q: %v\n", alias, err)
		return "anonymous", nil, http.StatusInternalServerError, "Falha ao consultar o cofre"
	}
	for _, rec := range recs {
		if !isServiceKey(rec) || !strings.EqualFold(rec.GetString("alias"), alias) {
			continue
		}
		name, prefix := rec.GetString("auth_header"), rec.GetString("auth_prefix")
		v := strings.TrimSpace(r.Header.Get(name))
		if len(v) < len(prefix) || !strings.EqualFold(v[:len(prefix)], prefix) {
			continue
		}
		candidate := strings.TrimSpace(v[len(prefix):])
		if !strings.HasPrefix(candidate, scopedTokenPrefix) {
			continue
		}
		r.Header.Del(name) // o token não segue ao provedor; o forward põe a chave real no cabeçalho do registro resolvido
		stTok, st, errMsg := authenticateScopedToken(app, candidate)
		if st != 0 {
			return "scoped-token", nil, st, errMsg
		}
		if !stTok.HasScope("proxy") {
			return "scoped-token:" + stTok.Name, stTok, http.StatusForbidden, "Token sem escopo permitido para esta operação"
		}
		return "scoped-token:" + stTok.Name, stTok, 0, ""
	}
	return "anonymous", nil, http.StatusUnauthorized, "Token inválido ou ausente"
}

// Autoriza uma chamada /v1/*. Devolve o alias pedido ("" = chave ativa) ou status+corpo do erro.
// Modo padrão: "Bearer kh-<alias>" de alias de IA existente (ou kh-default) dispensa o token local,
// por compatibilidade com clientes OpenAI; modo estrito (--require-scoped-tokens) desativa o bypass
// e exige kh_st_* válido com escopo v1.
func v1Auth(r *http.Request, token string, aiRecs []*core.Record) (alias string, status int, body map[string]any) {
	a, _, st, errBody := v1AuthWithConfig(r, nil, token, aiRecs, ServerConfig{})
	return a, st, errBody
}

func v1AuthWithConfig(
	r *http.Request,
	app core.App,
	cliToken string,
	aiRecs []*core.Record,
	cfg ServerConfig,
) (alias string, scopedTok *ServiceToken, status int, body map[string]any) {
	var requestedAlias string
	hasKhAlias := false
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if strings.HasPrefix(strings.ToLower(auth), "bearer ") {
		bearer := strings.ToLower(strings.TrimSpace(auth[7:]))
		if a, ok := strings.CutPrefix(bearer, "kh-"); ok {
			hasKhAlias = true
			requestedAlias = a
		}
	}

	candidate := extractRequestToken(r)

	// Modo estrito multi-app (ou pedido de fora no --remote-minimal): desativa bypass kh-<alias>, nunca lista aliases no 404, exige kh_st_* com escopo v1
	if soEscopado(cfg, r) {
		if !strings.HasPrefix(candidate, scopedTokenPrefix) {
			return "", nil, http.StatusUnauthorized, map[string]any{
				"message": "Modo estrito ativo: informe um scoped token kh_st_* válido com escopo v1",
			}
		}
		tok, st, errMsg := authenticateScopedToken(app, candidate)
		if st != 0 {
			return "", nil, st, map[string]any{"error": errMsg}
		}
		if !tok.HasScope("v1") {
			return "", tok, http.StatusForbidden, map[string]any{
				"error": "Token sem escopo v1",
			}
		}
		if hasKhAlias {
			if strings.EqualFold(strings.TrimSpace(requestedAlias), "default") {
				return "", tok, 0, nil
			}
			if !tok.AllowsAlias(requestedAlias) {
				return "", tok, http.StatusForbidden, map[string]any{
					"error": "Token sem permissão para o alias solicitado",
				}
			}
			a, vSt, vBody := v1AliasWithList(requestedAlias, aiRecs, false)
			return a, tok, vSt, vBody
		}
		return "", tok, 0, nil
	}

	// Modo padrão: também aceita scoped token kh_st_* se fornecido explicitamente
	if strings.HasPrefix(candidate, scopedTokenPrefix) {
		tok, st, errMsg := authenticateScopedToken(app, candidate)
		if st != 0 {
			return "", nil, st, map[string]any{"error": errMsg}
		}
		if !tok.HasScope("v1") {
			return "", tok, http.StatusForbidden, map[string]any{"error": "Token sem escopo v1"}
		}
		if hasKhAlias {
			if strings.EqualFold(strings.TrimSpace(requestedAlias), "default") {
				return "", tok, 0, nil
			}
			if !tok.AllowsAlias(requestedAlias) {
				return "", tok, http.StatusForbidden, map[string]any{"error": "Token sem permissão para o alias solicitado"}
			}
			a, vSt, vBody := v1AliasWithList(requestedAlias, aiRecs, true)
			return a, tok, vSt, vBody
		}
		return "", tok, 0, nil
	}

	if hasKhAlias {
		a, vSt, vBody := v1Alias(requestedAlias, aiRecs)
		return a, nil, vSt, vBody
	}
	if !tokenValid(r, cliToken) {
		return "", nil, http.StatusUnauthorized, map[string]any{
			"message": "Informe Authorization: Bearer kh-<alias> de uma chave cadastrada ou o X-KeyHybrid-Token",
		}
	}
	return "", nil, 0, nil
}

// Confere um alias explícito: "default" é a chave ativa; alias de IA inexistente dá 404 com a lista.
func v1Alias(a string, aiRecs []*core.Record) (string, int, map[string]any) {
	return v1AliasWithList(a, aiRecs, true)
}

func v1AliasWithList(a string, aiRecs []*core.Record, includeAliases bool) (string, int, map[string]any) {
	a = strings.ToLower(strings.TrimSpace(a))
	if a == "default" {
		return "", 0, nil
	}
	aliases := []string{}
	for _, rec := range aiRecs {
		if strings.EqualFold(rec.GetString("alias"), a) {
			return a, 0, nil
		}
		aliases = append(aliases, rec.GetString("alias"))
	}
	body := map[string]any{
		"error": "alias " + a + " não cadastrado no KeyHybrid",
	}
	if includeAliases {
		body["aliases"] = aliases
	}
	return "", http.StatusNotFound, body
}

// Base de chave de serviço: só https, sem usuário, query nem fragmento; barra final removida
func validateServiceBaseURL(raw string) (string, error) {
	base := strings.TrimRight(strings.TrimSpace(raw), "/")
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return "", errors.New("URL base deve começar com https:// e ter um host")
	}
	if u.User != nil || strings.ContainsAny(base, "?#") || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("URL base não pode ter usuário, senha, query ou fragmento")
	}
	lowPath := strings.ToLower(u.EscapedPath())
	if strings.Contains(lowPath, "%2f") || strings.Contains(lowPath, "%2e") ||
		strings.Contains(lowPath, "%5c") || strings.Contains(lowPath, "%00") {
		return "", errors.New("URL base não pode conter caracteres codificados no path")
	}
	if u.Path != "" {
		cleaned := path.Clean(u.Path)
		if cleaned != u.Path && cleaned != u.Path+"/" {
			return "", errors.New("URL base possui caminho inválido ou não canônico")
		}
	}
	return base, nil
}
