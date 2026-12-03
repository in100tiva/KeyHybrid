package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"text/tabwriter"
	"time"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

const (
	scopedTokenPrefix = "kh_st_"
	recordIDAlphabet  = "abcdefghijklmnopqrstuvwxyz0123456789"
)

var validTokenScopes = map[string]bool{
	"list":   true,
	"proxy":  true,
	"v1":     true,
	"reveal": true,
	"write":  true,
}

// Escopo reveal só é criado com o token de revelação: a comparação ignora caixa e espaços, como a validação.
func temEscopoReveal(scopes []string) bool {
	return slices.ContainsFunc(scopes, func(s string) bool {
		return strings.EqualFold(strings.TrimSpace(s), "reveal")
	})
}

// ServiceToken representa um token escopado persistido (apenas por hash) em service_tokens.
type ServiceToken struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	Scopes       []string `json:"scopes"`
	Namespaces   []string `json:"namespaces"`
	Aliases      []string `json:"aliases"`
	ExpiresAt    string   `json:"expires_at,omitempty"`
	RevokedAt    string   `json:"revoked_at,omitempty"`
	RateLimitRPM int      `json:"rate_limit_rpm"`
	CreatedAt    string   `json:"created_at,omitempty"`
	CreatedBy    string   `json:"created_by,omitempty"`
}

func (t *ServiceToken) HasScope(scope string) bool {
	if t == nil {
		return false
	}
	for _, s := range t.Scopes {
		if strings.EqualFold(s, scope) {
			return true
		}
	}
	return false
}

func (t *ServiceToken) AllowsNamespace(ns string) bool {
	if t == nil {
		return false
	}
	for _, allowed := range t.Namespaces {
		if allowed == "*" || strings.EqualFold(allowed, ns) {
			return true
		}
	}
	return false
}

func (t *ServiceToken) AllowsAlias(alias string) bool {
	if t == nil {
		return false
	}
	for _, allowed := range t.Aliases {
		if allowed == "*" || strings.EqualFold(allowed, alias) {
			return true
		}
	}
	return false
}

func (t *ServiceToken) Allows(scope, ns, alias string) bool {
	return t.HasScope(scope) && t.AllowsNamespace(ns) && t.AllowsAlias(alias)
}

// Limitador de taxa por janela deslizante de 60 segundos em memória por token_id.
type tokenRateLimiter struct {
	mu      sync.Mutex
	buckets map[string][]time.Time
}

var globalTokenLimiter = &tokenRateLimiter{
	buckets: map[string][]time.Time{},
}

func (l *tokenRateLimiter) allow(tokenID string, rpm int, now time.Time) bool {
	if rpm <= 0 {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	cutoff := now.Add(-time.Minute)
	entries := l.buckets[tokenID]
	keep := entries[:0]
	for _, ts := range entries {
		if ts.After(cutoff) {
			keep = append(keep, ts)
		}
	}
	if len(keep) >= rpm {
		l.buckets[tokenID] = keep
		return false
	}
	keep = append(keep, now)
	l.buckets[tokenID] = keep
	return true
}

func (l *tokenRateLimiter) reset(tokenID string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if tokenID == "" {
		clear(l.buckets)
		return
	}
	delete(l.buckets, tokenID)
}

func generateRecordID() (string, error) {
	buf := make([]byte, 15)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return "", err
	}
	out := make([]byte, 15)
	for i, b := range buf {
		out[i] = recordIDAlphabet[int(b)%len(recordIDAlphabet)]
	}
	return string(out), nil
}

func generateScopedToken(id string) (plain string, hashHex string, err error) {
	raw := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, raw); err != nil {
		return "", "", err
	}
	plain = scopedTokenPrefix + id + "_" + hex.EncodeToString(raw)
	return plain, sha256Hex(plain), nil
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func isScopedTokenFormat(raw string) bool {
	_, ok := parseScopedTokenID(raw)
	return ok
}

func parseScopedTokenID(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	rest, ok := strings.CutPrefix(raw, scopedTokenPrefix)
	if !ok {
		return "", false
	}
	id, sec, ok := strings.Cut(rest, "_")
	if !ok || len(id) != 15 || len(sec) != 32 {
		return "", false
	}
	for i := 0; i < len(id); i++ {
		if !strings.ContainsRune(recordIDAlphabet, rune(id[i])) {
			return "", false
		}
	}
	if _, err := hex.DecodeString(sec); err != nil {
		return "", false
	}
	return id, true
}

// Coleção SQLite service_tokens no bootstrap.
func vincularBootstrapServiceTokens(app core.App) {
	app.OnBootstrap().BindFunc(func(e *core.BootstrapEvent) error {
		if err := e.Next(); err != nil {
			return err
		}
		existente, err := app.FindCollectionByNameOrId("service_tokens")
		if err != nil {
			log.Println("[KeyHybrid] Criando coleção 'service_tokens'...")
			col := core.NewBaseCollection("service_tokens")
			col.Fields.Add(&core.TextField{Name: "name", Required: true})
			col.Fields.Add(&core.TextField{Name: "token_hash", Required: true, Hidden: true})
			col.Fields.Add(&core.JSONField{Name: "scopes"})
			col.Fields.Add(&core.JSONField{Name: "namespaces"})
			col.Fields.Add(&core.JSONField{Name: "aliases"})
			col.Fields.Add(&core.TextField{Name: "expires_at"})
			col.Fields.Add(&core.TextField{Name: "revoked_at"})
			col.Fields.Add(&core.NumberField{Name: "rate_limit_rpm", OnlyInt: true})
			col.Fields.Add(&core.TextField{Name: "created_at"})
			col.Fields.Add(&core.TextField{Name: "created_by"})
			col.AddIndex("idx_service_tokens_hash", true, "token_hash", "")
			if err := app.Save(col); err != nil {
				log.Printf("[KeyHybrid] Erro ao criar coleção service_tokens: %v\n", err)
			}
		} else if existente.Fields.GetByName("created_by") == nil {
			existente.Fields.Add(&core.TextField{Name: "created_by"})
			if err := app.Save(existente); err != nil {
				return fmt.Errorf("service_tokens: falha ao migrar created_by: %w", err)
			}
		}
		if _, err := revogarTokensRevealAntigos(app); err != nil {
			return fmt.Errorf("revogar tokens reveal antigos: %w", err)
		}
		return nil
	})
}

// Tokens com escopo reveal que não nasceram com o .reveal.token (created_by != local-reveal) são revogados.
// Roda a cada boot: depois da primeira passada não sobra nenhum para revogar.
func revogarTokensRevealAntigos(app core.App) (int, error) {
	recs, err := app.FindAllRecords("service_tokens")
	if err != nil {
		return 0, err
	}
	revogados := 0
	agora := time.Now().UTC().Format(time.RFC3339)
	for _, rec := range recs {
		if strings.TrimSpace(rec.GetString("revoked_at")) != "" || rec.GetString("created_by") == "local-reveal" {
			continue
		}
		if !temEscopoReveal(getRecordStringSlice(rec, "scopes")) {
			continue
		}
		rec.Set("revoked_at", agora)
		if err := app.Save(rec); err != nil {
			return revogados, err
		}
		log.Printf("[KeyHybrid] AVISO: token escopado %s (%q, criado em %s) com escopo reveal revogado: nasceu sem o token de revelação; recrie com kh token create --scopes reveal na máquina do gateway (token de revelação pelo stdin)\n", rec.Id, rec.GetString("name"), rec.GetString("created_at"))
		revogados++
	}
	return revogados, nil
}

func getRecordStringSlice(rec *core.Record, field string) []string {
	raw := strings.TrimSpace(rec.GetString(field))
	if raw == "" || raw == "null" {
		return nil
	}
	var out []string
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil
	}
	return out
}

func recordToServiceToken(rec *core.Record) *ServiceToken {
	return &ServiceToken{
		ID:           rec.Id,
		Name:         rec.GetString("name"),
		Scopes:       getRecordStringSlice(rec, "scopes"),
		Namespaces:   getRecordStringSlice(rec, "namespaces"),
		Aliases:      getRecordStringSlice(rec, "aliases"),
		ExpiresAt:    rec.GetString("expires_at"),
		RevokedAt:    rec.GetString("revoked_at"),
		RateLimitRPM: int(rec.GetFloat("rate_limit_rpm")),
		CreatedAt:    rec.GetString("created_at"),
		CreatedBy:    rec.GetString("created_by"),
	}
}

func authenticateScopedToken(app core.App, raw string) (*ServiceToken, int, string) {
	if app == nil {
		return nil, http.StatusUnauthorized, "token escopado inválido"
	}
	id, ok := parseScopedTokenID(raw)
	if !ok {
		return nil, http.StatusUnauthorized, "token escopado inválido"
	}
	rec, err := app.FindRecordById("service_tokens", id)
	if err != nil || rec == nil {
		return nil, http.StatusUnauthorized, "token escopado inválido"
	}
	expectedHash := rec.GetString("token_hash")
	gotHash := sha256Hex(strings.TrimSpace(raw))
	if expectedHash == "" || subtle.ConstantTimeCompare([]byte(gotHash), []byte(expectedHash)) != 1 {
		return nil, http.StatusUnauthorized, "token escopado inválido"
	}
	if strings.TrimSpace(rec.GetString("revoked_at")) != "" {
		return nil, http.StatusUnauthorized, "token revogado"
	}
	if expStr := strings.TrimSpace(rec.GetString("expires_at")); expStr != "" {
		exp, err := time.Parse(time.RFC3339Nano, expStr)
		if err != nil || !time.Now().UTC().Before(exp) {
			return nil, http.StatusUnauthorized, "token expirado"
		}
	}
	rpm := int(rec.GetFloat("rate_limit_rpm"))
	if !globalTokenLimiter.allow(rec.Id, rpm, time.Now()) {
		return nil, http.StatusTooManyRequests, "limite de requisições por minuto excedido"
	}
	return recordToServiceToken(rec), 0, ""
}

type tokenCreateRequest struct {
	Name         string   `json:"name"`
	Scopes       []string `json:"scopes"`
	Namespaces   []string `json:"namespaces"`
	Aliases      []string `json:"aliases"`
	ExpiresAt    string   `json:"expires_at"`
	RateLimitRPM int      `json:"rate_limit_rpm"`
}

func validateTokenCreateRequest(req *tokenCreateRequest) error {
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" || len(req.Name) > 128 {
		return errors.New("nome do token é obrigatório (até 128 caracteres)")
	}
	if len(req.Scopes) == 0 {
		return errors.New("informe ao menos um escopo (list, proxy, v1, reveal, write)")
	}
	var cleanScopes []string
	for _, s := range req.Scopes {
		s = strings.ToLower(strings.TrimSpace(s))
		if !validTokenScopes[s] {
			return fmt.Errorf("escopo inválido %q (use: list, proxy, v1, reveal, write)", s)
		}
		if !slices.Contains(cleanScopes, s) {
			cleanScopes = append(cleanScopes, s)
		}
	}
	req.Scopes = cleanScopes

	if req.Namespaces == nil {
		req.Namespaces = []string{"*"}
	} else if len(req.Namespaces) == 0 {
		return errors.New("namespaces não pode ser vazio (omita ou use [\"*\"])")
	} else {
		var cleanNS []string
		for _, ns := range req.Namespaces {
			ns = strings.TrimSpace(ns)
			if ns != "*" && ns != "" {
				norm, err := validateNamespace(ns)
				if err != nil {
					return err
				}
				ns = norm
			}
			if !slices.Contains(cleanNS, ns) {
				cleanNS = append(cleanNS, ns)
			}
		}
		req.Namespaces = cleanNS
	}

	if req.Aliases == nil {
		req.Aliases = []string{"*"}
	} else if len(req.Aliases) == 0 {
		return errors.New("aliases não pode ser vazio (omita ou use [\"*\"])")
	} else {
		var cleanAliases []string
		for _, a := range req.Aliases {
			a = strings.TrimSpace(a)
			if a != "*" {
				if !aliasRe.MatchString(a) || strings.Trim(a, ".") == "" {
					return fmt.Errorf("alias inválido no token: %q", a)
				}
			}
			if !slices.ContainsFunc(cleanAliases, func(x string) bool { return strings.EqualFold(x, a) }) {
				cleanAliases = append(cleanAliases, a)
			}
		}
		req.Aliases = cleanAliases
	}

	req.ExpiresAt = strings.TrimSpace(req.ExpiresAt)
	if req.ExpiresAt != "" {
		t, err := time.Parse(time.RFC3339Nano, req.ExpiresAt)
		if err != nil {
			return errors.New("expires_at deve estar em formato RFC3339")
		}
		req.ExpiresAt = t.UTC().Format(time.RFC3339)
	}
	if req.RateLimitRPM < 0 {
		return errors.New("rate_limit_rpm não pode ser negativo")
	}
	return nil
}

func bindTokenRoutes(app core.App, cliToken, revealToken string, regGET func(string, func(*core.RequestEvent) error), regPOST func(string, func(*core.RequestEvent) error), regDELETE func(string, func(*core.RequestEvent) error)) {
	regGET("/api/keyhybrid/tokens", func(evt *core.RequestEvent) error {
		if !tokenValid(evt.Request, cliToken) {
			recordAudit(app, evt, "anonymous", "", "tokens.list", "", "", http.StatusUnauthorized)
			return evt.UnauthorizedError("Token local inválido", nil)
		}
		recs, err := app.FindAllRecords("service_tokens")
		if err != nil {
			return evt.JSON(http.StatusOK, []*ServiceToken{})
		}
		out := make([]*ServiceToken, 0, len(recs))
		for _, rec := range recs {
			out = append(out, recordToServiceToken(rec))
		}
		recordAudit(app, evt, "local-cli", "", "tokens.list", "", "", http.StatusOK)
		return evt.JSON(http.StatusOK, out)
	})

	regPOST("/api/keyhybrid/tokens", func(evt *core.RequestEvent) error {
		if !tokenValid(evt.Request, cliToken) {
			recordAudit(app, evt, "anonymous", "", "tokens.create", "", "", http.StatusUnauthorized)
			return evt.UnauthorizedError("Token local inválido", nil)
		}
		evt.Request.Body = http.MaxBytesReader(evt.Response, evt.Request.Body, 64<<10)
		var req tokenCreateRequest
		if err := evt.BindBody(&req); err != nil {
			return evt.BadRequestError("JSON inválido", err)
		}
		// Trava antes da validação: escopo reveal exige o .reveal.token no cabeçalho próprio
		actor := "local-cli"
		if temEscopoReveal(req.Scopes) {
			if !revealTokenValid(evt.Request, revealToken) || evt.Request.Header.Get("Origin") != "" {
				recordAudit(app, evt, "local-cli", "", "tokens.create", "", "", http.StatusForbidden)
				return evt.ForbiddenError("O escopo reveal exige também o token de revelação (X-KeyHybrid-Reveal-Token)", nil)
			}
			actor = "local-reveal"
		}
		if err := validateTokenCreateRequest(&req); err != nil {
			return evt.BadRequestError(err.Error(), nil)
		}
		col, err := app.FindCollectionByNameOrId("service_tokens")
		if err != nil {
			return evt.InternalServerError("Coleção service_tokens não encontrada", err)
		}
		id, err := generateRecordID()
		if err != nil {
			return evt.InternalServerError("Falha ao gerar ID do token", err)
		}
		plainToken, hashHex, err := generateScopedToken(id)
		if err != nil {
			return evt.InternalServerError("Falha ao gerar token", err)
		}

		now := time.Now().UTC().Format(time.RFC3339)
		rec := core.NewRecord(col)
		rec.Id = id
		rec.Set("name", req.Name)
		rec.Set("token_hash", hashHex)
		rec.Set("scopes", req.Scopes)
		rec.Set("namespaces", req.Namespaces)
		rec.Set("aliases", req.Aliases)
		rec.Set("expires_at", req.ExpiresAt)
		rec.Set("revoked_at", "")
		rec.Set("rate_limit_rpm", req.RateLimitRPM)
		rec.Set("created_at", now)
		rec.Set("created_by", actor)

		if err := app.Save(rec); err != nil {
			return evt.InternalServerError("Erro ao salvar token de serviço", err)
		}

		recordAudit(app, evt, actor, id, "tokens.create", strings.Join(req.Namespaces, ","), req.Name, http.StatusCreated)
		evt.Response.Header().Set("Cache-Control", "no-store")
		return evt.JSON(http.StatusCreated, map[string]any{
			"id":             id,
			"name":           req.Name,
			"token":          plainToken,
			"scopes":         req.Scopes,
			"namespaces":     req.Namespaces,
			"aliases":        req.Aliases,
			"expires_at":     req.ExpiresAt,
			"rate_limit_rpm": req.RateLimitRPM,
			"created_at":     now,
		})
	})

	regDELETE("/api/keyhybrid/tokens/{id}", func(evt *core.RequestEvent) error {
		if !tokenValid(evt.Request, cliToken) {
			recordAudit(app, evt, "anonymous", "", "tokens.revoke", "", "", http.StatusUnauthorized)
			return evt.UnauthorizedError("Token local inválido", nil)
		}
		id := evt.Request.PathValue("id")
		rec, err := app.FindRecordById("service_tokens", id)
		if err != nil || rec == nil {
			recordAudit(app, evt, "local-cli", id, "tokens.revoke", "", "", http.StatusNotFound)
			return evt.NotFoundError("Token não encontrado", err)
		}
		revokedAt := rec.GetString("revoked_at")
		if revokedAt == "" {
			revokedAt = time.Now().UTC().Format(time.RFC3339)
			rec.Set("revoked_at", revokedAt)
			if err := app.Save(rec); err != nil {
				return evt.InternalServerError("Falha ao revogar token", err)
			}
		}
		globalTokenLimiter.reset(id)
		recordAudit(app, evt, "local-cli", id, "tokens.revoke", "", rec.GetString("name"), http.StatusOK)
		return evt.JSON(http.StatusOK, map[string]any{
			"status":     "revoked",
			"id":         id,
			"revoked_at": revokedAt,
		})
	})
}

// Subcomando CLI: kh token create|list|revoke
func tokenCmd(args []string, out io.Writer) int {
	if len(args) == 0 {
		return usoToken("subcomando ausente")
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "create":
		return tokenCreateCmd(rest, out)
	case "list":
		return tokenListCmd(rest, out)
	case "revoke":
		return tokenRevokeCmd(rest, out)
	default:
		return usoToken("subcomando desconhecido: " + sub)
	}
}

func usoToken(motivo string) int {
	if motivo != "" {
		fmt.Fprintln(os.Stderr, "kh token:", motivo)
	}
	fmt.Fprintln(os.Stderr, "uso:")
	fmt.Fprintln(os.Stderr, "  kh token create --name NOME --scopes s1,s2 [--namespaces ns1,ns2] [--aliases a1,a2] [--rpm N] [--expires-at RFC3339] [--json]")
	fmt.Fprintln(os.Stderr, "    com escopo reveal, a 1ª linha do stdin é o token de revelação (ex.: kh token create ... < arquivo)")
	fmt.Fprintln(os.Stderr, "  kh token list [--json]")
	fmt.Fprintln(os.Stderr, "  kh token revoke <id> [--json]")
	return 2
}

func splitCSVAllowEmpty(raw string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		out = append(out, strings.TrimSpace(p))
	}
	return out
}

// postarToken e revogarToken servem ao kh token e ao kh run --proxy; a mensagem de erro fica com quem chama
func postarToken(gw, token, revealTok string, payload map[string]any) (int, []byte, error) {
	rawBody, _ := json.Marshal(payload)
	req, err := http.NewRequest(http.MethodPost, khHTTPBaseURL(gw)+"/api/keyhybrid/tokens", bytes.NewReader(rawBody))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if revealTok != "" {
		req.Header.Set("X-KeyHybrid-Reveal-Token", revealTok)
	}
	return enviarComToken(gw, token, req)
}

func revogarToken(gw, token, id string) (int, []byte, error) {
	req, err := http.NewRequest(http.MethodDelete, khHTTPBaseURL(gw)+"/api/keyhybrid/tokens/"+url.PathEscape(id), nil)
	if err != nil {
		return 0, nil, err
	}
	return enviarComToken(gw, token, req)
}

func enviarComToken(gw, token string, req *http.Request) (int, []byte, error) {
	req.Header.Set("X-KeyHybrid-Token", token)
	resp, err := khClientForGateway(gw).Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	corpo, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, corpo, nil
}

func tokenCreateCmd(args []string, out io.Writer) int {
	var name, scopesRaw, namespacesRaw, aliasesRaw, expiresAt string
	var hasNamespaces, hasAliases, asJSON bool
	var rpm int

	for i := 0; i < len(args); i++ {
		a := args[i]
		val := func(flag string) (string, bool) {
			if strings.HasPrefix(a, flag+"=") {
				return strings.TrimPrefix(a, flag+"="), true
			}
			if i+1 >= len(args) {
				return "", false
			}
			i++
			return args[i], true
		}
		switch {
		case a == "--json":
			asJSON = true
		case a == "--name" || strings.HasPrefix(a, "--name="):
			v, ok := val("--name")
			if !ok {
				return usoToken("falta valor para --name")
			}
			name = v
		case a == "--scopes" || strings.HasPrefix(a, "--scopes="):
			v, ok := val("--scopes")
			if !ok {
				return usoToken("falta valor para --scopes")
			}
			scopesRaw = v
		case a == "--namespaces" || strings.HasPrefix(a, "--namespaces="):
			v, ok := val("--namespaces")
			if !ok {
				return usoToken("falta valor para --namespaces")
			}
			namespacesRaw = v
			hasNamespaces = true
		case a == "--aliases" || strings.HasPrefix(a, "--aliases="):
			v, ok := val("--aliases")
			if !ok {
				return usoToken("falta valor para --aliases")
			}
			aliasesRaw = v
			hasAliases = true
		case a == "--expires-at" || strings.HasPrefix(a, "--expires-at="):
			v, ok := val("--expires-at")
			if !ok {
				return usoToken("falta valor para --expires-at")
			}
			expiresAt = v
		case a == "--rpm" || strings.HasPrefix(a, "--rpm="):
			v, ok := val("--rpm")
			if !ok {
				return usoToken("falta valor para --rpm")
			}
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 {
				return usoToken("--rpm inválido: " + v)
			}
			rpm = n
		default:
			return usoToken("opção desconhecida: " + a)
		}
	}

	if strings.TrimSpace(name) == "" || strings.TrimSpace(scopesRaw) == "" {
		return usoToken("--name e --scopes são obrigatórios")
	}

	scopes := splitCSVAllowEmpty(scopesRaw)
	payload := map[string]any{
		"name":           name,
		"scopes":         scopes,
		"rate_limit_rpm": rpm,
	}
	if hasNamespaces {
		payload["namespaces"] = splitCSVAllowEmpty(namespacesRaw)
	}
	if hasAliases {
		payload["aliases"] = splitCSVAllowEmpty(aliasesRaw)
	}
	if expiresAt != "" {
		payload["expires_at"] = expiresAt
	}

	// Escopo reveal: o token de revelação vem na 1ª linha do stdin; sem ele, falha antes do gateway
	revealTok := ""
	if temEscopoReveal(scopes) {
		if isTerminal(os.Stdin) {
			fmt.Fprintln(os.Stderr, "kh token create: o escopo reveal lê o token de revelação do stdin; use pipe ou redirecionamento")
			return 1
		}
		linha, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		revealTok = strings.TrimSpace(linha)
		if revealTok == "" {
			fmt.Fprintln(os.Stderr, "kh token create: o escopo reveal exige o token de revelação na 1ª linha do stdin; só o dono, na máquina do gateway")
			return 1
		}
	}

	gw, token, code := gatewayAndToken("kh token")
	if code != 0 {
		return code
	}
	status, respBytes, err := postarToken(gw, token, revealTok, payload)
	if err != nil {
		fmt.Fprintln(os.Stderr, "kh token: KeyHybrid não está respondendo em", gw)
		return 1
	}
	if status != http.StatusCreated && status != http.StatusOK {
		fmt.Fprintf(os.Stderr, "kh token create: gateway respondeu HTTP %d: %s\n", status, strings.TrimSpace(string(respBytes)))
		return 1
	}

	if asJSON {
		_, _ = out.Write(append(bytes.TrimSpace(respBytes), '\n'))
		return 0
	}
	var created struct {
		ID    string `json:"id"`
		Name  string `json:"name"`
		Token string `json:"token"`
	}
	if json.Unmarshal(respBytes, &created) != nil {
		fmt.Fprintln(os.Stderr, "kh token create: resposta inesperada do gateway")
		return 1
	}
	fmt.Fprintf(out, "id: %s\nname: %s\ntoken: %s\n", created.ID, created.Name, created.Token)
	return 0
}

func tokenListCmd(args []string, out io.Writer) int {
	asJSON := false
	for _, a := range args {
		if a != "--json" {
			return usoToken("opção desconhecida: " + a)
		}
		asJSON = true
	}
	gw, token, code := gatewayAndToken("kh token")
	if code != 0 {
		return code
	}
	req, err := http.NewRequest(http.MethodGet, khHTTPBaseURL(gw)+"/api/keyhybrid/tokens", nil)
	if err != nil {
		fmt.Fprintln(os.Stderr, "kh token: gateway inválido")
		return 2
	}
	req.Header.Set("X-KeyHybrid-Token", token)
	resp, err := khClientForGateway(gw).Do(req)
	if err != nil {
		fmt.Fprintln(os.Stderr, "kh token: KeyHybrid não está respondendo em", gw)
		return 1
	}
	defer resp.Body.Close()
	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintln(os.Stderr, "kh token list: gateway respondeu HTTP", resp.StatusCode)
		return 1
	}
	if asJSON {
		_, _ = out.Write(append(bytes.TrimSpace(respBytes), '\n'))
		return 0
	}
	var items []ServiceToken
	if json.Unmarshal(respBytes, &items) != nil {
		fmt.Fprintln(os.Stderr, "kh token list: resposta inesperada do gateway")
		return 1
	}
	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tNOME\tESCOPOS\tNAMESPACES\tALIASES\tRPM\tSTATUS")
	for _, it := range items {
		st := "ativo"
		if it.RevokedAt != "" {
			st = "revogado"
		} else if it.ExpiresAt != "" {
			if exp, err := time.Parse(time.RFC3339Nano, it.ExpiresAt); err == nil && !time.Now().UTC().Before(exp) {
				st = "expirado"
			}
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%d\t%s\n",
			it.ID,
			it.Name,
			strings.Join(it.Scopes, ","),
			strings.Join(it.Namespaces, ","),
			strings.Join(it.Aliases, ","),
			it.RateLimitRPM,
			st,
		)
	}
	_ = tw.Flush()
	return 0
}

func tokenRevokeCmd(args []string, out io.Writer) int {
	asJSON := false
	var id string
	for _, a := range args {
		if a == "--json" {
			asJSON = true
			continue
		}
		if strings.HasPrefix(a, "-") || id != "" {
			return usoToken("argumento inválido: " + a)
		}
		id = a
	}
	if id == "" {
		return usoToken("informe o <id> do token a revogar")
	}
	gw, token, code := gatewayAndToken("kh token")
	if code != 0 {
		return code
	}
	status, respBytes, err := revogarToken(gw, token, id)
	if err != nil {
		fmt.Fprintln(os.Stderr, "kh token: KeyHybrid não está respondendo em", gw)
		return 1
	}
	if status != http.StatusOK {
		fmt.Fprintf(os.Stderr, "kh token revoke: gateway respondeu HTTP %d: %s\n", status, strings.TrimSpace(string(respBytes)))
		return 1
	}
	if asJSON {
		_, _ = out.Write(append(bytes.TrimSpace(respBytes), '\n'))
		return 0
	}
	fmt.Fprintf(out, "token %s revogado\n", id)
	return 0
}
