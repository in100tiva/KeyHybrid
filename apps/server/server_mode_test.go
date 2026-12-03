package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

func fullTestServer(t *testing.T, app core.App, cfg ServerConfig, broker *secretBroker) (http.Handler, string, string) {
	t.Helper()
	cliTok := strings.Repeat("c", 64)
	revTok := strings.Repeat("r", 64)
	r, err := apis.NewRouter(app)
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}
	liberarAuthorizationProprio(r)
	bloquearRotasNativas(r)
	bindGatewaySecurityMiddleware(r, cfg)

	r.GET("/api/keyhybrid/health", func(evt *core.RequestEvent) error {
		return evt.JSON(http.StatusOK, map[string]any{"status": "healthy"})
	})
	registrarRotasDeChavesWithConfig(r, app, cliTok, cfg, broker)
	bindTokenRoutes(
		app,
		cliTok,
		revTok,
		func(p string, h func(*core.RequestEvent) error) { r.GET(p, h) },
		func(p string, h func(*core.RequestEvent) error) { r.POST(p, h) },
		func(p string, h func(*core.RequestEvent) error) { r.DELETE(p, h) },
	)
	bindAuditRoutes(app, cliTok, revTok, func(p string, h func(*core.RequestEvent) error) { r.GET(p, h) })
	r.GET("/api/keyhybrid/events", eventsHandler(app, cliTok, cfg, broker))
	r.Any("/proxy/{alias}/{path...}", proxyServiceHandler(app, cliTok))
	r.POST("/api/keyhybrid/reveal", revealHandlerWithConfig(app, cliTok, revTok, cfg, novasAprovacoes()))
	r.POST("/v1/chat/completions", proxyChatWithConfig(app, cliTok, cfg))
	r.GET("/v1/models", func(evt *core.RequestEvent) error {
		allRecords, _ := app.FindAllRecords("vault_keys")
		allRecords = onlyAI(allRecords)
		_, scopedTok, st, errBody := v1AuthWithConfig(evt.Request, app, cliTok, allRecords, cfg)
		if st != 0 {
			return evt.JSON(st, errBody)
		}
		filtered := filterAIRecordsForV1(allRecords, scopedTok, "", false)
		return evt.JSON(http.StatusOK, aggregateEnabledModels(evt.Request.Context(), filtered))
	})

	mux, err := r.BuildMux()
	if err != nil {
		t.Fatalf("BuildMux: %v", err)
	}
	return mux, cliTok, revTok
}

func chamarLocal(t *testing.T, mux http.Handler, method, path, body string, hdr map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Host = "127.0.0.1:8090"
	req.Header.Set("Content-Type", "application/json")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

// criarTokenViaAPI cria um token pelo POST; extras (ex.: X-KeyHybrid-Reveal-Token) entram nos cabeçalhos.
func criarTokenViaAPI(t *testing.T, mux http.Handler, cliTok string, payload map[string]any, extras ...map[string]string) (id string, token string) {
	t.Helper()
	hdr := map[string]string{"X-KeyHybrid-Token": cliTok}
	for _, e := range extras {
		for k, v := range e {
			hdr[k] = v
		}
	}
	res := criarTokenBruto(t, mux, payload, hdr)
	if res.Code != http.StatusCreated {
		t.Fatalf("POST /tokens = %d: %s", res.Code, res.Body.String())
	}
	var out struct {
		ID    string `json:"id"`
		Token string `json:"token"`
	}
	if err := json.Unmarshal(res.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode token response: %v", err)
	}
	return out.ID, out.Token
}

func TestUnixSocketHostAllowedAndOrphanCleanup(t *testing.T) {
	sockDir := t.TempDir()
	sockPath := filepath.Join(sockDir, "kh.sock")

	// 1. Arquivo regular no lugar do socket deve falhar sem apagar
	regPath := filepath.Join(sockDir, "regular.file")
	if err := os.WriteFile(regPath, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := bindUnixSocketListener(regPath); err == nil {
		t.Fatal("esperava erro quando caminho é arquivo regular")
	}
	if data, err := os.ReadFile(regPath); err != nil || string(data) != "keep" {
		t.Fatalf("arquivo regular foi corrompido: %v", err)
	}

	// 2. Socket órfão (SetUnlinkOnClose(false) + Close simula crash deixando arquivo socket órfão) deve ser limpo antes do bind com 0660
	uAddr, err := net.ResolveUnixAddr("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	orphanLn, err := net.ListenUnix("unix", uAddr)
	if err != nil {
		t.Fatal(err)
	}
	orphanLn.SetUnlinkOnClose(false)
	_ = orphanLn.Close()
	if _, err := os.Lstat(sockPath); err != nil {
		t.Fatalf("esperava arquivo socket órfão no disco: %v", err)
	}

	ln1, err := bindUnixSocketListener(sockPath)
	if err != nil {
		t.Fatalf("bindUnixSocketListener (após órfão): %v", err)
	}
	fi, err := os.Stat(sockPath)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0660 {
		t.Fatalf("permissão do socket = %v, want 0660", fi.Mode().Perm())
	}

	// Socket ativo sendo ouvido por outro processo/listener deve recusar bind
	if _, err := bindUnixSocketListener(sockPath); err == nil {
		t.Fatal("socket ativo deveria falhar segundo bind")
	}

	// Serve HTTP real sobre Unix socket com Host arbitrário (não 127.0.0.1) -> aceito sem DNS rebinding!
	app := abrirVaultEm(t, t.TempDir())
	mux, _, _ := fullTestServer(t, app, ServerConfig{UnixSocket: sockPath}, newSecretBroker())
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln1) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = os.Remove(sockPath)
	})

	client := khClientForGateway("unix://" + sockPath)
	req, _ := http.NewRequest(http.MethodGet, "http://kh-proxy.cais.internal/api/keyhybrid/health", nil)
	req.Host = "qualquer-host-interno.cais"
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET via unix socket: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status via unix socket = %d, want 200", resp.StatusCode)
	}
}

func TestAllowedHostsWhitelist(t *testing.T) {
	app := abrirVaultEm(t, t.TempDir())
	cfg := ServerConfig{AllowedHosts: []string{"keyhybrid", "kh-proxy.cais.internal", "*"}}
	mux, _, _ := fullTestServer(t, app, cfg, newSecretBroker())

	for _, host := range []string{"127.0.0.1:8090", "keyhybrid:8090", "KH-PROXY.CAIS.INTERNAL:8090", "keyhybrid"} {
		req := httptest.NewRequest(http.MethodGet, "/api/keyhybrid/health", nil)
		req.Host = host
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Errorf("Host %q: status = %d, want 200", host, rec.Code)
		}
	}
	for _, host := range []string{"evil.example:8090", "10.0.0.5:8090"} {
		req := httptest.NewRequest(http.MethodGet, "/api/keyhybrid/health", nil)
		req.Host = host
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("Host %q: status = %d, want 403", host, rec.Code)
		}
	}
}

func gerarCertsMTLS(t *testing.T, dir string) (caPath, srvCertPath, srvKeyPath, cliCertPath, cliKeyPath string) {
	t.Helper()
	genKey := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	writePEM := func(path, typ string, der []byte) {
		b := pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
		if err := os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	writeKey := func(path string, k *ecdsa.PrivateKey) {
		der, err := x509.MarshalECPrivateKey(k)
		if err != nil {
			t.Fatal(err)
		}
		writePEM(path, "EC PRIVATE KEY", der)
	}

	caKey := genKey()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "KeyHybrid Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	caPath = filepath.Join(dir, "ca.crt")
	writePEM(caPath, "CERTIFICATE", caDER)

	srvKey := genKey()
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	srvCertPath = filepath.Join(dir, "srv.crt")
	srvKeyPath = filepath.Join(dir, "srv.key")
	writePEM(srvCertPath, "CERTIFICATE", srvDER)
	writeKey(srvKeyPath, srvKey)

	cliKey := genKey()
	cliTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "cais-client"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	cliDER, err := x509.CreateCertificate(rand.Reader, cliTmpl, caCert, &cliKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	cliCertPath = filepath.Join(dir, "cli.crt")
	cliKeyPath = filepath.Join(dir, "cli.key")
	writePEM(cliCertPath, "CERTIFICATE", cliDER)
	writeKey(cliKeyPath, cliKey)
	return
}

func TestTLSmTLSAndKhRunHTTPS(t *testing.T) {
	dir := t.TempDir()
	caPath, srvCert, srvKey, cliCert, cliKey := gerarCertsMTLS(t, dir)

	cfg := ServerConfig{
		TLSCert:     srvCert,
		TLSKey:      srvKey,
		TLSClientCA: caPath,
	}
	tlsCfg, err := buildServerTLSConfig(cfg)
	if err != nil {
		t.Fatalf("buildServerTLSConfig: %v", err)
	}
	app := abrirVaultEm(t, t.TempDir())
	mux, _, revTok := fullTestServer(t, app, cfg, newSecretBroker())
	aplicar(t, app, "replace", entradaIA("ia", segredoIA, true))

	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	httpsURL := "https://" + ln.Addr().String()

	// 1. Sem configurar TLS/allow-https, gatewayComToken recusa https://
	t.Setenv("KH_GATEWAY", httpsURL)
	t.Setenv("KEYHYBRID_ALLOW_HTTPS", "")
	t.Setenv("KEYHYBRID_TLS_CA", "")
	t.Setenv("KEYHYBRID_TLS_CERT", "")
	t.Setenv("KEYHYBRID_TLS_KEY", "")
	if _, _, code := gatewayComToken("kh run", filepath.Join(dir, "missing"), "token", "msg"); code != 2 {
		t.Fatalf("esperava recusa para https:// sem TLS configurado, code=%d", code)
	}

	// 2. HTTP remoto sem TLS deve SEMPRE falhar
	t.Setenv("KH_GATEWAY", "http://keyhybrid.remote.internal:8090")
	t.Setenv("KEYHYBRID_ALLOW_HTTPS", "1")
	if _, _, code := gatewayComToken("kh run", filepath.Join(dir, "missing"), "token", "msg"); code != 2 {
		t.Fatalf("HTTP remoto sem TLS deveria ser recusado, code=%d", code)
	}

	// 3. Cliente apenas com CA (sem cert cliente) deve falhar no handshake mTLS
	t.Setenv("KH_GATEWAY", httpsURL)
	t.Setenv("KEYHYBRID_TLS_CA", caPath)
	if _, code := revealSecrets(io.Discard, httpsURL, revTok, []string{"ia"}); code == 0 {
		t.Fatal("esperava falha mTLS sem certificado de cliente")
	}

	// 4. Cliente com CA + cert + key mTLS deve revelar segredo via HTTPS!
	t.Setenv("KEYHYBRID_TLS_CERT", cliCert)
	t.Setenv("KEYHYBRID_TLS_KEY", cliKey)
	tokPath := filepath.Join(dir, ".reveal.token")
	_ = os.WriteFile(tokPath, []byte(revTok), 0600)
	gw, _, code := gatewayComToken("kh run", tokPath, "token", "msg")
	if code != 0 || gw != httpsURL {
		t.Fatalf("gatewayComToken mTLS = %q, code=%d", gw, code)
	}
	secrets, code := revealSecrets(io.Discard, gw, revTok, []string{"ia"})
	if code != 0 || secrets["ia"] != segredoIA {
		t.Fatalf("revealSecrets via mTLS = %v, code=%d", secrets, code)
	}
}

func TestStrictModeClosesBypassAndHidesAliases(t *testing.T) {
	app := abrirVaultEm(t, t.TempDir())
	novaChave(t, app, "openrouter", "ai", true, "openrouter/auto", "")
	novaChave(t, app, "groq", "ai", false, "llama-3.3-70b-versatile", "")

	cfg := ServerConfig{RequireScopedTokens: true}
	mux, cliTok, _ := fullTestServer(t, app, cfg, newSecretBroker())

	// 1. GET /api/keyhybrid/keys sem token retorna 401 em modo estrito
	if res := chamarLocal(t, mux, http.MethodGet, "/api/keyhybrid/keys", "", nil); res.Code != http.StatusUnauthorized {
		t.Fatalf("GET /keys sem token no modo estrito = %d, want 401", res.Code)
	}

	// 2. Bypass Bearer kh-openrouter sem token retorna 401 no /v1/*
	res := chamarLocal(t, mux, http.MethodPost, "/v1/chat/completions",
		`{"model":"openrouter/auto","messages":[{"role":"user","content":"oi"}]}`,
		map[string]string{"Authorization": "Bearer kh-openrouter"})
	if res.Code != http.StatusUnauthorized {
		t.Fatalf("bypass kh-openrouter deveria dar 401 no modo estrito, deu %d: %s", res.Code, res.Body.String())
	}

	// 3. Token sem escopo v1 (só list) é recusado com 403
	_, listTok := criarTokenViaAPI(t, mux, cliTok, map[string]any{
		"name":   "so-list",
		"scopes": []string{"list"},
	})
	res = chamarLocal(t, mux, http.MethodPost, "/v1/chat/completions",
		`{"model":"openrouter/auto","messages":[{"role":"user","content":"oi"}]}`,
		map[string]string{"Authorization": "Bearer " + listTok})
	if res.Code != http.StatusForbidden {
		t.Fatalf("token sem escopo v1 deveria dar 403, deu %d", res.Code)
	}

	// 4. Token v1 restrito ao alias "openrouter" pedindo kh-groq dá 403; pedindo alias inexistente com token "*" dá 404 SEM listar aliases!
	_, restrictedV1 := criarTokenViaAPI(t, mux, cliTok, map[string]any{
		"name":    "v1-restrito",
		"scopes":  []string{"v1"},
		"aliases": []string{"openrouter"},
	})
	res = chamarLocal(t, mux, http.MethodPost, "/v1/chat/completions",
		`{"model":"llama-3.3-70b-versatile","messages":[{"role":"user","content":"oi"}]}`,
		map[string]string{
			"Authorization":     "Bearer kh-groq",
			"X-KeyHybrid-Token": restrictedV1,
		})
	if res.Code != http.StatusForbidden {
		t.Fatalf("kh-groq fora do escopo deveria dar 403, deu %d: %s", res.Code, res.Body.String())
	}

	_, wildV1 := criarTokenViaAPI(t, mux, cliTok, map[string]any{
		"name":   "v1-wild",
		"scopes": []string{"v1"},
	})
	res = chamarLocal(t, mux, http.MethodPost, "/v1/chat/completions",
		`{"model":"openrouter/auto","messages":[{"role":"user","content":"oi"}]}`,
		map[string]string{
			"Authorization":     "Bearer kh-nao-existe",
			"X-KeyHybrid-Token": wildV1,
		})
	if res.Code != http.StatusNotFound {
		t.Fatalf("kh-nao-existe deveria dar 404, deu %d: %s", res.Code, res.Body.String())
	}
	var errBody map[string]any
	_ = json.Unmarshal(res.Body.Bytes(), &errBody)
	if _, hasAliases := errBody["aliases"]; hasAliases {
		t.Fatalf("erro 404 vazou lista de aliases no modo estrito: %v", errBody)
	}
}

func TestScopedTokenLifecyclePersistenceAndRateLimit(t *testing.T) {
	globalTokenLimiter.reset("")
	home := t.TempDir()
	app := abrirVaultEm(t, home)
	mux, cliTok, _ := fullTestServer(t, app, ServerConfig{RequireScopedTokens: true}, newSecretBroker())

	// Cria token com RPM=2, escopo list, namespace cais/prod
	tokID, plainTok := criarTokenViaAPI(t, mux, cliTok, map[string]any{
		"name":           "cais-app",
		"scopes":         []string{"list"},
		"namespaces":     []string{"cais/prod"},
		"aliases":        []string{"DATABASE_URL"},
		"rate_limit_rpm": 2,
	})
	if !strings.HasPrefix(plainTok, "kh_st_"+tokID+"_") || len(plainTok) != len("kh_st_")+15+1+32 {
		t.Fatalf("formato de token inesperado: %q (id=%q)", plainTok, tokID)
	}

	// Token list não expõe token_hash nem plaintext token
	listRes := chamarLocal(t, mux, http.MethodGet, "/api/keyhybrid/tokens", "", map[string]string{"X-KeyHybrid-Token": cliTok})
	if listRes.Code != http.StatusOK || strings.Contains(listRes.Body.String(), plainTok) || strings.Contains(listRes.Body.String(), "token_hash") {
		t.Fatalf("GET /tokens inesperado ou vazou hash/segredo: %d %s", listRes.Code, listRes.Body.String())
	}

	// Scoped token não pode acessar endpoint admin /api/keyhybrid/tokens
	if r := chamarLocal(t, mux, http.MethodGet, "/api/keyhybrid/tokens", "", map[string]string{"X-KeyHybrid-Token": plainTok}); r.Code != http.StatusUnauthorized {
		t.Fatalf("scoped token deveria ser barrado em GET /tokens, deu %d", r.Code)
	}

	// Simula restart reabrindo o mesmo SQLite (pb_data em home)
	_ = app.ResetBootstrapState()
	t.Setenv("HOME", home)
	t.Setenv("KEYHYBRID_HOME", home)
	app2, err := abrirVault(false)
	if err != nil {
		t.Fatalf("reabrir vault após restart: %v", err)
	}
	defer func() { _ = app2.ResetBootstrapState() }()
	mux2, cliTok2, _ := fullTestServer(t, app2, ServerConfig{RequireScopedTokens: true}, newSecretBroker())

	// 2 primeiras requisições passam, 3ª dentro do minuto toma 429
	for i := 1; i <= 2; i++ {
		r := chamarLocal(t, mux2, http.MethodGet, "/api/keyhybrid/keys?namespace=cais/prod", "", map[string]string{
			"X-KeyHybrid-Token": plainTok,
		})
		if r.Code != http.StatusOK {
			t.Fatalf("req %d após restart = %d, want 200: %s", i, r.Code, r.Body.String())
		}
	}
	r3 := chamarLocal(t, mux2, http.MethodGet, "/api/keyhybrid/keys?namespace=cais/prod", "", map[string]string{
		"X-KeyHybrid-Token": plainTok,
	})
	if r3.Code != http.StatusTooManyRequests {
		t.Fatalf("3ª req deveria dar 429 Too Many Requests, deu %d", r3.Code)
	}

	// Reset limiter e revoga token
	globalTokenLimiter.reset(tokID)
	revRes := chamarLocal(t, mux2, http.MethodDelete, "/api/keyhybrid/tokens/"+tokID, "", map[string]string{
		"X-KeyHybrid-Token": cliTok2,
	})
	if revRes.Code != http.StatusOK {
		t.Fatalf("DELETE /tokens = %d: %s", revRes.Code, revRes.Body.String())
	}
	if r := chamarLocal(t, mux2, http.MethodGet, "/api/keyhybrid/keys?namespace=cais/prod", "", map[string]string{
		"X-KeyHybrid-Token": plainTok,
	}); r.Code != http.StatusUnauthorized {
		t.Fatalf("token revogado deveria dar 401, deu %d", r.Code)
	}

	// Token expirado dá 401
	_, expTok := criarTokenViaAPI(t, mux2, cliTok2, map[string]any{
		"name":       "expirado",
		"scopes":     []string{"list"},
		"expires_at": time.Now().Add(-time.Minute).UTC().Format(time.RFC3339),
	})
	if r := chamarLocal(t, mux2, http.MethodGet, "/api/keyhybrid/keys", "", map[string]string{
		"X-KeyHybrid-Token": expTok,
	}); r.Code != http.StatusUnauthorized {
		t.Fatalf("token expirado deveria dar 401, deu %d", r.Code)
	}
}

func TestCLITokenSubcommands(t *testing.T) {
	home := t.TempDir()
	app := abrirVaultEm(t, home)
	mux, cliTok, revTok := fullTestServer(t, app, ServerConfig{}, newSecretBroker())
	srv := httptest.NewServer(mux)
	defer srv.Close()

	t.Setenv("HOME", home)
	t.Setenv("KEYHYBRID_HOME", home)
	t.Setenv("KH_GATEWAY", srv.URL)
	_ = os.MkdirAll(filepath.Join(home, ".keyhybrid"), 0700)
	_ = os.WriteFile(cliTokenPath(), []byte(cliTok), 0600)

	// Escopo reveal sem o token de revelação no stdin: falha antes do gateway e não cria nada
	tokenComEntrada := func(args []string, entrada string) (int, string) {
		return rodarCmd(t, func(a []string) int { return tokenCmd(a, os.Stdout) }, args, entrada)
	}
	if code, _ := tokenComEntrada([]string{"create", "--name", "sem-revelacao", "--scopes", "list,reveal", "--namespaces", "app/prod", "--aliases", "DB_URL", "--rpm", "60"}, ""); code != 1 {
		t.Fatalf("kh token create reveal sem stdin: code=%d, want 1", code)
	}
	if n := contarCriacoes(t, app)["403 local-cli"]; n != 0 {
		t.Fatalf("tentativa sem token de revelação chegou ao gateway: %d audit tokens.create 403", n)
	}
	var listaAntes bytes.Buffer
	if code := tokenCmd([]string{"list"}, &listaAntes); code != 0 || strings.Contains(listaAntes.String(), "sem-revelacao") {
		t.Fatalf("token reveal criado sem o token de revelação: code=%d out=%s", code, listaAntes.String())
	}

	// Com o token de revelação na 1ª linha do stdin, o escopo reveal é criado
	code, createOut := tokenComEntrada([]string{"create", "--name", "cli-test", "--scopes", "list,reveal", "--namespaces", "app/prod", "--aliases", "DB_URL", "--rpm", "60", "--json"}, revTok+"\n")
	if code != 0 {
		t.Fatalf("kh token create falhou com code=%d", code)
	}
	var created struct {
		ID    string `json:"id"`
		Token string `json:"token"`
	}
	if err := json.Unmarshal([]byte(createOut), &created); err != nil || !strings.HasPrefix(created.Token, "kh_st_") {
		t.Fatalf("saída JSON create inválida: %q (%v)", createOut, err)
	}

	var listOut bytes.Buffer
	if code := tokenCmd([]string{"list"}, &listOut); code != 0 || !strings.Contains(listOut.String(), "cli-test") {
		t.Fatalf("kh token list code=%d out=%s", code, listOut.String())
	}

	var revokeOut bytes.Buffer
	if code := tokenCmd([]string{"revoke", created.ID}, &revokeOut); code != 0 || !strings.Contains(revokeOut.String(), "revogado") {
		t.Fatalf("kh token revoke code=%d out=%s", code, revokeOut.String())
	}
}

func TestKindSecretNamespaceVersionAndRevealETag(t *testing.T) {
	app := abrirVaultEm(t, t.TempDir())
	mux, cliTok, revTok := fullTestServer(t, app, ServerConfig{}, newSecretBroker())

	// 1. Criar kind="secret" sem base_url em dois namespaces diferentes com o mesmo alias
	for _, tc := range []struct {
		ns, val string
	}{
		{"cais/prod", "postgres://prod:secret123456@db/prod"},
		{"cais/staging", "postgres://stg:secret123456@db/stg"},
	} {
		body, _ := json.Marshal(map[string]any{
			"alias":      "DATABASE_URL",
			"kind":       "secret",
			"namespace":  tc.ns,
			"secret_key": tc.val,
			"tags":       []string{"db", "runtime"},
		})
		res := chamarLocal(t, mux, http.MethodPost, "/api/keyhybrid/keys", string(body), map[string]string{
			"X-KeyHybrid-Token": cliTok,
		})
		if res.Code != http.StatusOK {
			t.Fatalf("POST secret (%s) = %d: %s", tc.ns, res.Code, res.Body.String())
		}
		var view KeySafeView
		_ = json.Unmarshal(res.Body.Bytes(), &view)
		if view.Kind != "secret" || view.Namespace != tc.ns || view.Version != 1 || view.UpdatedAt == "" {
			t.Fatalf("KeySafeView inesperada: %+v", view)
		}
	}

	// 2. Atualizar em cais/prod incrementa version para 2 sem mexer em cais/staging
	resUpd := chamarLocal(t, mux, http.MethodPost, "/api/keyhybrid/keys",
		`{"alias":"DATABASE_URL","kind":"secret","namespace":"cais/prod","secret_key":"postgres://prod:rotated999999@db/prod"}`,
		map[string]string{"X-KeyHybrid-Token": cliTok})
	if resUpd.Code != http.StatusOK {
		t.Fatalf("update secret = %d", resUpd.Code)
	}
	var updView KeySafeView
	_ = json.Unmarshal(resUpd.Body.Bytes(), &updView)
	if updView.Version != 2 {
		t.Fatalf("esperava version=2 após update, obteve %d", updView.Version)
	}

	// 3. GET /keys?namespace=cais/prod filtra só cais/prod
	resList := chamarLocal(t, mux, http.MethodGet, "/api/keyhybrid/keys?namespace=cais/prod", "", map[string]string{
		"X-KeyHybrid-Token": cliTok,
	})
	var views []KeySafeView
	_ = json.Unmarshal(resList.Body.Bytes(), &views)
	if len(views) != 1 || views[0].Namespace != "cais/prod" || views[0].Version != 2 {
		t.Fatalf("filtro namespace devolveu %+v", views)
	}

	// 4. Scoped token para cais/prod com escopo reveal + ETag + 304 Not Modified
	_, revScoped := criarTokenViaAPI(t, mux, cliTok, map[string]any{
		"name":       "cais-prod-pull",
		"scopes":     []string{"reveal"},
		"namespaces": []string{"cais/prod"},
		"aliases":    []string{"DATABASE_URL"},
	}, map[string]string{"X-KeyHybrid-Reveal-Token": revTok})
	// Tentar revelar outro namespace dá 403
	res403 := chamarLocal(t, mux, http.MethodPost, "/api/keyhybrid/reveal",
		`{"namespace":"cais/staging","aliases":["DATABASE_URL"]}`,
		map[string]string{"X-KeyHybrid-Token": revScoped})
	if res403.Code != http.StatusForbidden {
		t.Fatalf("reveal namespace não autorizado deu %d, want 403", res403.Code)
	}

	resRev := chamarLocal(t, mux, http.MethodPost, "/api/keyhybrid/reveal",
		`{"namespace":"cais/prod","aliases":["DATABASE_URL"]}`,
		map[string]string{"X-KeyHybrid-Token": revScoped})
	if resRev.Code != http.StatusOK {
		t.Fatalf("reveal namespace autorizado deu %d: %s", resRev.Code, resRev.Body.String())
	}
	etag := resRev.Header().Get("ETag")
	if etag == "" || !strings.Contains(resRev.Body.String(), "rotated999999") {
		t.Fatalf("reveal ETag=%q body=%s", etag, resRev.Body.String())
	}

	// Segunda chamada com If-None-Match devolve 304 Not Modified
	res304 := chamarLocal(t, mux, http.MethodPost, "/api/keyhybrid/reveal",
		`{"namespace":"cais/prod","aliases":["DATABASE_URL"]}`,
		map[string]string{"X-KeyHybrid-Token": revScoped, "If-None-Match": etag})
	if res304.Code != http.StatusNotModified {
		t.Fatalf("esperava 304 Not Modified, deu %d", res304.Code)
	}
}

func TestEncV2AADTamperFailsAndEncV1Backcompat(t *testing.T) {
	app := abrirVaultEm(t, t.TempDir())
	mux, cliTok, _ := fullTestServer(t, app, ServerConfig{}, newSecretBroker())

	res := chamarLocal(t, mux, http.MethodPost, "/api/keyhybrid/keys",
		`{"alias":"JWT_SECRET","kind":"secret","namespace":"app/prod","secret_key":"super-jwt-secret-value-123"}`,
		map[string]string{"X-KeyHybrid-Token": cliTok})
	if res.Code != http.StatusOK {
		t.Fatalf("POST secret = %d", res.Code)
	}

	recs, _ := app.FindAllRecords("vault_keys")
	if len(recs) != 1 {
		t.Fatalf("esperava 1 registro, achou %d", len(recs))
	}
	rec := recs[0]
	rawEnc := rec.GetString("secret_key")
	if !strings.HasPrefix(rawEnc, "enc:v2:") {
		t.Fatalf("esperava enc:v2:, obteve %q", rawEnc)
	}

	// Adulterar namespace (cipher-swapping) deve falhar na verificação do AAD GCM!
	rec.Set("namespace", "app/outro")
	if _, err := decryptRecordSecret(rec); err == nil {
		t.Fatal("esperava erro GCM ao trocar namespace (AAD mismatch)")
	}
	rec.Set("namespace", "app/prod")
	if plain, err := decryptRecordSecret(rec); err != nil || plain != "super-jwt-secret-value-123" {
		t.Fatalf("decifragem com AAD correto falhou: %q, %v", plain, err)
	}

	// Retrocompatibilidade enc:v1: sem AAD continua funcionando
	encV1, err := encryptSecretAtRest("segredo-v1-legado-123")
	if err != nil || !strings.HasPrefix(encV1, "enc:v1:") {
		t.Fatalf("encryptSecretAtRest = %q, %v", encV1, err)
	}
	col, _ := app.FindCollectionByNameOrId("vault_keys")
	r1 := core.NewRecord(col)
	r1.Id = "legado123456789"
	r1.Set("alias", "legado")
	r1.Set("namespace", "qualquer")
	r1.Set("secret_key", encV1)
	if plain, err := decryptRecordSecret(r1); err != nil || plain != "segredo-v1-legado-123" {
		t.Fatalf("leitura retrocompatível enc:v1 falhou: %q, %v", plain, err)
	}
}

func TestHeadlessKEKSystemdCredsAndFD(t *testing.T) {
	chaveiroDoTeste(t, false) // simula Linux headless sem Secret Service

	// 1. $CREDENTIALS_DIRECTORY/master.key (systemd-creds)
	credDir := t.TempDir()
	kek := bytes.Repeat([]byte{0x5A}, 32)
	if err := os.WriteFile(filepath.Join(credDir, "master.key"), kek, 0400); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CREDENTIALS_DIRECTORY", credDir)
	t.Setenv("KEYHYBRID_KEK_FD", "")

	vaultDir := t.TempDir()
	k1, err := loadOrCreateMasterKey(vaultDir)
	if err != nil {
		t.Fatalf("loadOrCreateMasterKey com systemd-creds: %v", err)
	}
	wrapped, _ := os.ReadFile(filepath.Join(vaultDir, ".master.key.wrapped"))
	if !bytes.HasPrefix(wrapped, marcadorKEK) || bytes.Contains(wrapped, k1) {
		t.Fatalf("master key não foi selada com KEK ou vazou em claro: %q", wrapped)
	}

	// Reabre com a mesma KEK -> retorna exatamente os mesmos bytes
	k2, err := loadOrCreateMasterKey(vaultDir)
	if err != nil || !bytes.Equal(k1, k2) {
		t.Fatalf("reabrir com KEK falhou: %v", err)
	}

	// Sem KEK, recusa abrir!
	t.Setenv("CREDENTIALS_DIRECTORY", "")
	if _, err := loadOrCreateMasterKey(vaultDir); err == nil {
		t.Fatal("esperava erro ao abrir cofre selado sem a KEK")
	}

	// 2. KEYHYBRID_KEK_FD (arquivo regular / pipe) com hex de 64 chars
	kekHexFile, err := os.CreateTemp(t.TempDir(), "kek-fd-*")
	if err != nil {
		t.Fatal(err)
	}
	defer kekHexFile.Close()
	kek2 := bytes.Repeat([]byte{0xA3}, 32)
	_, _ = kekHexFile.WriteString(hex.EncodeToString(kek2) + "\n")
	_, _ = kekHexFile.Seek(0, io.SeekStart)

	t.Setenv("KEYHYBRID_KEK_FD", strconv.Itoa(int(kekHexFile.Fd())))
	vaultDirFD := t.TempDir()
	kf1, err := loadOrCreateMasterKey(vaultDirFD)
	if err != nil {
		t.Fatalf("loadOrCreateMasterKey com KEYHYBRID_KEK_FD: %v", err)
	}
	kf2, err := loadOrCreateMasterKey(vaultDirFD)
	if err != nil || !bytes.Equal(kf1, kf2) {
		t.Fatalf("reabrir com KEYHYBRID_KEK_FD falhou: %v", err)
	}

	// Confere base64 KEK também
	rawB64 := []byte(base64.StdEncoding.EncodeToString(kek2) + "\n")
	if parsed, err := parseKEKBytes(rawB64); err != nil || !bytes.Equal(parsed, kek2) {
		t.Fatalf("parseKEKBytes base64 falhou: %v", err)
	}
}

func TestProxyRouteExtraHeadersEndToEndAndActivateTx(t *testing.T) {
	// Parte 1: bloqueio SSRF sem KEYHYBRID_ALLOW_PRIVATE_UPSTREAMS
	t.Setenv("KEYHYBRID_ALLOW_PRIVATE_UPSTREAMS", "")
	proxyTransport.CloseIdleConnections()

	app := abrirVaultEm(t, t.TempDir())
	mux, cliTok, _ := fullTestServer(t, app, ServerConfig{}, newSecretBroker())

	// Tenta chamar 169.254.169.254 via /proxy/{alias}
	resCreate := chamarLocal(t, mux, http.MethodPost, "/api/keyhybrid/keys",
		`{"alias":"metadata","kind":"service","base_url":"https://169.254.169.254","secret_key":"svc-secret-123456"}`,
		map[string]string{"X-KeyHybrid-Token": cliTok})
	if resCreate.Code != http.StatusOK {
		t.Fatalf("create metadata svc = %d: %s", resCreate.Code, resCreate.Body.String())
	}
	resSSRF := chamarLocal(t, mux, http.MethodGet, "/proxy/metadata/latest/meta-data/", "",
		map[string]string{"X-KeyHybrid-Token": cliTok})
	if resSSRF.Code != http.StatusForbidden {
		t.Fatalf("SSRF 169.254.169.254 deveria dar 403, deu %d: %s", resSSRF.Code, resSSRF.Body.String())
	}

	// Confere IPs privados direto em isBlockedSSRFIP
	for _, ipStr := range []string{"127.0.0.1", "169.254.169.254", "10.0.0.1", "172.16.0.1", "192.168.1.1", "::1", "::ffff:169.254.169.254", "100.64.0.1"} {
		if !isBlockedSSRFIP(net.ParseIP(ipStr)) {
			t.Errorf("isBlockedSSRFIP(%q) = false, want true", ipStr)
		}
	}
	if isBlockedSSRFIP(net.ParseIP("8.8.8.8")) {
		t.Error("8.8.8.8 não deveria ser bloqueado")
	}

	// Parte 2: extra_headers (ex: PostgREST apikey + Authorization) e strip de x-keyhybrid-*
	var gotAPIKey, gotAuth, gotRevealHdr, gotCustomKH string
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAPIKey = r.Header.Get("apikey")
		gotAuth = r.Header.Get("Authorization")
		gotRevealHdr = r.Header.Get("X-KeyHybrid-Reveal-Token")
		gotCustomKH = r.Header.Get("X-KeyHybrid-Custom")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer up.Close()

	t.Setenv("KEYHYBRID_ALLOW_PRIVATE_UPSTREAMS", "1")
	in := httptest.NewRequest(http.MethodGet, "/proxy/postgrest/rest/v1/users", nil)
	in.Header.Set("X-KeyHybrid-Token", "tok")
	in.Header.Set("X-KeyHybrid-Reveal-Token", "segredo-reveal-nao-pode-vazar")
	in.Header.Set("X-KeyHybrid-Custom", "nao-pode-vazar")
	in.Header.Set("apikey", "tentativa-cliente-sobrescrever")
	rec := httptest.NewRecorder()

	st := forwardToServiceWithHeaders(rec, in, up.URL+"/rest/v1/users", "Authorization", "Bearer my-jwt-secret", map[string]string{
		"apikey": "my-anon-key",
	})
	if st != http.StatusOK {
		t.Fatalf("forwardToServiceWithHeaders status = %d", st)
	}
	if gotAuth != "Bearer my-jwt-secret" || gotAPIKey != "my-anon-key" {
		t.Fatalf("headers injetados incorretos: auth=%q apikey=%q", gotAuth, gotAPIKey)
	}
	if gotRevealHdr != "" || gotCustomKH != "" {
		t.Fatalf("header x-keyhybrid-* vazou para upstream: reveal=%q custom=%q", gotRevealHdr, gotCustomKH)
	}
}

func TestProxyRouteEndToEndExtraHeadersAndActivateTx(t *testing.T) {
	t.Setenv("KEYHYBRID_ALLOW_PRIVATE_UPSTREAMS", "1")
	proxyTransport.CloseIdleConnections()

	var gotAuth, gotAPIKey, gotRevealed string
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotAPIKey = r.Header.Get("apikey")
		gotRevealed = r.Header.Get("X-KeyHybrid-Reveal-Token")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `[{"id":1}]`)
	}))
	defer up.Close()

	// Injeta o TLSClientConfig do servidor de teste no proxyTransport temporariamente para testar /proxy/{alias} completo com https://
	origTLS := proxyTransport.TLSClientConfig
	proxyTransport.TLSClientConfig = up.Client().Transport.(*http.Transport).TLSClientConfig
	t.Cleanup(func() {
		proxyTransport.TLSClientConfig = origTLS
		proxyTransport.CloseIdleConnections()
	})

	app := abrirVaultEm(t, t.TempDir())
	mux, cliTok, _ := fullTestServer(t, app, ServerConfig{RequireScopedTokens: true}, newSecretBroker())

	body, _ := json.Marshal(map[string]any{
		"alias":       "postgrest",
		"kind":        "service",
		"namespace":   "cais/prod",
		"base_url":    up.URL,
		"secret_key":  "jwt-service-role-123456",
		"auth_header": "Authorization",
		"auth_prefix": "Bearer ",
		"extra_headers": map[string]string{
			"apikey": "{{secret}}",
		},
	})
	if res := chamarLocal(t, mux, http.MethodPost, "/api/keyhybrid/keys", string(body), map[string]string{"X-KeyHybrid-Token": cliTok}); res.Code != http.StatusOK {
		t.Fatalf("create postgrest = %d: %s", res.Code, res.Body.String())
	}

	_, proxyTok := criarTokenViaAPI(t, mux, cliTok, map[string]any{
		"name":       "cais-proxy",
		"scopes":     []string{"proxy"},
		"namespaces": []string{"cais/prod"},
		"aliases":    []string{"postgrest"},
	})

	res := chamarLocal(t, mux, http.MethodGet, "/proxy/postgrest/rest/v1/items?limit=1", "", map[string]string{
		"X-KeyHybrid-Token":        proxyTok,
		"X-KeyHybrid-Namespace":    "cais/prod",
		"X-KeyHybrid-Reveal-Token": "segredo-nao-pode-vazar",
	})
	if res.Code != http.StatusOK {
		t.Fatalf("GET /proxy/postgrest = %d: %s", res.Code, res.Body.String())
	}
	if gotAuth != "Bearer jwt-service-role-123456" || gotAPIKey != "jwt-service-role-123456" || gotRevealed != "" {
		t.Fatalf("headers upstream inválidos: auth=%q apikey=%q reveal=%q", gotAuth, gotAPIKey, gotRevealed)
	}

	// Testa activate transacional em chaves AI
	a1 := novaChave(t, app, "ia-1", "ai", true, "openrouter/auto", "")
	a2 := novaChave(t, app, "ia-2", "ai", false, "openrouter/auto", "")
	resAct := chamarLocal(t, mux, http.MethodPost, "/api/keyhybrid/keys/"+a2.Id+"/activate", "", map[string]string{
		"X-KeyHybrid-Token": cliTok,
	})
	if resAct.Code != http.StatusOK {
		t.Fatalf("activate = %d: %s", resAct.Code, resAct.Body.String())
	}
	r1, _ := app.FindRecordById("vault_keys", a1.Id)
	r2, _ := app.FindRecordById("vault_keys", a2.Id)
	if r1.GetBool("active") || !r2.GetBool("active") {
		t.Fatalf("activate não alternou corretamente: a1=%v a2=%v", r1.GetBool("active"), r2.GetBool("active"))
	}
}

func TestAuditEventsAndSSESecretUpdated(t *testing.T) {
	app := abrirVaultEm(t, t.TempDir())
	broker := newSecretBroker()
	broker.pingInterval = 50 * time.Millisecond
	mux, cliTok, revTok := fullTestServer(t, app, ServerConfig{RequireScopedTokens: true}, broker)

	_, tokProd := criarTokenViaAPI(t, mux, cliTok, map[string]any{
		"name":       "cais-prod-sse",
		"scopes":     []string{"list", "reveal"},
		"namespaces": []string{"app-a/prod"},
	}, map[string]string{"X-KeyHybrid-Reveal-Token": revTok})

	// Abre stream SSE em goroutine com cancelamento limpo
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	srv := httptest.NewServer(mux)
	defer srv.Close()

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/api/keyhybrid/events", nil)
	req.Header.Set("X-KeyHybrid-Token", tokProd)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /events: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("SSE headers inválidos: %d %v", resp.StatusCode, resp.Header)
	}

	eventsCh := make(chan SecretEvent, 8)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		sc := bufio.NewScanner(resp.Body)
		for sc.Scan() {
			line := sc.Text()
			if strings.HasPrefix(line, "data: ") {
				var ev SecretEvent
				if json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &ev) == nil {
					eventsCh <- ev
				}
			}
		}
	}()

	// Escreve em app-b/prod (não deve ir para tokProd!) e depois em app-a/prod (deve ir com version=1 e depois version=2!)
	secretVal := "super-secret-do-sse-123456"
	if r := chamarLocal(t, mux, http.MethodPost, "/api/keyhybrid/keys",
		`{"alias":"OTHER","kind":"secret","namespace":"app-b/prod","secret_key":"other-secret-value-123456"}`,
		map[string]string{"X-KeyHybrid-Token": cliTok}); r.Code != http.StatusOK {
		t.Fatalf("create app-b: %d", r.Code)
	}
	rCreate := chamarLocal(t, mux, http.MethodPost, "/api/keyhybrid/keys",
		`{"alias":"API_KEY","kind":"secret","namespace":"app-a/prod","secret_key":"`+secretVal+`"}`,
		map[string]string{"X-KeyHybrid-Token": cliTok})
	if rCreate.Code != http.StatusOK {
		t.Fatalf("create app-a: %d", rCreate.Code)
	}
	var createdView KeySafeView
	_ = json.Unmarshal(rCreate.Body.Bytes(), &createdView)

	rUpd := chamarLocal(t, mux, http.MethodPost, "/api/keyhybrid/keys",
		`{"alias":"API_KEY","kind":"secret","namespace":"app-a/prod","secret_key":"super-secret-do-sse-v2-123456"}`,
		map[string]string{"X-KeyHybrid-Token": cliTok})
	if rUpd.Code != http.StatusOK {
		t.Fatalf("update app-a: %d", rUpd.Code)
	}
	if rDel := chamarLocal(t, mux, http.MethodDelete, "/api/keyhybrid/keys/"+createdView.Id, "", map[string]string{"X-KeyHybrid-Token": cliTok}); rDel.Code != http.StatusOK {
		t.Fatalf("delete app-a: %d", rDel.Code)
	}

	var received []SecretEvent
	deadline := time.After(2 * time.Second)
	for len(received) < 3 {
		select {
		case ev := <-eventsCh:
			received = append(received, ev)
		case <-deadline:
			t.Fatalf("timeout esperando eventos SSE; recebeu %+v", received)
		}
	}
	cancel()
	wg.Wait()

	for _, ev := range received {
		if ev.Namespace == "app-b/prod" {
			t.Fatalf("vazou evento de outro namespace para token restrito: %+v", ev)
		}
		if ev.Event != "secret.updated" || ev.Alias != "API_KEY" {
			t.Fatalf("evento SSE inesperado: %+v", ev)
		}
	}
	if received[0].Version != 1 || received[1].Version != 2 || received[2].Action != "deleted" {
		t.Fatalf("sequência de versões SSE incorreta: %+v", received)
	}

	// Confere audit_events via GET /api/keyhybrid/audit e que NENHUM segredo vazou lá!
	resAudit := chamarLocal(t, mux, http.MethodGet, "/api/keyhybrid/audit", "", map[string]string{
		"X-KeyHybrid-Token": cliTok,
	})
	if resAudit.Code != http.StatusOK {
		t.Fatalf("GET /audit = %d: %s", resAudit.Code, resAudit.Body.String())
	}
	auditBody := resAudit.Body.String()
	if strings.Contains(auditBody, secretVal) || strings.Contains(auditBody, tokProd) {
		t.Fatalf("audit_events vazou segredo ou token em claro: %s", auditBody)
	}
	var events []AuditEvent
	if err := json.Unmarshal(resAudit.Body.Bytes(), &events); err != nil || len(events) < 4 {
		t.Fatalf("esperava eventos de auditoria gravados, got %d (%v)", len(events), err)
	}
}
