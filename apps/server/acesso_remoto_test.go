package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// Issue #105: gateway exposto a agente em VM remota. Par e Host de cada origem de pedido.
const (
	parLocal   = "127.0.0.1:50000"
	parDeFora  = "203.0.113.9:50000"
	hostLocal  = "127.0.0.1:8090"
	hostDeFora = "kh.example"
)

func chamarDe(t *testing.T, mux http.Handler, par, host, metodo, caminho, corpo string, hdr map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	// Com prazo: se a trava regredir, o SSE de /events não segura o teste até o timeout do go test
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req := httptest.NewRequestWithContext(ctx, metodo, caminho, strings.NewReader(corpo))
	req.RemoteAddr, req.Host = par, host
	req.Header.Set("Content-Type", "application/json")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

func criarTokenDe(t *testing.T, mux http.Handler, cliTok string, payload map[string]any) string {
	t.Helper()
	b, _ := json.Marshal(payload)
	res := chamarDe(t, mux, parLocal, hostLocal, http.MethodPost, "/api/keyhybrid/tokens", string(b), map[string]string{"X-KeyHybrid-Token": cliTok})
	if res.Code != http.StatusCreated {
		t.Fatalf("POST /tokens local = %d: %s", res.Code, res.Body.String())
	}
	var out struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(res.Body.Bytes(), &out); err != nil || !strings.HasPrefix(out.Token, scopedTokenPrefix) {
		t.Fatalf("resposta do POST /tokens sem token: %s", res.Body.String())
	}
	return out.Token
}

func TestPedidoLocal(t *testing.T) {
	casos := []struct {
		nome, par, host string
		hdr             map[string]string
		unix            bool
		local           bool
	}{
		{"loopback v4", "127.0.0.1:1234", "127.0.0.1:8090", nil, false, true},
		{"loopback v6", "[::1]:1234", "localhost:8090", nil, false, true},
		{"loopback v4 mapeado em v6", "[::ffff:127.0.0.1]:1234", "127.0.0.1:8090", nil, false, true},
		{"faixa 127/8", "127.9.9.9:1234", "localhost", nil, false, true},
		{"unix socket", "@", "localhost", nil, true, true},
		{"unix socket atrás de proxy reverso, Host de fora", "", hostDeFora, nil, true, false},
		{"unix socket atrás de proxy reverso que reescreve o Host", "@", "localhost", map[string]string{"X-Real-IP": "203.0.113.9"}, true, false},
		{"par de fora", parDeFora, hostDeFora, nil, false, false},
		{"par de fora forjando Host loopback", parDeFora, "127.0.0.1:8090", nil, false, false},
		{"rede privada", "192.168.0.7:1234", "127.0.0.1:8090", nil, false, false},
		{"ponte do docker", "172.17.0.1:1234", "localhost:8090", nil, false, false},
		{"proxy reverso local com Host de fora", parLocal, hostDeFora, nil, false, false},
		{"proxy reverso local que reescreve o Host mas marca X-Forwarded-For", parLocal, hostLocal, map[string]string{"X-Forwarded-For": "203.0.113.9"}, false, false},
		{"X-Forwarded-Host", parLocal, hostLocal, map[string]string{"X-Forwarded-Host": hostDeFora}, false, false},
		{"X-Forwarded-Proto", parLocal, hostLocal, map[string]string{"X-Forwarded-Proto": "https"}, false, false},
		{"Forwarded", parLocal, hostLocal, map[string]string{"Forwarded": "for=203.0.113.9"}, false, false},
		{"Via", parLocal, hostLocal, map[string]string{"Via": "1.1 caddy"}, false, false},
		{"X-Real-IP", parLocal, hostLocal, map[string]string{"X-Real-IP": "203.0.113.9"}, false, false},
		{"True-Client-IP", parLocal, hostLocal, map[string]string{"True-Client-IP": "203.0.113.9"}, false, false},
		{"túnel da Cloudflare", parLocal, hostLocal, map[string]string{"CF-Connecting-IP": "203.0.113.9"}, false, false},
		{"cabeçalho de encaminhamento vazio", parLocal, hostLocal, map[string]string{"X-Forwarded-For": ""}, false, false},
		{"par ilegível", "lixo", hostLocal, nil, false, false},
		{"par vazio", "", hostLocal, nil, false, false},
		{"par sem porta", "127.0.0.1", hostLocal, nil, false, false},
		{"Host vazio", parLocal, "", nil, false, false},
	}
	for _, c := range casos {
		req := httptest.NewRequest(http.MethodGet, "/api/keyhybrid/tokens", nil)
		req.RemoteAddr, req.Host = c.par, c.host
		for k, v := range c.hdr {
			req.Header.Set(k, v)
		}
		if c.unix {
			req = req.WithContext(context.WithValue(req.Context(), http.LocalAddrContextKey, net.Addr(&net.UnixAddr{Name: "/run/kh.sock", Net: "unix"})))
		}
		if got := pedidoLocal(req); got != c.local {
			t.Errorf("%s: pedidoLocal = %v, queria %v", c.nome, got, c.local)
		}
	}
	if pedidoLocal(nil) {
		t.Error("pedido nil contou como local")
	}
}

func TestRotaRemotaPermitida(t *testing.T) {
	casos := []struct {
		metodo, caminho string
		permitida       bool
	}{
		{"GET", "/proxy/plane/api/v1/workspaces", true},
		{"POST", "/proxy/plane/api/v1/issues", true},
		{"POST", "/v1/chat/completions", true},
		{"GET", "/v1/models", true},
		{"GET", "/v1", true},
		{"GET", "/api/keyhybrid/health", true},
		{"GET", "/api/health", true},
		{"GET", "/api/keyhybrid/keys", true},
		{"GET", "/api/keyhybrid/keys/", true}, // o Clean tira a barra e o handler é o da listagem
		{"POST", "/api/keyhybrid/keys", false},
		{"OPTIONS", "/api/keyhybrid/keys", false},
		{"HEAD", "/api/keyhybrid/keys", false},
		{"DELETE", "/api/keyhybrid/keys/abc", false},
		{"GET", "/api/keyhybrid/keys/abc", false},
		{"POST", "/api/keyhybrid/keys/abc/activate", false},
		{"POST", "/api/keyhybrid/keys/abc/meta", false},
		{"GET", "/api/keyhybrid/tokens", false},
		{"POST", "/api/keyhybrid/tokens", false},
		{"DELETE", "/api/keyhybrid/tokens/abc", false},
		{"GET", "/api/keyhybrid/audit", false},
		{"GET", "/api/keyhybrid/events", false},
		{"POST", "/api/keyhybrid/reveal", false},
		{"GET", "/api/keyhybrid/approvals", false},
		{"POST", "/api/keyhybrid/approvals/abc", false},
		{"POST", "/api/ai/proxy/chat", false},
		{"GET", "/api/keyhybrid/rota-que-ainda-nao-existe", false},
		{"GET", "/proxy/../api/keyhybrid/tokens", false},
		{"POST", "/v1/../api/keyhybrid/reveal", false},
		// ..%2F chega aqui já decodificado, mas o roteador casou a rota de administração pelo caminho cru
		{"DELETE", "/api/keyhybrid/tokens/../../../v1/x", false},
		{"POST", "/api/keyhybrid/keys/../../../proxy/a/activate", false},
		{"GET", "/api/keyhybrid/tokens/../keys", false},
		{"GET", "/api/keyhybrid/tokens/../../health", false},
		{"GET", "/proxy", false},
		{"GET", "/v1x", false},
		{"GET", "/", false},
	}
	for _, c := range casos {
		if got := rotaRemotaPermitida(c.metodo, c.caminho); got != c.permitida {
			t.Errorf("%s %s: permitida = %v, queria %v", c.metodo, c.caminho, got, c.permitida)
		}
	}
}

// As variáveis de ambiente chegam ao ServerConfig: sem isso a trava existiria só no código.
func TestConfigDoAmbiente(t *testing.T) {
	for _, v := range []string{"KEYHYBRID_REMOTE_MINIMAL", "KEYHYBRID_REQUIRE_SCOPED_TOKENS", "KEYHYBRID_ALLOWED_HOSTS"} {
		t.Setenv(v, "")
	}
	if cfg := configDoAmbiente(); cfg.RemoteMinimal || cfg.RequireScopedTokens || len(cfg.AllowedHosts) != 0 {
		t.Fatalf("ambiente vazio ligou alguma trava: %+v", cfg)
	}
	t.Setenv("KEYHYBRID_REMOTE_MINIMAL", "1")
	t.Setenv("KEYHYBRID_REQUIRE_SCOPED_TOKENS", "1")
	t.Setenv("KEYHYBRID_ALLOWED_HOSTS", hostDeFora)
	if cfg := configDoAmbiente(); !cfg.RemoteMinimal || !cfg.RequireScopedTokens || !slices.Equal(cfg.AllowedHosts, []string{hostDeFora}) {
		t.Fatalf("variáveis não chegaram ao ServerConfig: %+v", cfg)
	}
}

func TestAvisoDeExposicao(t *testing.T) {
	if a := avisoDeExposicao(ServerConfig{}); a != "" {
		t.Errorf("gateway só em loopback avisou: %q", a)
	}
	if a := avisoDeExposicao(ServerConfig{AllowedHosts: []string{hostDeFora}, RemoteMinimal: true}); a != "" {
		t.Errorf("--remote-minimal ligado avisou: %q", a)
	}
	if a := avisoDeExposicao(ServerConfig{RemoteMinimal: true}); a != "" {
		t.Errorf("--remote-minimal sem hosts extras avisou: %q", a)
	}
	a := avisoDeExposicao(ServerConfig{AllowedHosts: []string{hostDeFora}})
	if !strings.Contains(a, "--remote-minimal") || !strings.Contains(a, hostDeFora) {
		t.Errorf("--allowed-hosts sem --remote-minimal não avisou direito: %q", a)
	}
}

// Sem a flag, o health diz remote_minimal false (o caso true está em TestRemoteMinimalTravaAdministracao).
func TestHealthInformaRemoteMinimalDesligado(t *testing.T) {
	mux, _, _ := fullTestServer(t, abrirVaultEm(t, t.TempDir()), ServerConfig{}, newSecretBroker())
	if res := chamarLocal(t, mux, http.MethodGet, "/api/keyhybrid/health", "", nil); !strings.Contains(res.Body.String(), `"remote_minimal":false`) {
		t.Errorf("health do gateway padrão = %s (queria remote_minimal false)", res.Body.String())
	}
}

// Com --remote-minimal, quem vem de fora só alcança /proxy, /v1, health e a listagem, e só com kh_st_.
func TestRemoteMinimalTravaAdministracao(t *testing.T) {
	globalTokenLimiter.reset("")
	cfg := ServerConfig{AllowedHosts: []string{hostDeFora}, RemoteMinimal: true}
	mux, cliTok, app, up, prov := montarProxyComConfig(t, cfg)
	revTok := strings.Repeat("r", 64)
	cli := map[string]string{"X-KeyHybrid-Token": cliTok}
	cadastro := `{"alias":"anth","kind":"service","base_url":"` + up.URL + `","secret_key":"segredo-anth-123456","auth_header":"x-api-key","auth_prefix":""}`

	// Na máquina do gateway nada muda: o token local cadastra, lista e emite token
	if res := chamarDe(t, mux, parLocal, hostLocal, http.MethodPost, "/api/keyhybrid/keys", cadastro, cli); res.Code != http.StatusOK {
		t.Fatalf("cadastro local = %d: %s", res.Code, res.Body.String())
	}
	if res := chamarDe(t, mux, parLocal, hostLocal, http.MethodGet, "/api/keyhybrid/tokens", "", cli); res.Code != http.StatusOK {
		t.Fatalf("GET /tokens local = %d: %s", res.Code, res.Body.String())
	}
	if res := chamarDe(t, mux, parLocal, hostLocal, http.MethodGet, "/api/keyhybrid/audit", "", cli); res.Code != http.StatusOK {
		t.Fatalf("GET /audit local = %d: %s", res.Code, res.Body.String())
	}
	tokProxy := criarTokenDe(t, mux, cliTok, map[string]any{"name": "vm-proxy", "scopes": []string{"proxy", "list"}, "aliases": []string{"anth"}, "namespaces": []string{""}})
	tokSoProxy := criarTokenDe(t, mux, cliTok, map[string]any{"name": "vm-so-proxy", "scopes": []string{"proxy"}, "aliases": []string{"anth"}, "namespaces": []string{""}})
	tokV1 := criarTokenDe(t, mux, cliTok, map[string]any{"name": "vm-v1", "scopes": []string{"v1"}})

	// De fora, com o token local e o de revelação válidos na mão: toda rota de administração responde 403
	admin := []struct{ metodo, caminho, corpo string }{
		{"GET", "/api/keyhybrid/tokens", ""},
		{"POST", "/api/keyhybrid/tokens", `{"name":"invasor","scopes":["proxy"]}`},
		{"DELETE", "/api/keyhybrid/tokens/abc", ""},
		{"POST", "/api/keyhybrid/keys", strings.Replace(cadastro, `"anth"`, `"invasor"`, 1)},
		{"POST", "/api/keyhybrid/keys/abc/activate", ""},
		{"POST", "/api/keyhybrid/keys/abc/meta", `{}`},
		{"DELETE", "/api/keyhybrid/keys/abc", ""},
		{"GET", "/api/keyhybrid/audit", ""},
		{"GET", "/api/keyhybrid/events", ""},
		{"POST", "/api/keyhybrid/reveal", `{"aliases":["anth"]}`},
		{"GET", "/api/keyhybrid/%74okens", ""}, // o mux decodifica o segmento e casaria a rota de tokens
	}
	// O mux separa os segmentos antes de decodificar: casaria a rota {id}, e o caminho decodificado e limpo seria /v1/x.
	// A recusa vem antes da trava, como rota que não é do gateway, e nenhum handler roda (nada entra na auditoria).
	auditAntes, _ := app.FindAllRecords("audit_events")
	for _, a := range []struct{ metodo, caminho string }{
		{"DELETE", "/api/keyhybrid/tokens/..%2F..%2F..%2Fv1%2Fx"},
		{"POST", "/api/keyhybrid/keys/..%2F..%2F..%2Fproxy%2Fa/activate"},
		{"POST", "/api/keyhybrid/keys/..%2F..%2F..%2Fv1/meta"},
		{"POST", "/api/keyhybrid/approvals/..%2F..%2F..%2Fv1%2Fx"},
	} {
		hdr := map[string]string{"X-KeyHybrid-Token": cliTok, "X-KeyHybrid-Reveal-Token": revTok}
		if res := chamarDe(t, mux, parDeFora, hostDeFora, a.metodo, a.caminho, `{}`, hdr); res.Code != http.StatusNotFound || !strings.Contains(res.Body.String(), "Rota não encontrada") {
			t.Errorf("travessia codificada de fora: %s %s = %d (queria 404 sem rodar handler): %s", a.metodo, a.caminho, res.Code, res.Body.String())
		}
	}
	if auditDepois, _ := app.FindAllRecords("audit_events"); len(auditDepois) != len(auditAntes) {
		t.Errorf("travessia codificada de fora gravou %d linha(s) na auditoria", len(auditDepois)-len(auditAntes))
	}
	origens := []struct {
		nome, par, host string
		extra           map[string]string
	}{
		{"par de fora no host exposto", parDeFora, hostDeFora, nil},
		{"par de fora forjando Host loopback", parDeFora, hostLocal, nil},
		{"proxy reverso na mesma máquina", parLocal, hostDeFora, nil},
		{"proxy reverso que reescreve o Host", parLocal, hostLocal, map[string]string{"X-Forwarded-For": "203.0.113.9"}},
	}
	for _, o := range origens {
		for _, a := range admin {
			hdr := map[string]string{"X-KeyHybrid-Token": cliTok, "X-KeyHybrid-Reveal-Token": revTok}
			for k, v := range o.extra {
				hdr[k] = v
			}
			res := chamarDe(t, mux, o.par, o.host, a.metodo, a.caminho, a.corpo, hdr)
			if res.Code != http.StatusForbidden || !strings.Contains(res.Body.String(), "só atende a pedido local") {
				t.Errorf("%s: %s %s = %d (queria 403 da trava): %s", o.nome, a.metodo, a.caminho, res.Code, res.Body.String())
			}
			if strings.Contains(res.Body.String(), "segredo-") {
				t.Errorf("%s: %s %s trouxe segredo", o.nome, a.metodo, a.caminho)
			}
		}
	}
	// Nenhuma das tentativas criou token nem chave
	var tokens []ServiceToken
	_ = json.Unmarshal(chamarDe(t, mux, parLocal, hostLocal, http.MethodGet, "/api/keyhybrid/tokens", "", cli).Body.Bytes(), &tokens)
	if len(tokens) != 3 || slices.ContainsFunc(tokens, func(tk ServiceToken) bool { return tk.Name == "invasor" }) {
		t.Fatalf("tokens depois das tentativas de fora = %d (queria os 3 criados localmente)", len(tokens))
	}
	if recs, _ := app.FindAllRecords("vault_keys"); len(recs) != 1 {
		t.Fatalf("chaves depois das tentativas de fora = %d, queria 1", len(recs))
	}

	// health segue aberto para o monitor de fora, e diz que o modo está ligado: só com o
	// "require_scoped_tokens": false, um agente remoto conclui que o gateway está aberto
	if res := chamarDe(t, mux, parDeFora, hostDeFora, http.MethodGet, "/api/keyhybrid/health", "", nil); res.Code != http.StatusOK ||
		!strings.Contains(res.Body.String(), `"remote_minimal":true`) {
		t.Errorf("health de fora = %d %s (queria 200 com remote_minimal true)", res.Code, res.Body.String())
	}

	// Listagem de fora: só com kh_st_ de escopo list, e só o que o token alcança
	listagem := []struct {
		nome   string
		hdr    map[string]string
		status int
	}{
		{"sem token", nil, 401},
		{"token local", cli, 401},
		{"token local no Bearer", map[string]string{"Authorization": "Bearer " + cliTok}, 401},
		{"kh_st_ sem escopo list", map[string]string{"X-KeyHybrid-Token": tokSoProxy}, 403},
		{"kh_st_ com escopo list", map[string]string{"X-KeyHybrid-Token": tokProxy}, 200},
	}
	for _, c := range listagem {
		res := chamarDe(t, mux, parDeFora, hostDeFora, http.MethodGet, "/api/keyhybrid/keys", "", c.hdr)
		if res.Code != c.status {
			t.Errorf("listagem de fora, %s: %d (queria %d): %s", c.nome, res.Code, c.status, res.Body.String())
		}
		if c.status != 200 && strings.Contains(res.Body.String(), "anth") {
			t.Errorf("listagem de fora, %s: recusa citou o alias", c.nome)
		}
	}
	// Local, a listagem pública e a do token local continuam como eram
	if res := chamarDe(t, mux, parLocal, hostLocal, http.MethodGet, "/api/keyhybrid/keys", "", nil); res.Code != http.StatusOK || !strings.Contains(res.Body.String(), "anth") {
		t.Errorf("listagem pública local = %d: %s", res.Code, res.Body.String())
	}

	// /proxy de fora: token local não vale, kh_st_ vale e o provedor recebe a chave real
	for nome, hdr := range map[string]map[string]string{
		"sem token":             nil,
		"token local":           cli,
		"token local no Bearer": {"Authorization": "Bearer " + cliTok},
	} {
		res := chamarDe(t, mux, parDeFora, hostDeFora, http.MethodGet, "/proxy/anth/v1/models", "", hdr)
		if res.Code != http.StatusUnauthorized {
			t.Errorf("/proxy de fora, %s: %d (queria 401): %s", nome, res.Code, res.Body.String())
		}
	}
	if n, _, _ := prov.visto(); n != 0 {
		t.Fatalf("o provedor recebeu %d chamadas antes de qualquer kh_st_", n)
	}
	if res := chamarDe(t, mux, parDeFora, hostDeFora, http.MethodGet, "/proxy/anth/v1/models", "", map[string]string{"X-KeyHybrid-Token": tokProxy}); res.Code != http.StatusOK {
		t.Fatalf("/proxy de fora com kh_st_ = %d: %s", res.Code, res.Body.String())
	}
	if n, hdr, _ := prov.visto(); n != 1 || hdr.Get("x-api-key") != segredoAnth {
		t.Fatalf("provedor: chamadas=%d x-api-key=%q", n, hdr.Get("x-api-key"))
	}
	// Local, o token local segue valendo no /proxy
	if res := chamarDe(t, mux, parLocal, hostLocal, http.MethodGet, "/proxy/anth/v1/models", "", cli); res.Code != http.StatusOK {
		t.Errorf("/proxy local com token local = %d: %s", res.Code, res.Body.String())
	}

	// /v1 de fora: o atalho Bearer kh-<alias> e o token local não valem; local, o atalho segue (404 com a lista = passou da autenticação)
	chat := `{"model":"x","messages":[{"role":"user","content":"oi"}]}`
	atalho := map[string]string{"Authorization": "Bearer kh-nao-existe"}
	if res := chamarDe(t, mux, parDeFora, hostDeFora, http.MethodPost, "/v1/chat/completions", chat, atalho); res.Code != http.StatusUnauthorized {
		t.Errorf("/v1 de fora com Bearer kh-<alias> = %d (queria 401): %s", res.Code, res.Body.String())
	}
	if res := chamarDe(t, mux, parDeFora, hostDeFora, http.MethodPost, "/v1/chat/completions", chat, cli); res.Code != http.StatusUnauthorized {
		t.Errorf("/v1 de fora com token local = %d (queria 401): %s", res.Code, res.Body.String())
	}
	if res := chamarDe(t, mux, parDeFora, hostDeFora, http.MethodGet, "/v1/models", "", map[string]string{"X-KeyHybrid-Token": tokV1}); res.Code != http.StatusOK {
		t.Errorf("/v1/models de fora com kh_st_ v1 = %d: %s", res.Code, res.Body.String())
	}
	if res := chamarDe(t, mux, parLocal, hostLocal, http.MethodPost, "/v1/chat/completions", chat, atalho); res.Code != http.StatusNotFound || !strings.Contains(res.Body.String(), "aliases") {
		t.Errorf("/v1 local com Bearer kh-<alias> = %d (queria 404 com a lista): %s", res.Code, res.Body.String())
	}
	// alias no corpo, de fora, com kh_st_: 404 sem a lista de aliases, como no modo estrito
	res := chamarDe(t, mux, parDeFora, hostDeFora, http.MethodPost, "/v1/chat/completions",
		`{"alias":"nao-existe","model":"x","messages":[{"role":"user","content":"oi"}]}`, map[string]string{"X-KeyHybrid-Token": tokV1})
	if res.Code != http.StatusNotFound || strings.Contains(res.Body.String(), "aliases") {
		t.Errorf("/v1 de fora com alias inexistente no corpo = %d: %s", res.Code, res.Body.String())
	}
}

// Sem --remote-minimal o --allowed-hosts segue como era: quem tem o token local administra pelo host extra.
func TestAllowedHostsSemRemoteMinimalNaoMuda(t *testing.T) {
	app := abrirVaultEm(t, t.TempDir())
	mux, cliTok, _ := fullTestServer(t, app, ServerConfig{AllowedHosts: []string{hostDeFora}}, newSecretBroker())
	cli := map[string]string{"X-KeyHybrid-Token": cliTok}
	if res := chamarDe(t, mux, parDeFora, hostDeFora, http.MethodGet, "/api/keyhybrid/tokens", "", cli); res.Code != http.StatusOK {
		t.Fatalf("GET /tokens pelo host extra sem --remote-minimal = %d: %s", res.Code, res.Body.String())
	}
	if res := chamarDe(t, mux, parDeFora, hostDeFora, http.MethodGet, "/api/keyhybrid/keys", "", nil); res.Code != http.StatusOK {
		t.Fatalf("listagem pública pelo host extra sem --remote-minimal = %d: %s", res.Code, res.Body.String())
	}
}

// --require-scoped-tokens agora vale também no /proxy: o token local não passa por nenhum dos caminhos.
func TestProxyRespeitaModoEstrito(t *testing.T) {
	globalTokenLimiter.reset("")
	mux, cliTok, _, _, prov := montarProxyComConfig(t, ServerConfig{RequireScopedTokens: true})
	_, tok := tokenProxy(t, mux, cliTok, "estrito-proxy", []string{"proxy"}, "anth")

	for nome, hdr := range map[string]map[string]string{
		"sem token":                         nil,
		"token local no X-KeyHybrid-Token":  {"X-KeyHybrid-Token": cliTok},
		"token local no Bearer":             {"Authorization": "Bearer " + cliTok},
		"token local no cabeçalho do alias": {"x-api-key": cliTok},
	} {
		res := chamarLocal(t, mux, http.MethodPost, "/proxy/anth/v1/messages", `{}`, hdr)
		if res.Code != http.StatusUnauthorized {
			t.Errorf("modo estrito, %s: %d (queria 401): %s", nome, res.Code, res.Body.String())
		}
		if strings.Contains(res.Body.String(), "segredo-") {
			t.Errorf("modo estrito, %s: a resposta trouxe a chave", nome)
		}
	}
	if res := chamarLocal(t, mux, http.MethodPost, "/proxy/anth/v1/messages", `{}`, map[string]string{"X-KeyHybrid-Token": cliTok}); !strings.Contains(res.Body.String(), "kh_st_") {
		t.Errorf("o 401 do modo estrito não diz que precisa de kh_st_: %s", res.Body.String())
	}
	if n, _, _ := prov.visto(); n != 0 {
		t.Fatalf("o provedor recebeu %d chamadas com o token local em modo estrito", n)
	}
	for nome, hdr := range map[string]map[string]string{
		"kh_st_ no X-KeyHybrid-Token":  {"X-KeyHybrid-Token": tok},
		"kh_st_ no cabeçalho do alias": {"x-api-key": tok},
	} {
		if res := chamarLocal(t, mux, http.MethodPost, "/proxy/anth/v1/messages", `{}`, hdr); res.Code != http.StatusOK {
			t.Errorf("modo estrito, %s: %d: %s", nome, res.Code, res.Body.String())
		}
	}
	if n, hdr, _ := prov.visto(); n != 2 || hdr.Get("x-api-key") != segredoAnth {
		t.Fatalf("provedor: chamadas=%d x-api-key=%q", n, hdr.Get("x-api-key"))
	}

	// Fora do modo estrito o token local continua valendo no /proxy
	mux2, cliTok2, _, _, prov2 := montarProxyComAlias(t)
	if res := chamarLocal(t, mux2, http.MethodPost, "/proxy/anth/v1/messages", `{}`, map[string]string{"X-KeyHybrid-Token": cliTok2}); res.Code != http.StatusOK {
		t.Errorf("modo padrão, token local no /proxy: %d: %s", res.Code, res.Body.String())
	}
	if n, _, _ := prov2.visto(); n != 1 {
		t.Errorf("modo padrão: provedor recebeu %d chamadas, queria 1", n)
	}
}

func auditoriaDoToken(t *testing.T, app core.App, tokenID string, status int) int {
	t.Helper()
	recs, err := app.FindAllRecords("audit_events")
	if err != nil {
		t.Fatalf("listar audit_events: %v", err)
	}
	n := 0
	for _, r := range recs {
		if r.GetString("token_id") == tokenID && r.GetString("action") == "proxy" && r.GetInt("status") == status {
			n++
		}
	}
	return n
}

// Token com allowed_methods [GET, HEAD]: nenhum verbo de escrita chega ao provedor, nem por override.
func TestTokenSomenteLeitura(t *testing.T) {
	globalTokenLimiter.reset("")
	mux, cliTok, app, _, prov := montarProxyComAlias(t)
	idRO, tokRO := criarTokenViaAPI(t, mux, cliTok, map[string]any{
		"name": "so-leitura", "scopes": []string{"proxy"}, "aliases": []string{"anth"}, "namespaces": []string{""},
		"allowed_methods": []string{"get", "HEAD"},
	})
	_, tokLivre := tokenProxy(t, mux, cliTok, "sem-restricao", []string{"proxy"}, "anth")

	casos := []struct {
		nome, metodo, caminho string
		hdr                   map[string]string
		status                int
	}{
		{"GET", "GET", "/proxy/anth/v1/models", nil, 200},
		{"HEAD", "HEAD", "/proxy/anth/v1/models", nil, 200},
		{"GET com override para o próprio GET", "GET", "/proxy/anth/v1/models", map[string]string{"X-HTTP-Method-Override": "GET"}, 200},
		{"POST", "POST", "/proxy/anth/v1/messages", nil, 403},
		{"PUT", "PUT", "/proxy/anth/v1/messages", nil, 403},
		{"PATCH", "PATCH", "/proxy/anth/v1/messages", nil, 403},
		{"DELETE", "DELETE", "/proxy/anth/v1/messages/1", nil, 403},
		{"delete minúsculo", "delete", "/proxy/anth/v1/messages/1", nil, 403},
		{"verbo fora do padrão", "PURGE", "/proxy/anth/v1/messages", nil, 403},
		{"GET com X-HTTP-Method-Override", "GET", "/proxy/anth/v1/messages/1", map[string]string{"X-HTTP-Method-Override": "DELETE"}, 403},
		{"GET com X-HTTP-Method", "GET", "/proxy/anth/v1/messages/1", map[string]string{"X-HTTP-Method": "patch"}, 403},
		{"GET com X-Method-Override", "GET", "/proxy/anth/v1/messages/1", map[string]string{"X-Method-Override": "Put"}, 403},
		{"GET com override de sublinhado", "GET", "/proxy/anth/v1/messages/1", map[string]string{"X_HTTP_METHOD_OVERRIDE": "DELETE"}, 403},
		{"GET com override em lista", "GET", "/proxy/anth/v1/messages/1", map[string]string{"X-HTTP-Method-Override": "GET, POST"}, 403},
		{"GET com _method na query", "GET", "/proxy/anth/v1/messages/1?_method=DELETE", nil, 403},
		{"GET com _method depois de ponto e vírgula", "GET", "/proxy/anth/v1/messages/1?a=b;_method=PATCH", nil, 403},
		{"GET com _METHOD codificado", "GET", "/proxy/anth/v1/messages/1?%5FMETHOD=post", nil, 403},
		// o PHP normaliza o nome da variável: ponto e espaço viram '_', espaço à esquerda some, corta no NUL
		{"GET com .method", "GET", "/proxy/anth/v1/messages/1?.method=DELETE", nil, 403},
		{"GET com +_method", "GET", "/proxy/anth/v1/messages/1?+_method=DELETE", nil, 403},
		{"GET com _method e NUL", "GET", "/proxy/anth/v1/messages/1?_method%00x=DELETE", nil, 403},
	}
	permitidas := 0
	for _, c := range casos {
		// o mesmo token pelos dois caminhos de autenticação do /proxy
		for _, onde := range []string{"X-KeyHybrid-Token", "x-api-key"} {
			antes, _, _ := prov.visto()
			req := httptest.NewRequest(c.metodo, c.caminho, strings.NewReader(`{}`))
			req.Host = hostLocal
			req.Header.Set(onde, tokRO)
			for k, v := range c.hdr {
				req.Header.Set(k, v)
			}
			res := httptest.NewRecorder()
			mux.ServeHTTP(res, req)
			depois, _, _ := prov.visto()
			if res.Code != c.status {
				t.Errorf("%s (%s): status %d, queria %d: %s", c.nome, onde, res.Code, c.status, res.Body.String())
			}
			if c.status == 200 {
				permitidas++
				if depois != antes+1 {
					t.Errorf("%s (%s): o provedor não recebeu a chamada permitida", c.nome, onde)
				}
				continue
			}
			if depois != antes {
				t.Errorf("%s (%s): a recusa chegou ao provedor", c.nome, onde)
			}
			if c.metodo != "HEAD" && !strings.Contains(res.Body.String(), "verbo HTTP recusado") {
				t.Errorf("%s (%s): recusa sem o motivo: %s", c.nome, onde, res.Body.String())
			}
		}
	}
	if n := auditoriaDoToken(t, app, idRO, http.StatusForbidden); n != 2*(len(casos)-3) {
		t.Errorf("auditoria: %d recusas 403 do token somente leitura, queria %d", n, 2*(len(casos)-3))
	}
	if n := auditoriaDoToken(t, app, idRO, http.StatusOK); n != permitidas {
		t.Errorf("auditoria: %d chamadas 200 do token somente leitura, queria %d", n, permitidas)
	}

	// Token sem allowed_methods continua escrevendo
	antes, _, _ := prov.visto()
	if res := chamarLocal(t, mux, http.MethodDelete, "/proxy/anth/v1/messages/1", "", map[string]string{"X-KeyHybrid-Token": tokLivre}); res.Code != http.StatusOK {
		t.Errorf("token sem restrição: DELETE = %d: %s", res.Code, res.Body.String())
	}
	if depois, _, _ := prov.visto(); depois != antes+1 {
		t.Error("token sem restrição: o DELETE não chegou ao provedor")
	}
	prov.mu.Lock()
	metodo := prov.metodo
	prov.mu.Unlock()
	if metodo != http.MethodDelete {
		t.Errorf("o provedor viu o verbo %q, queria DELETE", metodo)
	}
}

// Token com allowed_paths: só o prefixo listado, por segmento inteiro.
func TestTokenPrefixoDeRota(t *testing.T) {
	globalTokenLimiter.reset("")
	mux, cliTok, app, _, prov := montarProxyComAlias(t)
	idTok, tok := criarTokenViaAPI(t, mux, cliTok, map[string]any{
		"name": "so-modelos", "scopes": []string{"proxy"}, "aliases": []string{"anth"}, "namespaces": []string{""},
		"allowed_paths": []string{"/v1/models", "/v1/files/"},
	})

	casos := []struct {
		nome, caminho string
		status        int
	}{
		{"o prefixo exato", "/proxy/anth/v1/models", 200},
		{"abaixo do prefixo", "/proxy/anth/v1/models/claude", 200},
		{"abaixo do prefixo com barra final", "/proxy/anth/v1/models/", 200},
		{"a query não conta", "/proxy/anth/v1/models?next=/v1/messages", 200},
		{"prefixo cadastrado com barra final, sem ela", "/proxy/anth/v1/files", 200},
		{"prefixo cadastrado com barra final, abaixo", "/proxy/anth/v1/files/abc/content", 200},
		{"codificação abaixo do prefixo", "/proxy/anth/v1/models/claude%20x", 200},
		{"irmão com o mesmo começo", "/proxy/anth/v1/models-admin", 403},
		{"começo do prefixo", "/proxy/anth/v1/model", 403},
		{"outra rota", "/proxy/anth/v1/messages", 403},
		{"acima do prefixo", "/proxy/anth/v1", 403},
		{"raiz", "/proxy/anth/", 403},
		{"outra caixa", "/proxy/anth/V1/models", 403},
		{"prefixo codificado", "/proxy/anth/v1/%6Dodels", 403},
		{"parâmetro de servlet no prefixo", "/proxy/anth/v1/models;x=1", 403},
		{"..; abaixo do prefixo", "/proxy/anth/v1/models/..;/messages", 403},
		{"ponto e vírgula codificado no prefixo", "/proxy/anth/v1/models%3B/x", 403},
		{"..%3b abaixo do prefixo", "/proxy/anth/v1/models/..%3b/messages", 403},
		{"..%3B abaixo do prefixo", "/proxy/anth/v1/models/..%3B/messages", 403},
		{"subida com codificação dupla", "/proxy/anth/v1/models/%252e%252e/messages", 403},
		{"segmento que começa com ..", "/proxy/anth/v1/models/..%00/messages", 403},
		{"subida codificada", "/proxy/anth/v1/models/%2e%2e/messages", 400},
		{"barra codificada", "/proxy/anth/v1/models%2F..%2Fmessages", 400},
		{"X-Original-URL", "/proxy/anth/v1/models", 403},
		{"X_REWRITE_URL", "/proxy/anth/v1/models", 403},
	}
	recusas403 := 0
	for _, c := range casos {
		antes, _, _ := prov.visto()
		hdr := map[string]string{"X-KeyHybrid-Token": tok}
		if c.nome == "X-Original-URL" || c.nome == "X_REWRITE_URL" {
			hdr[c.nome] = "/v1/messages" // há pilha no provedor que roteia por este cabeçalho
		}
		res := chamarLocal(t, mux, http.MethodGet, c.caminho, "", hdr)
		depois, _, _ := prov.visto()
		if res.Code != c.status {
			t.Errorf("%s: status %d, queria %d: %s", c.nome, res.Code, c.status, res.Body.String())
		}
		if (c.status == 200) != (depois == antes+1) {
			t.Errorf("%s: provedor chamado %d vez(es)", c.nome, depois-antes)
		}
		if c.status == 403 {
			recusas403++
			if !strings.Contains(res.Body.String(), "prefixos de rota") {
				t.Errorf("%s: recusa sem o motivo: %s", c.nome, res.Body.String())
			}
		}
	}
	if n := auditoriaDoToken(t, app, idTok, http.StatusForbidden); n != recusas403 {
		t.Errorf("auditoria: %d recusas 403 do token de prefixo, queria %d", n, recusas403)
	}
	// "/" sozinho libera tudo: é o jeito explícito de não restringir
	_, tokRaiz := criarTokenViaAPI(t, mux, cliTok, map[string]any{
		"name": "raiz", "scopes": []string{"proxy"}, "aliases": []string{"anth"}, "namespaces": []string{""}, "allowed_paths": []string{"/"},
	})
	if res := chamarLocal(t, mux, http.MethodGet, "/proxy/anth/v1/messages", "", map[string]string{"X-KeyHybrid-Token": tokRaiz}); res.Code != http.StatusOK {
		t.Errorf("allowed_paths [/]: %d: %s", res.Code, res.Body.String())
	}
	// Token sem allowed_paths não é afetado pelo X-Original-URL
	_, tokLivre := criarTokenViaAPI(t, mux, cliTok, map[string]any{"name": "livre", "scopes": []string{"proxy"}, "aliases": []string{"anth"}, "namespaces": []string{""}})
	if res := chamarLocal(t, mux, http.MethodGet, "/proxy/anth/v1/models", "", map[string]string{"X-KeyHybrid-Token": tokLivre, "X-Original-URL": "/v1/x"}); res.Code != http.StatusOK {
		t.Errorf("token sem allowed_paths com X-Original-URL: %d: %s", res.Code, res.Body.String())
	}
	// As duas restrições juntas: verbo e rota precisam passar
	_, tokDois := criarTokenViaAPI(t, mux, cliTok, map[string]any{
		"name": "ler-modelos", "scopes": []string{"proxy"}, "aliases": []string{"anth"}, "namespaces": []string{""},
		"allowed_methods": []string{"GET"}, "allowed_paths": []string{"/v1/models"},
	})
	for _, c := range []struct {
		metodo, caminho string
		status          int
	}{
		{"GET", "/proxy/anth/v1/models", 200},
		{"POST", "/proxy/anth/v1/models", 403},
		{"GET", "/proxy/anth/v1/messages", 403},
	} {
		if res := chamarLocal(t, mux, c.metodo, c.caminho, "", map[string]string{"X-KeyHybrid-Token": tokDois}); res.Code != c.status {
			t.Errorf("verbo e rota, %s %s: %d, queria %d", c.metodo, c.caminho, res.Code, c.status)
		}
	}
}

func TestAllowsPathEAllowsMethod(t *testing.T) {
	var nulo *ServiceToken
	if nulo.AllowsMethod("GET") || nulo.AllowsPath("x") {
		t.Error("token nil liberou verbo ou rota")
	}
	livre := &ServiceToken{}
	if !livre.AllowsMethod("DELETE") || !livre.AllowsPath("qualquer/coisa;x") {
		t.Error("token sem restrição recusou")
	}
	ilegivel := &ServiceToken{RestricaoIlegivel: true}
	if ilegivel.AllowsMethod("GET") || ilegivel.AllowsPath("v1/models") {
		t.Error("token com restrição ilegível liberou")
	}
	ro := &ServiceToken{AllowedMethods: []string{"GET", "HEAD"}}
	for m, quer := range map[string]bool{"GET": true, "get": true, " head ": true, "": true, "POST": false, "GETX": false, "GET,POST": false} {
		if ro.AllowsMethod(m) != quer {
			t.Errorf("AllowsMethod(%q) = %v, queria %v", m, !quer, quer)
		}
	}
}

func TestCriarTokenComRestricoes(t *testing.T) {
	globalTokenLimiter.reset("")
	app := abrirVaultEm(t, t.TempDir())
	mux, cliTok, revTok := fullTestServer(t, app, ServerConfig{}, newSecretBroker())
	cli := map[string]string{"X-KeyHybrid-Token": cliTok}

	// Normaliza: maiúsculas, sem repetição, na resposta e na listagem
	res := criarTokenBruto(t, mux, map[string]any{
		"name": "normaliza", "scopes": []string{"proxy", "list"},
		"allowed_methods": []string{"get", " HEAD ", "GET"}, "allowed_paths": []string{"/api/v1/", " /api/v1/ ", "/outra"},
	}, cli)
	var criado struct {
		ID      string   `json:"id"`
		Metodos []string `json:"allowed_methods"`
		Rotas   []string `json:"allowed_paths"`
	}
	if err := json.Unmarshal(res.Body.Bytes(), &criado); res.Code != http.StatusCreated || err != nil {
		t.Fatalf("POST /tokens com restrições = %d: %s", res.Code, res.Body.String())
	}
	if !slices.Equal(criado.Metodos, []string{"GET", "HEAD"}) || !slices.Equal(criado.Rotas, []string{"/api/v1/", "/outra"}) {
		t.Fatalf("restrições na resposta = %v %v", criado.Metodos, criado.Rotas)
	}
	var lista []ServiceToken
	_ = json.Unmarshal(chamarLocal(t, mux, http.MethodGet, "/api/keyhybrid/tokens", "", cli).Body.Bytes(), &lista)
	if len(lista) != 1 || !slices.Equal(lista[0].AllowedMethods, []string{"GET", "HEAD"}) || !slices.Equal(lista[0].AllowedPaths, []string{"/api/v1/", "/outra"}) {
		t.Fatalf("restrições na listagem = %+v", lista)
	}

	// Sem restrição: a resposta traz lista vazia, nunca null
	res = criarTokenBruto(t, mux, map[string]any{"name": "livre", "scopes": []string{"proxy"}}, cli)
	if res.Code != http.StatusCreated || !strings.Contains(res.Body.String(), `"allowed_methods":[]`) || !strings.Contains(res.Body.String(), `"allowed_paths":[]`) {
		t.Fatalf("token sem restrição = %d: %s", res.Code, res.Body.String())
	}

	recusas := []struct {
		nome    string
		payload map[string]any
		trecho  string
	}{
		{"verbo desconhecido", map[string]any{"scopes": []string{"proxy"}, "allowed_methods": []string{"FOO"}}, "inválido em allowed_methods"},
		{"TRACE", map[string]any{"scopes": []string{"proxy"}, "allowed_methods": []string{"TRACE"}}, "inválido em allowed_methods"},
		{"verbo vazio", map[string]any{"scopes": []string{"proxy"}, "allowed_methods": []string{""}}, "inválido em allowed_methods"},
		{"lista num só item", map[string]any{"scopes": []string{"proxy"}, "allowed_methods": []string{"GET,POST"}}, "inválido em allowed_methods"},
		{"escopo v1 junto", map[string]any{"scopes": []string{"proxy", "v1"}, "allowed_methods": []string{"GET"}}, "tire o escopo v1"},
		{"escopo write junto", map[string]any{"scopes": []string{"proxy", "write"}, "allowed_paths": []string{"/x"}}, "tire o escopo write"},
		{"sem escopo proxy", map[string]any{"scopes": []string{"list"}, "allowed_methods": []string{"GET"}}, "inclua o escopo proxy"},
		{"rota sem barra inicial", map[string]any{"scopes": []string{"proxy"}, "allowed_paths": []string{"api/v1"}}, "inválido em allowed_paths"},
		{"rota vazia", map[string]any{"scopes": []string{"proxy"}, "allowed_paths": []string{""}}, "inválido em allowed_paths"},
		{"rota com ..", map[string]any{"scopes": []string{"proxy"}, "allowed_paths": []string{"/a/../b"}}, "inválido em allowed_paths"},
		{"rota com .", map[string]any{"scopes": []string{"proxy"}, "allowed_paths": []string{"/a/./b"}}, "inválido em allowed_paths"},
		{"rota com segmento ...", map[string]any{"scopes": []string{"proxy"}, "allowed_paths": []string{"/..."}}, "inválido em allowed_paths"},
		{"rota com segmento ..b", map[string]any{"scopes": []string{"proxy"}, "allowed_paths": []string{"/a/..b"}}, "inválido em allowed_paths"},
		{"rota com //", map[string]any{"scopes": []string{"proxy"}, "allowed_paths": []string{"/a//b"}}, "inválido em allowed_paths"},
		{"rota com espaço", map[string]any{"scopes": []string{"proxy"}, "allowed_paths": []string{"/a b"}}, "inválido em allowed_paths"},
		{"rota codificada", map[string]any{"scopes": []string{"proxy"}, "allowed_paths": []string{"/a%2fb"}}, "inválido em allowed_paths"},
		{"rota com query", map[string]any{"scopes": []string{"proxy"}, "allowed_paths": []string{"/a?x=1"}}, "inválido em allowed_paths"},
		{"rota com ponto e vírgula", map[string]any{"scopes": []string{"proxy"}, "allowed_paths": []string{"/a;b"}}, "inválido em allowed_paths"},
		{"rota longa demais", map[string]any{"scopes": []string{"proxy"}, "allowed_paths": []string{"/" + strings.Repeat("a", 256)}}, "inválido em allowed_paths"},
	}
	for _, c := range recusas {
		c.payload["name"] = "recusa"
		res := criarTokenBruto(t, mux, c.payload, cli)
		if res.Code != http.StatusBadRequest || !strings.Contains(res.Body.String(), c.trecho) {
			t.Errorf("%s: %d (queria 400 com %q): %s", c.nome, res.Code, c.trecho, res.Body.String())
		}
	}
	// reveal com restrição: mesmo com o token de revelação, a restrição não cobre o /reveal
	res = criarTokenBruto(t, mux, map[string]any{"name": "recusa", "scopes": []string{"proxy", "reveal"}, "allowed_methods": []string{"GET"}},
		map[string]string{"X-KeyHybrid-Token": cliTok, "X-KeyHybrid-Reveal-Token": revTok})
	if res.Code != http.StatusBadRequest || !strings.Contains(res.Body.String(), "tire o escopo reveal") {
		t.Errorf("reveal com restrição: %d: %s", res.Code, res.Body.String())
	}
	_ = json.Unmarshal(chamarLocal(t, mux, http.MethodGet, "/api/keyhybrid/tokens", "", cli).Body.Bytes(), &lista)
	if slices.ContainsFunc(lista, func(tk ServiceToken) bool { return tk.Name == "recusa" }) {
		t.Fatal("pedido recusado deixou token gravado")
	}
}

// Cofre anterior ao #105: sem as colunas, pedido com restrição falha em vez de nascer sem ela; o boot migra e token antigo segue sem restrição.
func TestCofreAntigoGanhaColunasDeRestricao(t *testing.T) {
	globalTokenLimiter.reset("")
	// Um cofre por fase: o segundo Bootstrap no mesmo app correria com o log de requisições (goroutine) dos pedidos HTTP da fase anterior
	cofreAntigo := func() (core.App, string) {
		app := abrirVaultEm(t, t.TempDir())
		col, err := app.FindCollectionByNameOrId("service_tokens")
		if err != nil {
			t.Fatalf("coleção service_tokens: %v", err)
		}
		col.Fields.RemoveByName("allowed_methods")
		col.Fields.RemoveByName("allowed_paths")
		if err := app.Save(col); err != nil {
			t.Fatalf("remover colunas: %v", err)
		}
		_, plain := gravarTokenDireto(t, app, "antigo", []string{"proxy"}, "local-cli", "")
		return app, plain
	}
	restrito := map[string]any{"name": "restrito", "scopes": []string{"proxy"}, "allowed_methods": []string{"GET"}}

	// Antes do boot que migra: com restrição falha, sem restrição segue emitindo
	app, _ := cofreAntigo()
	mux, cliTok, _ := fullTestServer(t, app, ServerConfig{}, newSecretBroker())
	cli := map[string]string{"X-KeyHybrid-Token": cliTok}
	if res := criarTokenBruto(t, mux, restrito, cli); res.Code != http.StatusInternalServerError {
		t.Fatalf("cofre sem as colunas: POST com restrição = %d (queria 500): %s", res.Code, res.Body.String())
	}
	if recs, _ := app.FindAllRecords("service_tokens"); len(recs) != 1 {
		t.Fatalf("o pedido que falhou deixou token gravado: %d registros", len(recs))
	}
	if res := criarTokenBruto(t, mux, map[string]any{"name": "livre", "scopes": []string{"proxy"}}, cli); res.Code != http.StatusCreated {
		t.Fatalf("cofre sem as colunas: POST sem restrição = %d: %s", res.Code, res.Body.String())
	}

	// O boot migra: colunas criadas, token antigo sem restrição, restrição passa a ser gravada
	app, plainAntigo := cofreAntigo()
	if err := app.ResetBootstrapState(); err != nil {
		t.Fatalf("reset do bootstrap: %v", err)
	}
	if err := app.Bootstrap(); err != nil {
		t.Fatalf("bootstrap com migração: %v", err)
	}
	col, err := app.FindCollectionByNameOrId("service_tokens")
	if err != nil || col.Fields.GetByName("allowed_methods") == nil || col.Fields.GetByName("allowed_paths") == nil {
		t.Fatalf("o boot não criou as colunas no cofre antigo (err=%v)", err)
	}
	tok, st, msg := authenticateScopedToken(app, plainAntigo)
	if st != 0 {
		t.Fatalf("token antigo depois da migração: %d %s", st, msg)
	}
	if len(tok.AllowedMethods) != 0 || len(tok.AllowedPaths) != 0 || !tok.AllowsMethod("DELETE") || !tok.AllowsPath("qualquer/rota") {
		t.Fatalf("token antigo ganhou restrição na migração: %+v", tok)
	}
	mux, cliTok, _ = fullTestServer(t, app, ServerConfig{}, newSecretBroker())
	if res := criarTokenBruto(t, mux, restrito, map[string]string{"X-KeyHybrid-Token": cliTok}); res.Code != http.StatusCreated {
		t.Fatalf("depois da migração: POST com restrição = %d: %s", res.Code, res.Body.String())
	}
}

func TestDecodificarTolerante(t *testing.T) {
	for entrada, quer := range map[string]string{
		"":              "",
		"_method":       "_method",
		"%5Fmethod":     "_method",
		"a+b":           "a b",
		"_method%00%zz": "_method\x00%zz",
		"%":             "%",
		"%4":            "%4",
		"%zz%41":        "%zzA",
		"%%41":          "%A",
	} {
		if got := decodificarTolerante(entrada); got != quer {
			t.Errorf("decodificarTolerante(%q) = %q, quer %q", entrada, got, quer)
		}
		// onde o QueryUnescape aceita, o resultado é o mesmo: pedido bem formado não muda de leitura
		if padrao, err := url.QueryUnescape(entrada); err == nil && padrao != decodificarTolerante(entrada) {
			t.Errorf("decodificarTolerante(%q) difere do QueryUnescape: %q", entrada, padrao)
		}
	}
}

// Restrição gravada que não é lista de textos: o token deixa de autenticar, nunca vira token sem restrição.
func TestRestricaoIlegivelNaoViraTokenLivre(t *testing.T) {
	globalTokenLimiter.reset("")
	app := abrirVaultEm(t, t.TempDir())
	for nome, valor := range map[string]any{
		"objeto":           map[string]any{"GET": true},
		"texto solto":      "GET",
		"número":           7,
		"lista de números": []int{1, 2},
		// item que a criação recusaria: em allowed_paths, "" e null casariam com qualquer caminho
		"lista com null":        []any{nil},
		"lista com item vazio":  []string{""},
		"item bom e item null":  []any{"/api", nil},
		"item fora do formato":  []string{"//"},
		"segmento ..":           []string{"/a/../b"},
		"segmento .":            []string{"/a/./b"},
		"segmento que abre ..":  []string{"/a/..b"},
		"item bom e item ruim":  []string{"GET", "/api", "LIXO"},
		"lista com item espaço": []string{" "},
	} {
		for _, campo := range []string{"allowed_methods", "allowed_paths"} {
			id, plain := gravarTokenDireto(t, app, "estragado", []string{"proxy"}, "local-cli", "")
			rec, err := app.FindRecordById("service_tokens", id)
			if err != nil {
				t.Fatal(err)
			}
			rec.Set(campo, valor)
			if err := app.Save(rec); err != nil {
				t.Fatalf("%s em %s: salvar: %v", nome, campo, err)
			}
			if tok, st, _ := authenticateScopedToken(app, plain); st != http.StatusUnauthorized || tok != nil {
				t.Errorf("%s em %s: autenticou com status %d", nome, campo, st)
			}
			// a listagem marca o token: sem isso ele apareceria como ativo e sem restrição
			if b, _ := json.Marshal(recordToServiceToken(rec)); !strings.Contains(string(b), `"restriction_unreadable":true`) {
				t.Errorf("%s em %s: listagem sem a marca de ilegível: %s", nome, campo, b)
			}
		}
	}
	// lista vazia e null são "sem restrição"
	for nome, valor := range map[string]any{"lista vazia": []string{}, "null": nil} {
		id, plain := gravarTokenDireto(t, app, "sem-restricao", []string{"proxy"}, "local-cli", "")
		rec, _ := app.FindRecordById("service_tokens", id)
		rec.Set("allowed_methods", valor)
		rec.Set("allowed_paths", valor)
		if err := app.Save(rec); err != nil {
			t.Fatalf("%s: salvar: %v", nome, err)
		}
		if tok, st, _ := authenticateScopedToken(app, plain); st != 0 || !tok.AllowsMethod("POST") || !tok.AllowsPath("x") {
			t.Errorf("%s: status %d, token %+v", nome, st, tok)
		}
	}
}

func TestKhTokenCreateRestricoes(t *testing.T) {
	globalTokenLimiter.reset("")
	home := t.TempDir()
	app := abrirVaultEm(t, home)
	mux, cliTok, _ := fullTestServer(t, app, ServerConfig{}, newSecretBroker())
	srv := httptest.NewServer(mux)
	defer srv.Close()
	t.Setenv("HOME", home)
	t.Setenv("KEYHYBRID_HOME", home)
	t.Setenv("KH_GATEWAY", srv.URL)
	t.Setenv("KH_TOKEN", "")
	t.Setenv("KEYHYBRID_TOKEN", "")
	_ = os.MkdirAll(filepath.Join(home, ".keyhybrid"), 0700)
	_ = os.WriteFile(cliTokenPath(), []byte(cliTok), 0600)
	criarComErro := func(args ...string) (code int, out, errTxt string) {
		_, errTxt = capturarStderr(t, func() int {
			code, out = rodarCmd(t, func(a []string) int { return tokenCmd(a, os.Stdout) }, append([]string{"create"}, args...), "")
			return code
		})
		return code, out, errTxt
	}
	criar := func(args ...string) (int, string) {
		code, out, _ := criarComErro(args...)
		return code, out
	}

	code, out := criar("--name", "vm-leitura", "--scopes", "proxy,list", "--aliases", "plane", "--read-only", "--paths", "/api/v1/workspaces,/api/v1/users/me", "--json")
	var criado struct {
		Metodos []string `json:"allowed_methods"`
		Rotas   []string `json:"allowed_paths"`
	}
	if err := json.Unmarshal([]byte(out), &criado); code != 0 || err != nil {
		t.Fatalf("kh token create --read-only: code=%d out=%q", code, out)
	}
	if !slices.Equal(criado.Metodos, []string{"GET", "HEAD"}) || !slices.Equal(criado.Rotas, []string{"/api/v1/workspaces", "/api/v1/users/me"}) {
		t.Fatalf("restrições criadas pela CLI = %v %v", criado.Metodos, criado.Rotas)
	}
	if code, out := criar("--name", "vm-escrita", "--scopes", "proxy", "--methods=get,post"); code != 0 || !strings.Contains(out, "kh_st_") {
		t.Fatalf("kh token create --methods: code=%d out=%q", code, out)
	}
	for nome, args := range map[string][]string{
		"--read-only com --methods": {"--name", "x", "--scopes", "proxy", "--read-only", "--methods", "GET"},
		"--methods sem valor":       {"--name", "x", "--scopes", "proxy", "--methods"},
		"--paths sem valor":         {"--name", "x", "--scopes", "proxy", "--paths"},
	} {
		if code, _ := criar(args...); code != 2 {
			t.Errorf("%s: code=%d, queria 2", nome, code)
		}
	}
	// recusa do gateway (escopo v1 com --read-only) sai com código 1 e não cria nada
	if code, _ := criar("--name", "recusa", "--scopes", "proxy,v1", "--read-only"); code != 1 {
		t.Errorf("--read-only com escopo v1: code=%d, queria 1", code)
	}

	// Gateway anterior ao #105: ignora os campos e responde 201. A CLI revoga e falha, em vez de entregar token sem restrição
	var mu sync.Mutex
	var revogados []string
	recusarRevogacao := false
	antigo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			mu.Lock()
			revogados = append(revogados, r.URL.Path)
			recusar := recusarRevogacao
			mu.Unlock()
			if recusar {
				w.WriteHeader(http.StatusInternalServerError)
			}
			_, _ = io.WriteString(w, `{}`)
			return
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"id":"abcdefghijklmno","name":"x","token":"kh_st_abcdefghijklmno_`+strings.Repeat("0", 32)+`"}`)
	}))
	defer antigo.Close()
	t.Setenv("KH_GATEWAY", antigo.URL)
	for nome, args := range map[string][]string{
		"--read-only":      {"--name", "x", "--scopes", "proxy", "--read-only"},
		"--paths":          {"--name", "x", "--scopes", "proxy", "--paths", "/api"},
		"--methods --json": {"--name", "x", "--scopes", "proxy", "--methods", "GET", "--json"},
	} {
		code, out, errTxt := criarComErro(args...)
		mu.Lock()
		if code != 1 || strings.Contains(out, "kh_st_") || len(revogados) != 1 || !strings.HasSuffix(revogados[0], "/abcdefghijklmno") || !strings.Contains(errTxt, "o token foi revogado") {
			t.Errorf("gateway antigo, %s: code=%d out=%q err=%q revogados=%v (queria código 1, sem token na saída e 1 revogação)", nome, code, out, errTxt, revogados)
		}
		revogados = nil
		mu.Unlock()
	}
	// A revogação falhou: a CLI não pode dizer que revogou, e mostra como revogar (o id não é segredo; o token não sai)
	mu.Lock()
	recusarRevogacao = true
	mu.Unlock()
	if code, out, errTxt := criarComErro("--name", "x", "--scopes", "proxy", "--read-only"); code != 1 || strings.Contains(out+errTxt, "kh_st_") ||
		strings.Contains(errTxt, "o token foi revogado") || !strings.Contains(errTxt, "kh token revoke abcdefghijklmno") {
		t.Errorf("gateway antigo, revogação recusada: code=%d out=%q err=%q", code, out, errTxt)
	}
	mu.Lock()
	recusarRevogacao, revogados = false, nil
	mu.Unlock()
	code, out = criar("--name", "x", "--scopes", "proxy")
	mu.Lock()
	if code != 0 || !strings.Contains(out, "kh_st_") || len(revogados) != 0 {
		t.Errorf("gateway antigo, sem restrição: code=%d out=%q revogados=%v", code, out, revogados)
	}
	mu.Unlock()
	t.Setenv("KH_GATEWAY", srv.URL)

	var tabela bytes.Buffer
	if code := tokenCmd([]string{"list"}, &tabela); code != 0 {
		t.Fatalf("kh token list: code=%d", code)
	}
	linhas := strings.Split(strings.TrimSpace(tabela.String()), "\n")
	if len(linhas) != 3 || !strings.Contains(linhas[0], "VERBOS") || !strings.Contains(linhas[0], "ROTAS") {
		t.Fatalf("kh token list = %q", tabela.String())
	}
	for _, l := range linhas[1:] {
		campos := strings.Fields(l)
		switch campos[1] {
		case "vm-leitura":
			if campos[len(campos)-2] != "GET,HEAD" || campos[len(campos)-1] != "/api/v1/workspaces,/api/v1/users/me" {
				t.Errorf("linha do vm-leitura: %q", l)
			}
		case "vm-escrita":
			if campos[len(campos)-2] != "GET,POST" || campos[len(campos)-1] != "*" {
				t.Errorf("linha do vm-escrita: %q", l)
			}
		default:
			t.Errorf("token inesperado na lista: %q", l)
		}
	}
	// a marca de ilegível só aparece em token ilegível (o evt.JSON usa json/v2: omitempty não omitiria o false)
	var bruto bytes.Buffer
	if code := tokenCmd([]string{"list", "--json"}, &bruto); code != 0 || !strings.Contains(bruto.String(), "vm-leitura") || strings.Contains(bruto.String(), "restriction_unreadable") {
		t.Errorf("kh token list --json: code=%d, corpo %s", code, bruto.String())
	}
}
