package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

const segredoAnth = "segredo-anth-123456"

// Provedor falso em TLS: conta as chamadas, guarda o que recebeu e ecoa os cabeçalhos no corpo.
type provedorFalso struct {
	mu       sync.Mutex
	chamadas int
	headers  http.Header
	query    string
	metodo   string
	caminho  string
}

func (p *provedorFalso) visto() (int, http.Header, string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.chamadas, p.headers, p.query
}

func cadastrarServico(t *testing.T, mux http.Handler, cliTok, alias, baseURL, header, prefixo string) {
	t.Helper()
	body, _ := json.Marshal(map[string]any{
		"alias": alias, "kind": "service", "base_url": baseURL,
		"secret_key": "segredo-" + alias + "-123456", "auth_header": header, "auth_prefix": prefixo,
	})
	res := chamarLocal(t, mux, http.MethodPost, "/api/keyhybrid/keys", string(body), map[string]string{"X-KeyHybrid-Token": cliTok})
	if res.Code != http.StatusOK {
		t.Fatalf("cadastro de %s = %d: %s", alias, res.Code, res.Body.String())
	}
}

// Cofre temporário, gateway de teste e o alias de serviço "anth" (x-api-key, sem prefixo) no provedor falso.
func montarProxyComAlias(t *testing.T) (http.Handler, string, core.App, *httptest.Server, *provedorFalso) {
	t.Helper()
	return montarProxyComConfig(t, ServerConfig{})
}

// Com RemoteMinimal o chamarLocal é pedido de fora (o httptest usa 192.0.2.1) e leva 403: aí quem chama cadastra o alias com chamarDe.
func montarProxyComConfig(t *testing.T, cfg ServerConfig) (http.Handler, string, core.App, *httptest.Server, *provedorFalso) {
	t.Helper()
	t.Setenv("KEYHYBRID_ALLOW_PRIVATE_UPSTREAMS", "1")
	prov := &provedorFalso{}
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		prov.mu.Lock()
		prov.chamadas++
		prov.headers = r.Header.Clone()
		prov.query = r.URL.RawQuery
		prov.metodo, prov.caminho = r.Method, r.URL.EscapedPath()
		prov.mu.Unlock()
		for k, vs := range r.Header {
			fmt.Fprintf(w, "%s: %s\n", k, strings.Join(vs, ","))
		}
	}))
	t.Cleanup(up.Close)
	origTLS := proxyTransport.TLSClientConfig
	proxyTransport.TLSClientConfig = up.Client().Transport.(*http.Transport).TLSClientConfig
	proxyTransport.CloseIdleConnections()
	t.Cleanup(func() {
		proxyTransport.TLSClientConfig = origTLS
		proxyTransport.CloseIdleConnections()
	})
	app := abrirVaultEm(t, t.TempDir())
	mux, cliTok, _ := fullTestServer(t, app, cfg, newSecretBroker())
	if !cfg.RemoteMinimal {
		cadastrarServico(t, mux, cliTok, "anth", up.URL, "x-api-key", "")
	}
	return mux, cliTok, app, up, prov
}

func tokenProxy(t *testing.T, mux http.Handler, cliTok, nome string, scopes []string, alias string) (string, string) {
	t.Helper()
	return criarTokenViaAPI(t, mux, cliTok, map[string]any{
		"name": nome, "scopes": scopes, "aliases": []string{alias}, "namespaces": []string{""},
	})
}

func TestProxyTokenNoCabecalhoDoAlias(t *testing.T) {
	mux, cliTok, app, _, prov := montarProxyComAlias(t)
	_, tok := tokenProxy(t, mux, cliTok, "teste-proxy", []string{"proxy"}, "anth")

	res := chamarLocal(t, mux, http.MethodPost, "/proxy/anth/v1/messages", `{"model":"x"}`, map[string]string{"x-api-key": tok})
	if res.Code != http.StatusOK {
		t.Fatalf("POST /proxy/anth com kh_st_ em x-api-key = %d: %s", res.Code, res.Body.String())
	}
	n, hdr, _ := prov.visto()
	if n != 1 || hdr.Get("x-api-key") != segredoAnth {
		t.Fatalf("provedor: chamadas=%d x-api-key=%q", n, hdr.Get("x-api-key"))
	}
	for k, vs := range hdr {
		for _, v := range vs {
			if strings.Contains(strings.ToLower(v), "kh_st_") {
				t.Fatalf("token escopado chegou ao provedor no cabeçalho %s", k)
			}
		}
	}
	recs, _ := app.FindAllRecords("audit_events")
	achou := false
	for _, r := range recs {
		if r.GetString("actor") == "scoped-token:teste-proxy" && r.GetString("alias") == "anth" && r.GetInt("status") == http.StatusOK {
			achou = true
		}
	}
	if !achou {
		t.Fatal("audit sem a chamada do token escopado")
	}
}

func TestProxyTokenRecusas(t *testing.T) {
	mux, cliTok, _, up, prov := montarProxyComAlias(t)
	cadastrarServico(t, mux, cliTok, "pg", up.URL, "Authorization", "Bearer ")
	_, tok := tokenProxy(t, mux, cliTok, "anth-proxy", []string{"proxy"}, "anth")
	_, tokOutro := tokenProxy(t, mux, cliTok, "outro-proxy", []string{"proxy"}, "outro")
	_, tokList := tokenProxy(t, mux, cliTok, "anth-list", []string{"list"}, "anth")
	_, tokPg := tokenProxy(t, mux, cliTok, "pg-proxy", []string{"proxy"}, "pg")
	idRev, tokRev := tokenProxy(t, mux, cliTok, "anth-revogado", []string{"proxy"}, "anth")
	if res := chamarLocal(t, mux, http.MethodDelete, "/api/keyhybrid/tokens/"+idRev, "", map[string]string{"X-KeyHybrid-Token": cliTok}); res.Code != http.StatusOK {
		t.Fatalf("revogar = %d: %s", res.Code, res.Body.String())
	}

	casos := []struct {
		nome, metodo, caminho, host string
		hdr                         map[string]string
		status                      int
		trecho                      string
	}{
		{"origin do app", "POST", "/proxy/anth/v1/messages", "", map[string]string{"x-api-key": tok, "Origin": "tauri://localhost"}, 403, "navegador"},
		{"sec-fetch-site", "POST", "/proxy/anth/v1/messages", "", map[string]string{"x-api-key": tok, "Sec-Fetch-Site": "same-origin"}, 403, "navegador"},
		{"token de outro alias", "POST", "/proxy/anth/v1/messages", "", map[string]string{"x-api-key": tokOutro}, 403, "alias"},
		{"host de fora", "POST", "/proxy/anth/v1/messages", "evil.example", map[string]string{"x-api-key": tok}, 403, "Host"},
		{"barra codificada", "POST", "/proxy/anth/%2F%2Fevil.example/x", "", map[string]string{"x-api-key": tok}, 400, "Caminho fora do destino"},
		{"arroba", "POST", "/proxy/anth/@evil.example", "", map[string]string{"x-api-key": tok}, 400, "Caminho fora do destino"},
		{"token na query", "POST", "/proxy/anth/v1/messages?key=" + tok, "", map[string]string{"x-api-key": tok}, 400, "iria para o provedor"},
		{"token na query codificada", "POST", "/proxy/anth/v1/messages?key=" + strings.ReplaceAll(tok, "_", "%5F"), "", map[string]string{"x-api-key": tok}, 400, "iria para o provedor"},
		{"query malformada com token codificado", "POST", "/proxy/anth/v1/messages?a=%zz&key=" + strings.ReplaceAll(tok, "_", "%5F"), "", map[string]string{"x-api-key": tok}, 400, "iria para o provedor"},
		{"query malformada sem token", "POST", "/proxy/anth/v1/messages?q=%zz", "", map[string]string{"x-api-key": tok}, 400, "escape inválido"},
		{"token em outro cabeçalho", "POST", "/proxy/anth/v1/messages", "", map[string]string{"x-api-key": tok, "X-Debug": tok}, 400, "iria para o provedor"},
		{"token local no cabeçalho do provedor", "POST", "/proxy/anth/v1/messages", "", map[string]string{"x-api-key": cliTok}, 401, ""},
		{"token revogado", "POST", "/proxy/anth/v1/messages", "", map[string]string{"x-api-key": tokRev}, 401, ""},
		{"token explícito errado", "POST", "/proxy/anth/v1/messages", "", map[string]string{"x-api-key": tok, "X-KeyHybrid-Token": "errado"}, 401, ""},
		{"token sem escopo proxy", "POST", "/proxy/anth/v1/messages", "", map[string]string{"x-api-key": tokList}, 403, "escopo"},
		{"cabeçalho que não é o do alias", "POST", "/proxy/pg/x", "", map[string]string{"x-api-key": tokPg}, 401, ""},
		{"trace com token escopado", "TRACE", "/proxy/anth/x", "", map[string]string{"x-api-key": tok}, 405, "Método não permitido"},
		{"trace com token local", "TRACE", "/proxy/anth/x", "", map[string]string{"X-KeyHybrid-Token": cliTok}, 405, "Método não permitido"},
		{"trace minúsculo", "trace", "/proxy/anth/x", "", map[string]string{"x-api-key": tok}, 405, "Método não permitido"},
		{"track", "TRACK", "/proxy/anth/x", "", map[string]string{"x-api-key": tok}, 405, "Método não permitido"},
		{"connect", "CONNECT", "/proxy/anth/x", "", map[string]string{"x-api-key": tok}, 405, "Método não permitido"},
		{"override de método TRACE", "POST", "/proxy/anth/x", "", map[string]string{"x-api-key": tok, "X-HTTP-Method-Override": "trace"}, 405, "Método não permitido"},
		{"override X-HTTP-Method", "POST", "/proxy/anth/x", "", map[string]string{"x-api-key": tok, "X-HTTP-Method": "TRACE"}, 405, "Método não permitido"},
		{"override X-Method-Override", "POST", "/proxy/anth/x", "", map[string]string{"x-api-key": tok, "X-Method-Override": "Trace"}, 405, "Método não permitido"},
		{"override em lista", "POST", "/proxy/anth/x", "", map[string]string{"x-api-key": tok, "X-HTTP-Method-Override": "GET, TRACE"}, 405, "Método não permitido"},
		{"override com sublinhado", "POST", "/proxy/anth/x", "", map[string]string{"x-api-key": tok, "X_HTTP_METHOD_OVERRIDE": "TRACE"}, 405, "Método não permitido"},
		{"override na query", "POST", "/proxy/anth/x?_method=TRACE", "", map[string]string{"x-api-key": tok}, 405, "Método não permitido"},
		{"override na query após ponto e vírgula", "POST", "/proxy/anth/x?a=b;_method=TRACE", "", map[string]string{"x-api-key": tok}, 405, "Método não permitido"},
		{"override na query com ponto e vírgula final", "POST", "/proxy/anth/x?_method=TRACE;", "", map[string]string{"x-api-key": tok}, 405, "Método não permitido"},
		{"override na query em outra caixa", "POST", "/proxy/anth/x?_METHOD=TRACE", "", map[string]string{"x-api-key": tok}, 405, "Método não permitido"},
		{"override na query com token local", "POST", "/proxy/anth/x?a=b;_method=TRACE", "", map[string]string{"X-KeyHybrid-Token": cliTok}, 405, "Método não permitido"},
		// o PHP corta o nome no NUL e copia o escape inválido como veio; o QueryUnescape recusaria o nome inteiro (#105)
		{"override na query com NUL e escape inválido", "POST", "/proxy/anth/x?_method%00%zz=TRACE", "", map[string]string{"X-KeyHybrid-Token": cliTok}, 405, "Método não permitido"},
		{"override na query com nome codificado e escape inválido", "POST", "/proxy/anth/x?%5Fmeth%6fd%00%z=%54RACE", "", map[string]string{"X-KeyHybrid-Token": cliTok}, 405, "Método não permitido"},
	}
	for _, c := range casos {
		req := httptest.NewRequest(c.metodo, c.caminho, strings.NewReader(`{"model":"x"}`))
		req.Host = "127.0.0.1:8090"
		if c.host != "" {
			req.Host = c.host
		}
		for k, v := range c.hdr {
			req.Header.Set(k, v)
		}
		res := httptest.NewRecorder()
		mux.ServeHTTP(res, req)
		if res.Code != c.status || !strings.Contains(res.Body.String(), c.trecho) {
			t.Errorf("%s: status %d (queria %d), corpo %q sem %q", c.nome, res.Code, c.status, res.Body.String(), c.trecho)
		}
		if strings.Contains(res.Body.String(), "segredo-") {
			t.Errorf("%s: a resposta trouxe a chave do alias", c.nome)
		}
	}
	if n, _, _ := prov.visto(); n != 0 {
		t.Fatalf("o provedor recebeu %d chamadas; nenhuma recusa pode chegar a ele", n)
	}
}

// Alias em dois namespaces com cabeçalhos diferentes: o token (escopado ao ns "team") chega no cabeçalho do ns "".
// Ele não segue ao provedor, e a chave do ns "team" sai no cabeçalho desse registro.
func TestProxyTokenDoisNamespaces(t *testing.T) {
	mux, cliTok, _, up, prov := montarProxyComAlias(t)
	body, _ := json.Marshal(map[string]any{
		"alias": "anth", "kind": "service", "base_url": up.URL, "namespace": "team",
		"secret_key": "segredo-team-123456", "auth_header": "x-goog-api-key", "auth_prefix": "",
	})
	res := chamarLocal(t, mux, http.MethodPost, "/api/keyhybrid/keys", string(body), map[string]string{"X-KeyHybrid-Token": cliTok})
	if res.Code != http.StatusOK {
		t.Fatalf("cadastro do ns team = %d: %s", res.Code, res.Body.String())
	}
	_, tok := criarTokenViaAPI(t, mux, cliTok, map[string]any{
		"name": "team-proxy", "scopes": []string{"proxy"}, "aliases": []string{"anth"}, "namespaces": []string{"team"},
	})

	res = chamarLocal(t, mux, http.MethodPost, "/proxy/anth/v1/messages", `{}`, map[string]string{"x-api-key": tok})
	if res.Code != http.StatusOK {
		t.Fatalf("token do ns team no x-api-key = %d: %s", res.Code, res.Body.String())
	}
	n, hdr, _ := prov.visto()
	if n != 1 || hdr.Get("x-goog-api-key") != "segredo-team-123456" || hdr.Get("x-api-key") != "" {
		t.Fatalf("provedor: chamadas=%d x-goog-api-key=%q x-api-key=%q", n, hdr.Get("x-goog-api-key"), hdr.Get("x-api-key"))
	}
	for k, vs := range hdr {
		for _, v := range vs {
			if strings.Contains(strings.ToLower(v), "kh_st_") {
				t.Fatalf("token escopado chegou ao provedor no cabeçalho %s", k)
			}
		}
	}
}

// Prova a discagem anti-SSRF (não só o buildProxyTarget): sem a variável de escape, loopback é bloqueado.
func TestProxyTokenAntiSSRFSemEscape(t *testing.T) {
	mux, cliTok, _, _, prov := montarProxyComAlias(t)
	_, tok := tokenProxy(t, mux, cliTok, "anth-proxy", []string{"proxy"}, "anth")
	t.Setenv("KEYHYBRID_ALLOW_PRIVATE_UPSTREAMS", "")
	proxyTransport.CloseIdleConnections()

	res := chamarLocal(t, mux, http.MethodPost, "/proxy/anth/v1/messages", `{}`, map[string]string{"x-api-key": tok})
	if res.Code != http.StatusForbidden || !strings.Contains(res.Body.String(), "anti-SSRF") {
		t.Fatalf("base_url em loopback sem escape = %d: %s", res.Code, res.Body.String())
	}
	if n, _, _ := prov.visto(); n != 0 {
		t.Fatalf("o provedor recebeu %d chamadas", n)
	}
}

func TestProxyTokenRegressoes(t *testing.T) {
	mux, cliTok, _, up, prov := montarProxyComAlias(t)
	_, tok := tokenProxy(t, mux, cliTok, "anth-proxy", []string{"proxy"}, "anth")

	// Bearer kh_st_ continua valendo num alias x-api-key; o Authorization não segue ao provedor
	res := chamarLocal(t, mux, http.MethodPost, "/proxy/anth/v1/messages", `{}`, map[string]string{"Authorization": "Bearer " + tok})
	_, hdr, _ := prov.visto()
	if res.Code != http.StatusOK || hdr.Get("x-api-key") != segredoAnth || hdr.Get("Authorization") != "" {
		t.Fatalf("Bearer kh_st_ = %d; x-api-key=%q authorization=%q", res.Code, hdr.Get("x-api-key"), hdr.Get("Authorization"))
	}

	// Token no Authorization ou no cabeçalho explícito, com o x-api-key do alias também preenchido: só a chave real segue
	for _, cab := range []map[string]string{
		{"Authorization": "Bearer " + tok, "x-api-key": tok},
		{"X-KeyHybrid-Token": tok, "x-api-key": tok},
	} {
		res = chamarLocal(t, mux, http.MethodPost, "/proxy/anth/v1/messages", `{}`, cab)
		_, h, _ := prov.visto()
		if res.Code != http.StatusOK || h.Get("x-api-key") != segredoAnth || h.Get("Authorization") != "" {
			t.Fatalf("token com x-api-key do alias = %d; x-api-key=%q authorization=%q", res.Code, h.Get("x-api-key"), h.Get("Authorization"))
		}
		for k, vs := range h {
			for _, v := range vs {
				if strings.Contains(strings.ToLower(v), "kh_st_") {
					t.Fatalf("token escopado chegou ao provedor no cabeçalho %s", k)
				}
			}
		}
	}

	// Caminho positivo com auth_prefix: "Token " + kh_st_ no Authorization sai como "Token " + chave real
	cadastrarServico(t, mux, cliTok, "tk", up.URL, "Authorization", "Token ")
	_, tokTk := tokenProxy(t, mux, cliTok, "tk-proxy", []string{"proxy"}, "tk")
	res = chamarLocal(t, mux, http.MethodPost, "/proxy/tk/x", `{}`, map[string]string{"Authorization": "Token " + tokTk})
	_, h, _ := prov.visto()
	if res.Code != http.StatusOK || h.Get("Authorization") != "Token segredo-tk-123456" {
		t.Fatalf("auth_prefix Token = %d; authorization=%q", res.Code, h.Get("Authorization"))
	}
	for k, vs := range h {
		for _, v := range vs {
			if strings.Contains(strings.ToLower(v), "kh_st_") {
				t.Fatalf("token escopado chegou ao provedor no cabeçalho %s", k)
			}
		}
	}

	// Com o token local, o texto kh_st_ na query é dado legítimo (ex.: busca) e segue intacto
	res = chamarLocal(t, mux, http.MethodGet, "/proxy/anth/search?q=kh_st_abc", "", map[string]string{"X-KeyHybrid-Token": cliTok})
	if _, _, q := prov.visto(); res.Code != http.StatusOK || q != "q=kh_st_abc" {
		t.Fatalf("token local com kh_st_ na query = %d, query no provedor %q", res.Code, q)
	}

	// Contrato usado pela sonda: alias inexistente com o token local continua 404
	res = chamarLocal(t, mux, http.MethodGet, "/proxy/alias-inexistente/", "", map[string]string{"X-KeyHybrid-Token": cliTok})
	if res.Code != http.StatusNotFound || !strings.Contains(res.Body.String(), "Chave de serviço não encontrada") {
		t.Fatalf("alias inexistente = %d: %s", res.Code, res.Body.String())
	}

	// Cabeçalho do alias e extra_headers são trocados pelo gateway: um kh_st_ neles não barra a chamada nem segue ao provedor
	corpoGx, _ := json.Marshal(map[string]any{
		"alias": "gx", "kind": "service", "base_url": up.URL, "secret_key": "segredo-gx-123456",
		"auth_header": "Authorization", "auth_prefix": "Bearer ",
		"extra_headers": map[string]string{"x-goog-api-key": "{{secret}}"},
	})
	if res := chamarLocal(t, mux, http.MethodPost, "/api/keyhybrid/keys", string(corpoGx), map[string]string{"X-KeyHybrid-Token": cliTok}); res.Code != http.StatusOK {
		t.Fatalf("cadastro de gx = %d: %s", res.Code, res.Body.String())
	}
	_, tokGx := tokenProxy(t, mux, cliTok, "gx-proxy", []string{"proxy"}, "gx")
	res = chamarLocal(t, mux, http.MethodPost, "/proxy/gx/x", `{}`, map[string]string{"Authorization": "Bearer " + tokGx, "x-goog-api-key": tokGx})
	_, h, _ = prov.visto()
	if res.Code != http.StatusOK || h.Get("x-goog-api-key") != "segredo-gx-123456" || h.Get("Authorization") != "Bearer segredo-gx-123456" {
		t.Fatalf("extra_headers com kh_st_ = %d; x-goog-api-key=%q authorization=%q", res.Code, h.Get("x-goog-api-key"), h.Get("Authorization"))
	}
	for k, vs := range h {
		for _, v := range vs {
			if strings.Contains(strings.ToLower(v), "kh_st_") {
				t.Fatalf("token escopado chegou ao provedor no cabeçalho %s", k)
			}
		}
	}
}

func TestProxyTokenTetoIgualAoV1(t *testing.T) {
	if proxyHTTPClient.Timeout != 5*time.Minute || proxyHTTPClient.Timeout != v1HTTPClient.Timeout {
		t.Fatalf("teto do /proxy = %v, do /v1 = %v; os dois devem ser 5 min", proxyHTTPClient.Timeout, v1HTTPClient.Timeout)
	}
}
