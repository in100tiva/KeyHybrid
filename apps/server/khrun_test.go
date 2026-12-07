package main

import (
	"bytes"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// Mensagens do kh run dizem o próximo passo e nunca carregam o token nem segredo
func TestRevealSecretsMensagens(t *testing.T) {
	const token = "tok-local-segredo-123456"
	const segredo = "sk-segredo-que-nao-pode-vazar"
	casos := []struct {
		nome    string
		handler http.HandlerFunc
		espera  []string
	}{
		{"alias ausente lista os cadastrados", func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/keyhybrid/keys" {
				if r.Header.Get("X-KeyHybrid-Token") != "" {
					t.Error("listagem de aliases não deve levar o token")
				}
				_, _ = w.Write([]byte(`[{"alias":"openrouter","masked_key":"` + segredo + `"},{"alias":"supabase"}]`))
				return
			}
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"missing":["supabse"]}`))
		}, []string{"alias não cadastrado: supabse", "cadastrados: openrouter, supabase", "cadastre no app KeyHybrid"}},
		{"alias ausente com cofre vazio", func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/keyhybrid/keys" {
				_, _ = w.Write([]byte(`[]`))
				return
			}
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"missing":["x"]}`))
		}, []string{"nenhum alias cadastrado"}},
		{"token recusado", func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
		}, []string{"o token local mudou", "systemctl --user restart keyhybrid.service"}},
		{"outro status", func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(segredo))
		}, []string{"HTTP 500", "journalctl --user -u keyhybrid.service"}},
	}
	for _, c := range casos {
		t.Run(c.nome, func(t *testing.T) {
			srv := httptest.NewServer(c.handler)
			defer srv.Close()
			var buf bytes.Buffer
			if _, code := revealSecrets(&buf, srv.URL, token, []string{"supabse"}); code != 1 {
				t.Fatalf("código = %d, esperado 1", code)
			}
			conferirMensagem(t, buf.String(), c.espera, token, segredo)
		})
	}

	t.Run("gateway fora", func(t *testing.T) {
		srv := httptest.NewServer(http.NotFoundHandler())
		gw := srv.URL
		srv.Close() // porta fechada: conexão recusada
		var buf bytes.Buffer
		if _, code := revealSecrets(&buf, gw, token, []string{"a"}); code != 1 {
			t.Fatalf("código = %d, esperado 1", code)
		}
		conferirMensagem(t, buf.String(), []string{"não está respondendo em " + gw, "systemctl --user start keyhybrid.service", "abra o app KeyHybrid"}, token, segredo)
	})
}

func TestAvisoProxy(t *testing.T) {
	itens := []khListItem{
		{Alias: "anth", Kind: "service", Provider: "outro"},
		{Alias: "gh", Kind: "service", Provider: "github"},
		{Alias: "vc", Kind: "service", Provider: "vercel"},
		{Alias: "ia", Kind: "ai", Provider: "openrouter"},
		{Alias: "pub", Kind: "service"}, // listagem sem o token local: sem provedor
		{Alias: "oa", Kind: "service", Provider: "openai", Namespace: "proj"},
	}
	var buf bytes.Buffer
	avisarProxy(&buf, itens, "", []string{"ANTH", "gh", "vc", "ia", "pub", "oa"})
	if linhas := strings.Split(strings.TrimSpace(buf.String()), "\n"); len(linhas) != 1 || !strings.Contains(linhas[0], "--proxy NOME_URL=ANTH") {
		t.Fatalf("aviso inesperado:\n%s", buf.String())
	}
	buf.Reset()
	avisarProxy(&buf, itens, "PROJ", []string{"oa"})
	if !strings.Contains(buf.String(), "--proxy NOME_URL=oa") {
		t.Fatalf("namespace sem aviso:\n%s", buf.String())
	}
	buf.Reset()
	avisarProxy(&buf, nil, "", []string{"anth"})
	if buf.Len() != 0 {
		t.Fatalf("listagem falha não pode avisar:\n%s", buf.String())
	}
}

// Roda f com o os.Stderr trocado por um pipe e devolve o que foi escrito nele
func capturarStderr(t *testing.T, f func() int) (int, string) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	antigo := os.Stderr
	os.Stderr = w
	defer func() { os.Stderr = antigo }()
	var buf bytes.Buffer
	pronto := make(chan struct{})
	go func() { _, _ = io.Copy(&buf, r); close(pronto) }()
	code := f()
	os.Stderr = antigo
	_ = w.Close()
	<-pronto
	_ = r.Close()
	return code, buf.String()
}

// Sem --proxy, o kh run avisa no stderr ao revelar chave de serviço, sem mudar o código de saída
func TestKhRunAvisoProxy(t *testing.T) {
	const segredo = "segredo-svc-123456"
	var listagens atomic.Int32
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/keyhybrid/reveal":
			if r.Header.Get("X-KeyHybrid-Reveal-Token") != "tok-rev" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = io.WriteString(w, `{"secrets":{"svc":"`+segredo+`"}}`)
		case "/api/keyhybrid/keys":
			listagens.Add(1)
			if r.Header.Get("X-KeyHybrid-Reveal-Token") != "" || r.Header.Get("X-KeyHybrid-Token") == "tok-rev" {
				t.Error("o token de revelação foi para a listagem")
			}
			if r.Header.Get("X-KeyHybrid-Token") != "tok-cli" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = io.WriteString(w, `[{"alias":"svc","kind":"service","provider":"outro"}]`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	gw := httptest.NewServer(h)
	defer gw.Close()
	home := t.TempDir()
	sock := filepath.Join(home, "gw.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	gwUnix := &http.Server{Handler: h}
	go func() { _ = gwUnix.Serve(ln) }()
	defer gwUnix.Close()
	gwTLS := httptest.NewTLSServer(h)
	defer gwTLS.Close()
	ca := filepath.Join(home, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: gwTLS.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KEYHYBRID_TLS_CA", ca)
	t.Setenv("HOME", home)
	t.Setenv("KEYHYBRID_HOME", home)
	t.Setenv("KH_GATEWAY", gw.URL)
	for _, v := range []string{"KH_TOKEN", "KEYHYBRID_TOKEN", "KEYHYBRID_CLI_TOKEN_FILE"} {
		t.Setenv(v, "")
	}
	if err := os.MkdirAll(filepath.Dir(revealTokenPath()), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(revealTokenPath(), []byte("tok-rev\n"), 0600); err != nil {
		t.Fatal(err)
	}
	// o filho confere que recebeu o segredo e sai com 3: o código do filho tem de chegar intacto
	args := []string{"-e", "X=svc", "--", "sh", "-c", `test "$X" = ` + segredo + ` || exit 9; exit 3`}
	casos := []struct {
		nome, tokenLocal, envNome, envValor, gateway string
		avisa                                        bool
		listagens                                    int32
	}{
		{"token local aceito", "tok-cli", "", "", gw.URL, true, 1},
		{"token local recusado", "outro", "", "", gw.URL, false, 1},
		{"KH_TOKEN definido", "tok-cli", "KH_TOKEN", "tok-rev", gw.URL, false, 0},
		{"KEYHYBRID_TOKEN definido", "tok-cli", "KEYHYBRID_TOKEN", "tok-rev", gw.URL, false, 0},
		{"gateway unix", "tok-cli", "", "", "unix://" + sock, false, 0},
		{"gateway https", "tok-cli", "", "", gwTLS.URL, false, 0},
	}
	for _, c := range casos {
		t.Run(c.nome, func(t *testing.T) {
			listagens.Store(0)
			t.Setenv("KH_GATEWAY", c.gateway)
			if c.envNome != "" {
				t.Setenv(c.envNome, c.envValor)
			}
			if err := os.WriteFile(cliTokenPath(), []byte(c.tokenLocal), 0600); err != nil {
				t.Fatal(err)
			}
			code, saida := capturarStderr(t, func() int { return runCmd(args) })
			if code != 3 {
				t.Fatalf("código = %d, esperado 3; stderr:\n%s", code, saida)
			}
			if got := strings.Contains(saida, "--proxy NOME_URL=svc"); got != c.avisa {
				t.Errorf("aviso = %v, esperado %v; stderr:\n%s", got, c.avisa, saida)
			}
			if n := listagens.Load(); n != c.listagens {
				t.Errorf("listagens = %d, esperado %d", n, c.listagens)
			}
			conferirMensagem(t, saida, nil, segredo, "tok-cli", "tok-rev")
		})
	}
}

// http://LOCALHOST passa no hostAllowed, mas o Go só pula o proxy para "localhost" em minúsculas
func TestKhClientSemProxyLocal(t *testing.T) {
	for _, gw := range []string{"http://LOCALHOST:8090", "http://127.0.0.1:8090", "unix:///tmp/kh.sock"} {
		if khClientForGateway(gw).Transport.(*http.Transport).Proxy != nil {
			t.Errorf("%s: o cliente do kh usa o proxy do ambiente", gw)
		}
	}
	if khClientForGateway("https://kh.exemplo.com").Transport.(*http.Transport).Proxy == nil {
		t.Error("https:// perdeu o proxy do ambiente")
	}
}

func conferirMensagem(t *testing.T, msg string, espera []string, proibidos ...string) {
	t.Helper()
	for _, e := range espera {
		if !strings.Contains(msg, e) {
			t.Errorf("mensagem sem %q:\n%s", e, msg)
		}
	}
	for _, p := range proibidos {
		if strings.Contains(msg, p) {
			t.Errorf("mensagem vazou %q:\n%s", p, msg)
		}
	}
}

// KH_TOKEN_SCOPED=1: o kh run manda o token do ambiente em X-KeyHybrid-Token mesmo sem enxergar o prefixo kh_st_.
func TestKhRunTokenEscopadoForcado(t *testing.T) {
	var mu sync.Mutex
	var vistos []http.Header
	recusar := 0 // status da recusa; 0 = atende
	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		vistos = append(vistos, r.Header.Clone())
		negar := recusar
		mu.Unlock()
		if negar != 0 {
			w.WriteHeader(negar)
			return
		}
		_, _ = io.WriteString(w, `{"secrets":{"ia":"valor"}}`)
	}))
	defer gw.Close()
	ultimo := func() (escopado, revelacao string, n int) {
		mu.Lock()
		defer mu.Unlock()
		if len(vistos) == 0 {
			return "", "", 0
		}
		h := vistos[len(vistos)-1]
		return h.Get("X-KeyHybrid-Token"), h.Get("X-KeyHybrid-Reveal-Token"), len(vistos)
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("KEYHYBRID_HOME", home)
	t.Setenv("KH_GATEWAY", gw.URL)
	t.Setenv("KH_TOKEN", "")
	t.Setenv("KEYHYBRID_TOKEN", "")
	t.Setenv("KH_TOKEN_SCOPED", "")
	const marcador = "MARCADOR_TROCADO_NO_TRANSPORTE"
	const escopado = "kh_st_abcdefghijklmno_0123456789abcdef0123456789abcdef"

	// Sem a opção nada muda: token sem prefixo vai no cabeçalho de revelação, kh_st_ no do token
	if _, code := revealSecrets(io.Discard, gw.URL, marcador, []string{"ia"}); code != 0 {
		t.Fatalf("revealSecrets sem a opção: code %d", code)
	}
	if e, r, _ := ultimo(); e != "" || r != marcador {
		t.Fatalf("sem a opção: X-KeyHybrid-Token=%q X-KeyHybrid-Reveal-Token=%q", e, r)
	}
	if _, code := revealSecrets(io.Discard, gw.URL, escopado, []string{"ia"}); code != 0 {
		t.Fatalf("revealSecrets com kh_st_: code %d", code)
	}
	if e, r, _ := ultimo(); e != escopado || r != "" {
		t.Fatalf("kh_st_: X-KeyHybrid-Token=%q X-KeyHybrid-Reveal-Token=%q", e, r)
	}

	// Com a opção, o marcador vai no cabeçalho do token escopado e nunca no de revelação
	t.Setenv("KH_TOKEN_SCOPED", "1")
	got, code := revealSecrets(io.Discard, gw.URL, marcador, []string{"ia"})
	if code != 0 || got["ia"] != "valor" {
		t.Fatalf("revealSecrets com KH_TOKEN_SCOPED=1: %v, %d", got, code)
	}
	if e, r, _ := ultimo(); e != marcador || r != "" {
		t.Fatalf("KH_TOKEN_SCOPED=1: X-KeyHybrid-Token=%q X-KeyHybrid-Reveal-Token=%q", e, r)
	}

	// 401 de token escopado: a mensagem não manda reiniciar o serviço nem repete o token
	// 403 (sem escopo reveal, ou /reveal fechado pelo --remote-minimal): aponta o /proxy, não o journalctl do serviço
	for status, quer := range map[int]string{http.StatusUnauthorized: "token escopado recusado", http.StatusForbidden: "--remote-minimal"} {
		mu.Lock()
		recusar = status
		mu.Unlock()
		var msg bytes.Buffer
		if _, code := revealSecrets(&msg, gw.URL, marcador, []string{"ia"}); code != 1 {
			t.Fatalf("%d com token escopado: code %d", status, code)
		}
		if m := msg.String(); !strings.Contains(m, quer) || strings.Contains(m, "systemctl") || strings.Contains(m, "journalctl") || strings.Contains(m, marcador) {
			t.Fatalf("mensagem do %d de token escopado: %q", status, m)
		}
	}
	mu.Lock()
	recusar = 0
	mu.Unlock()

	// Sem KH_TOKEN/KEYHYBRID_TOKEN a opção é erro de uso: o arquivo do token de revelação não vai no cabeçalho errado
	_ = os.MkdirAll(filepath.Join(home, ".keyhybrid"), 0700)
	_ = os.WriteFile(revealTokenPath(), []byte("token-de-revelacao-do-arquivo\n"), 0600)
	_, _, antes := ultimo()
	code, stderr := capturarStderr(t, func() int { return runCmd([]string{"--env", "X=ia", "--", "nao-roda"}) })
	if _, _, depois := ultimo(); code != 2 || depois != antes || !strings.Contains(stderr, "KH_TOKEN_SCOPED") {
		t.Fatalf("KH_TOKEN_SCOPED=1 sem token no ambiente: code=%d pedidos=%d stderr=%q", code, depois-antes, stderr)
	}

	// --proxy emite o token do filho com o token local: com token escopado forçado, recusa antes de falar com o gateway
	t.Setenv("KH_TOKEN", marcador)
	_, _, antes = ultimo()
	var codeProxy int
	_, stderr = capturarStderr(t, func() int { _, _, codeProxy = gatewayDoProxy("", []string{"ia"}); return codeProxy })
	if _, _, depois := ultimo(); codeProxy != 2 || depois != antes || strings.Contains(stderr, marcador) {
		t.Fatalf("--proxy com KH_TOKEN_SCOPED=1: code=%d pedidos=%d stderr=%q", codeProxy, depois-antes, stderr)
	}
}
