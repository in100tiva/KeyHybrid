package main

import (
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

type relatoDoFilho struct {
	Env        []string
	Status     int
	PaiFechado bool
	Sinais     []string
}

// Não é teste: é o comando filho do kh run nos testes abaixo, que grava o que recebeu em KH_TESTE_SAIDA
func TestAjudanteFilhoProxy(t *testing.T) {
	saida := os.Getenv("KH_TESTE_SAIDA")
	if saida == "" {
		t.Skip("só roda como filho do kh run")
	}
	if os.Getenv("KH_TESTE_COMO_KH") != "" {
		_ = os.Unsetenv("KH_TESTE_COMO_KH")
		os.Exit(runCmd(argsFilhoProxy))
	}
	sinais := make(chan os.Signal, 8)
	signal.Notify(sinais, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	r := relatoDoFilho{Env: os.Environ()}
	_, err := os.ReadFile("/proc/" + strconv.Itoa(os.Getppid()) + "/environ")
	r.PaiFechado = errors.Is(err, fs.ErrPermission)
	req, _ := http.NewRequest(http.MethodPost, os.Getenv("BASE")+"/messages", strings.NewReader("{}"))
	req.Header.Set("x-api-key", os.Getenv("KEY"))
	if resp, err := http.DefaultClient.Do(req); err == nil {
		r.Status = resp.StatusCode
		_ = resp.Body.Close()
	}
	if os.Getenv("KH_TESTE_ESPERA") != "" {
		_ = os.WriteFile(saida+".pronto", nil, 0600)
		for fim := time.Now().Add(20 * time.Second); time.Now().Before(fim) && !existe(saida+".sair"); time.Sleep(20 * time.Millisecond) {
		}
		for len(sinais) > 0 {
			r.Sinais = append(r.Sinais, (<-sinais).String())
		}
	}
	corpo, _ := json.Marshal(r)
	_ = os.WriteFile(saida, corpo, 0600) // sem o relato, o lerRelato falha
}

func existe(p string) bool { _, err := os.Stat(p); return err == nil }

var argsFilhoProxy = []string{"--proxy", "BASE=anth/v1", "-e", "KEY=anth", "--", os.Args[0], "-test.run=^TestAjudanteFilhoProxy$"}

// Gateway de teste por HTTP com o alias "anth"; devolve o arquivo do relato, o contador do /reveal e a leitura dos tokens emitidos
func montarKhRunProxy(t *testing.T) (saida string, prov *provedorFalso, reveals *atomic.Int32, tokens func() []ServiceToken) {
	t.Helper()
	mux, cliTok, _, _, prov := montarProxyComAlias(t)
	if res := chamarLocal(t, mux, http.MethodPost, "/api/keyhybrid/keys", `{"alias":"banco","kind":"secret","secret_key":"segredo-banco-123456"}`, map[string]string{"X-KeyHybrid-Token": cliTok}); res.Code != http.StatusOK {
		t.Fatalf("cadastro de banco = %d", res.Code)
	}
	reveals = &atomic.Int32{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/keyhybrid/reveal" {
			reveals.Add(1)
		}
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	saida = filepath.Join(t.TempDir(), "filho.json")
	t.Setenv("KH_TESTE_SAIDA", saida)
	t.Setenv("KH_GATEWAY", srv.URL)
	for _, v := range []string{"KH_TOKEN", "KEYHYBRID_TOKEN", "KEYHYBRID_FORCE_TOKEN", "kh_token"} {
		t.Setenv(v, cliTok)
	}
	return saida, prov, reveals, func() (toks []ServiceToken) {
		res := chamarLocal(t, mux, http.MethodGet, "/api/keyhybrid/tokens", "", map[string]string{"X-KeyHybrid-Token": cliTok})
		if err := json.Unmarshal(res.Body.Bytes(), &toks); err != nil {
			t.Fatalf("GET /tokens = %d: %v", res.Code, err)
		}
		return toks
	}
}

func lerRelato(t *testing.T, saida string) (r relatoDoFilho) {
	t.Helper()
	corpo, err := os.ReadFile(saida)
	if err != nil || json.Unmarshal(corpo, &r) != nil {
		t.Fatalf("relato do filho: %v %s", err, corpo)
	}
	return r
}

func TestKhRunProxyFilhoNaoRecebeSegredo(t *testing.T) {
	saida, prov, reveals, tokens := montarKhRunProxy(t)
	t.Setenv("no_proxy", "*")
	t.Setenv("NO_PROXY", "corp.local")
	if c := runCmd(argsFilhoProxy); c != 0 {
		t.Fatalf("kh run --proxy = %d", c)
	}
	r := lerRelato(t, saida)
	env := map[string]string{}
	for _, kv := range r.Env {
		k, v, _ := strings.Cut(kv, "=")
		env[k] = v
		if strings.Contains(v, segredoAnth) || strings.Contains(v, os.Getenv("KH_TOKEN")) || slices.Contains([]string{"KH_TOKEN", "KEYHYBRID_TOKEN", "KEYHYBRID_FORCE_TOKEN"}, k) {
			t.Errorf("credencial no ambiente do filho: %s", k)
		}
	}
	if !strings.HasPrefix(env["KEY"], scopedTokenPrefix) || env["BASE"] != os.Getenv("KH_GATEWAY")+"/proxy/anth/v1" || env["no_proxy"] != "*" || env["NO_PROXY"] != "corp.local,127.0.0.1,localhost,::1" {
		t.Errorf("KEY com kh_st_ = %v, BASE = %q, no_proxy = %q, NO_PROXY = %q", strings.HasPrefix(env["KEY"], scopedTokenPrefix), env["BASE"], env["no_proxy"], env["NO_PROXY"])
	}
	if _, hdr, _ := prov.visto(); r.Status != http.StatusOK || hdr.Get("x-api-key") != segredoAnth {
		t.Errorf("chamada pelo gateway = %d; a chave real não chegou ao provedor", r.Status)
	}
	if runtime.GOOS == "linux" && os.Geteuid() != 0 && !r.PaiFechado {
		t.Error("o filho leu o ambiente do kh em /proc")
	}
	if n := reveals.Load(); n != 0 {
		t.Errorf("/reveal chamado %d vezes", n)
	}
	toks := tokens()
	if len(toks) != 1 {
		t.Fatalf("tokens emitidos = %d", len(toks))
	}
	tk := toks[0]
	exp, _ := time.Parse(time.RFC3339, tk.ExpiresAt)
	if !slices.Equal(tk.Scopes, []string{"proxy"}) || !slices.Equal(tk.Aliases, []string{"anth"}) || !slices.Equal(tk.Namespaces, []string{""}) ||
		time.Until(exp) > 24*time.Hour || time.Until(exp) < 23*time.Hour || tk.RevokedAt == "" {
		t.Errorf("token do filho: %+v", tk)
	}
}

func TestKhRunProxyRecusaAntesDeRodar(t *testing.T) {
	saida, _, reveals, tokens := montarKhRunProxy(t)
	filho := argsFilhoProxy[4:]
	gw, tok := os.Getenv("KH_GATEWAY"), os.Getenv("KH_TOKEN")
	for _, c := range []struct {
		nome, gw, tok string
		args          []string
	}{
		{"KH_TOKEN com kh_st_", gw, "kh_st_abc_def", argsFilhoProxy[:4]},
		{"gateway unix", "unix:///tmp/nao-existe.sock", tok, argsFilhoProxy[:4]},
		{"alias que não é de serviço", gw, tok, []string{"--proxy", "BASE=banco", "-e", "KEY=banco"}},
		{"namespace sem o alias", gw, tok, append([]string{"-n", "outro"}, argsFilhoProxy[:4]...)},
		{"caminho com ..", gw, tok, []string{"--proxy", "BASE=anth/../x", "-e", "KEY=anth"}},
		{"sem a variável da chave", gw, tok, []string{"--proxy", "BASE=anth"}},
		{"alias com outra caixa no -e", gw, tok, append(slices.Clone(argsFilhoProxy[:4]), "-e", "OUTRA=ANTH")},
		{"mesma variável nos dois", gw, tok, []string{"--proxy", "KEY=anth", "-e", "KEY=anth"}},
	} {
		t.Run(c.nome, func(t *testing.T) {
			t.Setenv("KH_GATEWAY", c.gw)
			t.Setenv("KH_TOKEN", c.tok)
			if code := runCmd(append(slices.Clone(c.args), filho...)); code != 2 {
				t.Errorf("código = %d, quero 2", code)
			}
		})
	}
	if existe(saida) || reveals.Load() != 0 || len(tokens()) != 0 {
		t.Errorf("recusa rodou o filho (%v), revelou (%d) ou emitiu token (%d)", existe(saida), reveals.Load(), len(tokens()))
	}
}

func TestKhRunProxyRevogaQuandoOFilhoNaoInicia(t *testing.T) {
	_, _, _, tokens := montarKhRunProxy(t)
	if c := runCmd(append(slices.Clone(argsFilhoProxy[:5]), filepath.Join(t.TempDir(), "nao-existe"))); c != 127 {
		t.Fatalf("código = %d, quero 127", c)
	}
	if toks := tokens(); len(toks) != 1 || toks[0].RevokedAt == "" {
		t.Fatalf("token não revogado: %+v", toks)
	}
}

// Gateway que reinicia com o filho no ar (troca o .cli.token) ou não revoga, Ctrl-C na emissão e neto que segura a saída
func TestKhRunProxyRevogacao(t *testing.T) {
	for _, c := range []struct {
		nome, tokenNoFim string
		interrompe       bool
		codigo           int
		aviso            bool
		filho            string
	}{
		{"relê o token trocado no restart", "tok-b", false, 3, false, "exit 3"},
		{"falha avisa e mantém o código do filho", "tok-c", false, 3, true, "exit 3"},
		{"Ctrl-C na emissão não roda o filho", "tok-b", true, 130, false, "exit 3"},
		{"TERM com filho lento e um neto segurando a saída", "tok-b", false, 4, false, "trap 'sleep 3; exit 4' TERM; sleep 20 & kill -TERM $PPID; wait"},
	} {
		t.Run(c.nome, func(t *testing.T) {
			home := t.TempDir()
			for k, v := range map[string]string{"HOME": home, "KEYHYBRID_HOME": home, "KEYHYBRID_CLI_TOKEN_FILE": "", "KH_TOKEN": "", "KEYHYBRID_TOKEN": ""} {
				t.Setenv(k, v)
			}
			_ = os.MkdirAll(filepath.Dir(cliTokenPath()), 0700)
			_ = os.WriteFile(cliTokenPath(), []byte("tok-a"), 0600)
			_ = os.WriteFile(revealTokenPath(), []byte("tok-rev"), 0600)
			var revogados atomic.Int32
			gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				corpo, _ := io.ReadAll(r.Body)
				switch tok := r.Header.Get("X-KeyHybrid-Token"); {
				case r.Method == http.MethodGet:
					_, _ = io.WriteString(w, `[{"alias":"anth","kind":"service","namespace":"loja"}]`)
				case r.URL.Path == "/api/keyhybrid/reveal":
					if string(corpo) != `{"aliases":["outro"],"namespace":"loja"}` {
						t.Errorf("revelou além do alias fora do --proxy: %s", corpo)
					}
					_, _ = io.WriteString(w, `{"secrets":{"outro":"valor-outro"}}`)
				case r.Method == http.MethodPost && tok == "tok-a" && strings.Contains(string(corpo), `"namespaces":["loja"]`):
					_ = os.WriteFile(cliTokenPath(), []byte(c.tokenNoFim), 0600)
					if c.interrompe {
						eu, _ := os.FindProcess(os.Getpid())
						_ = eu.Signal(os.Interrupt)
						time.Sleep(100 * time.Millisecond) // tempo de o sinal chegar ao kh
					}
					w.WriteHeader(http.StatusCreated)
					_, _ = io.WriteString(w, `{"id":"id1","token":"kh_st_id1_x"}`)
				case r.Method == http.MethodDelete && tok == "tok-b" && r.URL.Path == "/api/keyhybrid/tokens/id1":
					revogados.Add(1)
				default:
					w.WriteHeader(http.StatusUnauthorized)
				}
			}))
			defer gw.Close()
			t.Setenv("KH_GATEWAY", gw.URL)

			rd, wr, _ := os.Pipe()
			antigo := os.Stderr
			os.Stderr = wr
			inicio, code := time.Now(), runCmd([]string{"-n", "loja", "--proxy", "BASE=anth", "-e", "KEY=anth", "-e", "OUTRO=outro", "--", "sh", "-c", `[ "$OUTRO" = valor-outro ] || exit 9; ` + c.filho})
			os.Stderr = antigo
			_ = wr.Close()
			stderr, _ := io.ReadAll(rd)
			if code != c.codigo || time.Since(inicio) > 10*time.Second || (revogados.Load() == 1) == c.aviso || strings.Contains(string(stderr), "kh token revoke id1") != c.aviso {
				t.Fatalf("código=%d revogados=%d stderr=%s", code, revogados.Load(), stderr)
			}
		})
	}
}

func TestKhRunProxySinais(t *testing.T) {
	t.Run("quem lê a saída fecha antes", func(t *testing.T) {
		_, _, _, tokens := montarKhRunProxy(t)
		rd, wr, _ := os.Pipe()
		_ = rd.Close()
		kh := exec.Command(os.Args[0], "-test.run=^TestAjudanteFilhoProxy$") // o SIGPIPE só mata quem escreve no fd 1 de verdade; com -cover o filho escreve 2 vezes, morre de SIGPIPE e o kh sai com 1
		kh.Env, kh.Stdout = append(os.Environ(), "KH_TESTE_COMO_KH=1"), wr
		err := kh.Run()
		if toks := tokens(); kh.ProcessState.ExitCode() < 0 || len(toks) != 1 || toks[0].RevokedAt == "" {
			t.Errorf("kh run = %v, tokens = %+v", err, toks)
		}
	})
	for _, c := range []struct {
		sinal  os.Signal
		espera []string
	}{{syscall.SIGTERM, []string{"terminated"}}, {os.Interrupt, nil}, {syscall.SIGHUP, []string{"hangup"}}} {
		t.Run(c.sinal.String(), func(t *testing.T) {
			if signal.Ignored(c.sinal) { // nohup e runners em segundo plano: o kh respeita o sinal ignorado e não o captura
				t.Skipf("%v chega ignorado neste processo", c.sinal)
			}
			saida, _, _, tokens := montarKhRunProxy(t)
			t.Setenv("KH_TESTE_ESPERA", "1")
			fim := make(chan int, 1)
			go func() { fim <- runCmd(argsFilhoProxy) }()
			for limite := time.Now().Add(20 * time.Second); !existe(saida + ".pronto"); time.Sleep(20 * time.Millisecond) {
				if time.Now().After(limite) {
					t.Fatal("o filho não subiu")
				}
			}
			eu, _ := os.FindProcess(os.Getpid())
			if err := eu.Signal(c.sinal); err != nil {
				t.Fatal(err)
			}
			time.Sleep(300 * time.Millisecond) // tempo de o kh repassar (ou não) o sinal
			_ = os.WriteFile(saida+".sair", nil, 0600)
			if code := <-fim; code != 0 {
				t.Fatalf("kh run = %d", code)
			}
			if r := lerRelato(t, saida); !slices.Equal(r.Sinais, c.espera) {
				t.Errorf("sinais no filho = %v, quero %v", r.Sinais, c.espera)
			}
			if toks := tokens(); len(toks) != 1 || toks[0].RevokedAt == "" {
				t.Errorf("token não revogado: %+v", toks)
			}
		})
	}
}
