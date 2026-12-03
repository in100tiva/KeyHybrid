package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/router"
)

func pedidoDeTeste(t *testing.T, aliases, cwd string, argv ...string) *pedidoRevelacao {
	t.Helper()
	p, err := novoPedido("local-cli", "dev", strings.Split(aliases, ","), comandoDeclarado{Argv: argv, Exe: "/usr/bin/psql", Cwd: cwd})
	if err != nil {
		t.Fatalf("novoPedido: %v", err)
	}
	return p
}

func pedirEmSegundoPlano(ctx context.Context, a *aprovacoes, p *pedidoRevelacao) <-chan string {
	fim := make(chan string, 1)
	go func() {
		desfecho, _ := a.aguardar(ctx, p)
		fim <- desfecho
	}()
	return fim
}

func esperarPendentes(t *testing.T, a *aprovacoes, n int) []visaoPedido {
	t.Helper()
	for limite := time.Now().Add(5 * time.Second); time.Now().Before(limite); time.Sleep(time.Millisecond) {
		if lista := a.listar(); len(lista) == n {
			return lista
		}
	}
	t.Fatalf("a fila não chegou a %d pendentes", n)
	return nil
}

// decidirPedido deixa o pedido pendente, decide e confere o desfecho.
func decidirPedido(t *testing.T, a *aprovacoes, p *pedidoRevelacao, permitir, janela bool, quer string) {
	t.Helper()
	fim := pedirEmSegundoPlano(t.Context(), a, p)
	esperarPendentes(t, a, 1)
	if !a.decidir(p.ID, permitir, janela) {
		t.Fatal("decidir recusou um pedido pendente")
	}
	if got := <-fim; got != quer {
		t.Fatalf("desfecho %q, quer %q", got, quer)
	}
	if a.decidir(p.ID, true, true) || len(a.listar()) != 0 {
		t.Fatal("o pedido decidido continuou na fila")
	}
}

func conferirImediato(t *testing.T, a *aprovacoes, p *pedidoRevelacao, quer string) time.Duration {
	t.Helper()
	antes := len(a.listar())
	got, falta := a.aguardar(t.Context(), p)
	if got != quer || len(a.listar()) != antes {
		t.Fatalf("desfecho %q, quer %q sem entrar na fila", got, quer)
	}
	return falta
}

func TestNovoPedidoRecusaEntradaInvalida(t *testing.T) {
	bom := comandoDeclarado{Argv: []string{"psql", "-c"}, Exe: "/usr/bin/psql", Cwd: "/tmp", Ancestrais: []string{"bash"}}
	if n, err := validarComando(bom); err != nil || n != 27 {
		t.Fatalf("comando válido: %d bytes, erro %v", n, err)
	}
	casos := map[string]func(c *comandoDeclarado, aliases *[]string){
		"sem argv":         func(c *comandoDeclarado, _ *[]string) { c.Argv = nil },
		"65 itens":         func(c *comandoDeclarado, _ *[]string) { c.Argv = make([]string, 65) },
		"item grande":      func(c *comandoDeclarado, _ *[]string) { c.Argv = []string{strings.Repeat("a", 4097)} },
		"soma acima":       func(c *comandoDeclarado, _ *[]string) { c.Argv = slices.Repeat([]string{strings.Repeat("a", 4096)}, 8) },
		"UTF-8 inválido":   func(c *comandoDeclarado, _ *[]string) { c.Argv = []string{"\xff"} },
		"exe relativo":     func(c *comandoDeclarado, _ *[]string) { c.Exe = "psql" },
		"cwd relativo":     func(c *comandoDeclarado, _ *[]string) { c.Cwd = "." },
		"9 ancestrais":     func(c *comandoDeclarado, _ *[]string) { c.Ancestrais = make([]string, 9) },
		"sem alias":        func(_ *comandoDeclarado, al *[]string) { *al = nil },
		"17 aliases":       func(_ *comandoDeclarado, al *[]string) { *al = slices.Repeat([]string{"a"}, 17) },
		"todos os aliases": func(_ *comandoDeclarado, al *[]string) { *al = []string{"*"} },
	}
	for nome, estragar := range casos {
		c, aliases := bom, []string{"banco"}
		estragar(&c, &aliases)
		if _, err := novoPedido("local-cli", "", aliases, c); !errors.Is(err, errPedidoInvalido) {
			t.Errorf("%s: erro %v, quer errPedidoInvalido", nome, err)
		}
	}
}

func TestPedidoExpiraSemPausarOAlias(t *testing.T) {
	a := novasAprovacoes()
	if a.prazo != 60*time.Second || a.janela != 15*time.Minute || a.pausa != 30*time.Second || a.limite != 8 {
		t.Fatalf("padrões trocados: %v %v %v %d", a.prazo, a.janela, a.pausa, a.limite)
	}
	a.prazo = 10 * time.Millisecond
	for range 2 { // o segundo também expira: sem cooldown
		p := pedidoDeTeste(t, "banco", "/a", "psql")
		if got, _ := a.aguardar(t.Context(), p); got != desfechoExpirado || a.decidir(p.ID, true, false) {
			t.Fatal("pedido vencido não expirou")
		}
		func() { defer func() { _ = recover().(string) }(); a.aguardar(t.Context(), p) }() // reaproveitar o pedido é erro de programação: pânico
	}
	a.prazo = time.Minute
	p := pedidoDeTeste(t, "banco", "/a", "psql")
	pedirEmSegundoPlano(t.Context(), a, p)
	esperarPendentes(t, a, 1)
	a.mu.Lock()
	p.ExpiraEm = relogio() // a máquina dormiu: o prazo venceu e o timer ainda não disparou
	a.mu.Unlock()
	if a.decidir(p.ID, true, false) {
		t.Fatal("pedido vencido durante a suspensão foi aprovado")
	}
}

func TestRecusaECancelamentoPausamOAlias(t *testing.T) {
	for _, quer := range []string{desfechoRecusado, desfechoCancelado} {
		a := novasAprovacoes()
		p := pedidoDeTeste(t, "Banco,Admin", "/a", "psql")
		if quer == desfechoRecusado {
			decidirPedido(t, a, p, false, true, quer)
		} else {
			ctx, cancelar := context.WithCancel(t.Context())
			fim := pedirEmSegundoPlano(ctx, a, p)
			esperarPendentes(t, a, 1)
			cancelar()
			if got := <-fim; got != quer || len(a.listar()) != 0 {
				t.Fatalf("desfecho %q, quer %q e fila vazia", got, quer)
			}
		}
		falta := conferirImediato(t, a, pedidoDeTeste(t, "alfa,banco", "/b", "outro"), desfechoPausa)
		if falta <= 0 || falta > a.pausa {
			t.Fatalf("falta %v da pausa", falta)
		}
		decidirPedido(t, a, pedidoDeTeste(t, "outro-alias", "/a", "psql"), true, false, desfechoAprovado)
		for alvo := range a.pausas {
			a.pausas[alvo] = time.Now() // vence a pausa
		}
		decidirPedido(t, a, pedidoDeTeste(t, "Banco,Admin", "/a", "psql"), true, false, desfechoAprovado)
	}
}

func TestJanelaPorAliasComandoEPasta(t *testing.T) {
	a := novasAprovacoes()
	igual := func() *pedidoRevelacao { return pedidoDeTeste(t, "banco", "/a", "psql", "-l") }
	decidirPedido(t, a, igual(), true, false, desfechoAprovado) // sem a caixa, não abre janela
	decidirPedido(t, a, igual(), true, true, desfechoAprovado)
	conferirImediato(t, a, igual(), desfechoJanela)
	if fim := a.janelas[igual().chave]; fim != fim.Round(0) || time.Until(fim) < a.janela-time.Minute || time.Until(fim) > a.janela {
		t.Fatal("a janela precisa durar 15 min sem o relógio monotônico, que para com a máquina suspensa")
	}
	decidirPedido(t, a, pedidoDeTeste(t, "banco", "/a", "psql -l"), true, false, desfechoAprovado) // um item só: outro comando
	decidirPedido(t, a, pedidoDeTeste(t, "banco", "/b", "psql", "-l"), false, true, desfechoRecusado)
	conferirImediato(t, a, igual(), desfechoJanela) // a janela passa antes da pausa
	clear(a.pausas)
	a.janelas[igual().chave] = time.Now() // vence a janela

	// a recusa fecha a janela do mesmo pedido e leva junto a fila do alias
	p, q := igual(), igual()
	fimP, fimQ := pedirEmSegundoPlano(t.Context(), a, p), pedirEmSegundoPlano(t.Context(), a, q)
	fimIrmao := pedirEmSegundoPlano(t.Context(), a, pedidoDeTeste(t, "x,banco", "/b", "psql"))
	pedirEmSegundoPlano(t.Context(), a, pedidoDeTeste(t, "livre", "/a", "psql", "-l"))
	esperarPendentes(t, a, 4)
	if !a.decidir(p.ID, true, true) || !a.decidir(q.ID, false, false) || len(a.listar()) != 1 ||
		<-fimP != desfechoAprovado || <-fimQ != desfechoRecusado || <-fimIrmao != desfechoRecusado {
		t.Fatal("a recusa precisa tirar da fila só os pedidos do mesmo alias")
	}
	conferirImediato(t, a, igual(), desfechoPausa)

	// janela e pausa separam namespace, conjunto de aliases e executável; caixa, ordem e ancestrais não contam
	base := pedidoDeTeste(t, "a,b", "/a", "psql")
	for caso, mesma := range map[string]bool{
		"DEV B,A /usr/bin/psql": true, "prod a,b /usr/bin/psql": false,
		"dev a /usr/bin/psql": false, "dev a,b /tmp/psql": false,
	} {
		c := strings.Fields(caso)
		p, err := novoPedido("x", c[0], strings.Split(c[1], ","), comandoDeclarado{[]string{"psql"}, c[2], "/a", []string{"sh"}})
		if err != nil || (p.chave == base.chave) != mesma || slices.Contains(p.alvos, base.alvos[0]) == (c[0] == "prod") {
			t.Errorf("%s: janela ou pausa trocada (erro %v)", caso, err)
		}
	}
}

func TestFilaCheiaRecusaONonoPedido(t *testing.T) {
	a := novasAprovacoes()
	for i := range 8 {
		pedirEmSegundoPlano(t.Context(), a, pedidoDeTeste(t, fmt.Sprint("a", i), "/a", "psql"))
	}
	esperarPendentes(t, a, 8)
	conferirImediato(t, a, pedidoDeTeste(t, "nono", "/a", "psql"), desfechoCheia)
}

func TestListarEmOrdemEEscapado(t *testing.T) {
	a := novasAprovacoes()
	a.limite = 20
	// bidi, preenchimento invisível e "a" cirílico pelo número: o fonte fica sem caractere escondido
	bidi, invisivel, cirilico := string(rune(0x202E)), string(rune(0x3164)), string(rune(0x0430))
	var ids []string
	for i := range 20 {
		p, err := novoPedido("local-cli"+bidi, "dev"+invisivel, []string{"banco"}, comandoDeclarado{
			Argv: []string{"x" + invisivel + "\x1b[2K\n"}, Exe: "/usr/bin/b" + cirilico + "sh",
			Cwd: "/a" + invisivel, Ancestrais: []string{"sh" + bidi},
		})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, p.ID)
		pedirEmSegundoPlano(t.Context(), a, p)
		esperarPendentes(t, a, i+1)
	}
	for i, v := range a.listar() {
		if v.ID != ids[i] {
			t.Fatalf("posição %d fora da ordem de chegada", i)
		}
	}
	v := a.listar()[0]
	for _, s := range []string{v.Ator, v.Namespace, v.Argv[0], v.Exe, v.Cwd, v.Ancestrais[0]} {
		if strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || r > '~' }) {
			t.Errorf("exibição sem escape: %+q", s)
		}
	}
	if v.BytesTotal != 33 || v.ExpiraEm.Sub(v.CriadoEm) != a.prazo {
		t.Fatalf("total ou prazo errado: %+v", v)
	}
}

// O ctx termina e a decisão chega ao mesmo tempo: quem tira o pedido da fila primeiro vence, e os dois lados concordam.
func TestCorridaEntreDecisaoEFimDaEspera(t *testing.T) {
	a := novasAprovacoes()
	for i := range 200 {
		ctx, cancelar := context.WithCancel(t.Context())
		p := pedidoDeTeste(t, fmt.Sprint("a", i), "/a", "psql")
		fim := pedirEmSegundoPlano(ctx, a, p)
		esperarPendentes(t, a, 1)
		cancelar()
		decidiu := a.decidir(p.ID, true, false)
		if desfecho := <-fim; decidiu != (desfecho == desfechoAprovado) {
			t.Fatalf("decidir=%v e desfecho %q", decidiu, desfecho)
		}
	}
}

const (
	cliDeTeste   = "cli-de-teste-0123456789"
	revDeTeste   = "rev-de-teste-0123456789"
	marcadorArgv = "marcador-argv-86"
	corpoPedido  = `{"aliases":["ia"],"comando":{"argv":["psql","` + marcadorArgv + `"],"exe":"/usr/bin/psql","cwd":"/tmp","ancestrais":["bash"]}}`
)

var (
	hdrCLI = map[string]string{"X-KeyHybrid-Token": cliDeTeste}
	hdrApp = map[string]string{"X-KeyHybrid-Reveal-Token": revDeTeste}
)

// servidorEmAprovacao sobe só o /reveal e as rotas do app, com o modo aprovação ligado e ReadTimeout curto:
// o net/http zera o prazo de leitura depois do corpo, e o teste principal espera além dele para provar que o pedido não cai.
func servidorEmAprovacao(t *testing.T) (core.App, *aprovacoes, *httptest.Server) {
	t.Helper()
	app := abrirVaultEm(t, t.TempDir())
	aplicar(t, app, "replace", entradaIA("ia", segredoIA, true))
	a := novasAprovacoes()
	a.modoAprovacao, a.prazo = true, 5*time.Second
	r, err := apis.NewRouter(app)
	if err != nil {
		t.Fatal(err)
	}
	r.POST("/api/keyhybrid/reveal", revealHandlerWithConfig(app, cliDeTeste, revDeTeste, ServerConfig{}, a))
	bindAprovacaoRoutes(app, revDeTeste, a,
		func(p string, h func(*core.RequestEvent) error) { r.GET(p, h) },
		func(p string, h func(*core.RequestEvent) error) { r.POST(p, h) },
	)
	mux, err := r.BuildMux()
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(mux)
	srv.Config.ReadTimeout = 250 * time.Millisecond
	srv.Start()
	t.Cleanup(srv.Close)
	return app, a, srv
}

// chamarServidor não usa t: roda também em goroutine. Devolve "status corpo".
func chamarServidor(srv *httptest.Server, metodo, rota, corpo string, hdr map[string]string) string {
	req, _ := http.NewRequest(metodo, srv.URL+rota, strings.NewReader(corpo))
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	res, err := srv.Client().Do(req)
	if err != nil {
		return "0 " + err.Error()
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return fmt.Sprint(res.StatusCode, " ", string(b))
}

func revelarEmSegundoPlano(srv *httptest.Server, hdr map[string]string) <-chan string {
	fim := make(chan string, 1)
	go func() { fim <- chamarServidor(srv, http.MethodPost, "/api/keyhybrid/reveal", corpoPedido, hdr) }()
	return fim
}

func decidirPeloApp(t *testing.T, srv *httptest.Server, id string, permitir bool) string {
	t.Helper()
	return chamarServidor(srv, http.MethodPost, "/api/keyhybrid/approvals/"+id, fmt.Sprintf(`{"allow":%v}`, permitir), hdrApp)
}

const usoAntigo = "2026-01-01T00:00:00Z"

// trocarUso grava ultimo_uso_em (se novo != "") e devolve o valor que estava lá.
func trocarUso(t *testing.T, app core.App, novo string) string {
	t.Helper()
	rec, err := app.FindFirstRecordByData("vault_keys", "alias", "ia")
	if err != nil {
		t.Fatal(err)
	}
	antes := rec.GetString("ultimo_uso_em")
	if novo != "" {
		rec.Set("ultimo_uso_em", novo)
		if err := app.SaveNoValidate(rec); err != nil {
			t.Fatal(err)
		}
	}
	return antes
}

func TestRevealLocalEsperaOApp(t *testing.T) {
	app, a, srv := servidorEmAprovacao(t)
	trocarUso(t, app, usoAntigo)

	// 1. pendente além do ReadTimeout, visível só ao app, e entregue depois de Permitir
	fim := revelarEmSegundoPlano(srv, hdrCLI)
	id := esperarPendentes(t, a, 1)[0].ID
	lista := chamarServidor(srv, http.MethodGet, "/api/keyhybrid/approvals", "", hdrApp)
	if !strings.HasPrefix(lista, "200 ") || !strings.Contains(lista, `"mode":"approval"`) || !strings.Contains(lista, `"total":1`) || strings.Contains(lista, segredoIA) {
		t.Fatalf("GET /approvals: %s", lista)
	}
	time.Sleep(600 * time.Millisecond)
	if r := decidirPeloApp(t, srv, id, true); !strings.HasPrefix(r, "200 ") {
		t.Fatalf("Permitir: %s", r)
	}
	if r := <-fim; !strings.HasPrefix(r, "200 ") || !strings.Contains(r, segredoIA) {
		t.Fatalf("reveal aprovado: %.80s", r)
	}
	if trocarUso(t, app, usoAntigo) == usoAntigo {
		t.Fatal("a revelação aprovada não contou como uso")
	}

	// 2. o mesmo pedido volta a esperar (sem janela); Recusar dá 403 denied e não conta uso
	fim = revelarEmSegundoPlano(srv, hdrCLI)
	id = esperarPendentes(t, a, 1)[0].ID
	if r := decidirPeloApp(t, srv, id, false); !strings.HasPrefix(r, "200 ") {
		t.Fatalf("Recusar: %s", r)
	}
	if r := <-fim; !strings.HasPrefix(r, "403 ") || !strings.Contains(r, `"decision":"denied"`) || strings.Contains(r, segredoIA) {
		t.Fatalf("reveal recusado: %s", r)
	}
	if trocarUso(t, app, "") != usoAntigo {
		t.Fatal("revelação recusada contou como uso")
	}
	if r := decidirPeloApp(t, srv, id, true); !strings.HasPrefix(r, "404 ") {
		t.Fatalf("decidir de novo: %s", r)
	}

	// 3. logo depois da recusa o alias fica em pausa: 429 sem pendente
	if r := chamarServidor(srv, http.MethodPost, "/api/keyhybrid/reveal", corpoPedido, hdrApp); !strings.HasPrefix(r, "429 ") || !strings.Contains(r, `"decision":"cooldown"`) || !strings.Contains(r, `"retry_after"`) || len(a.listar()) != 0 {
		t.Fatalf("pausa: %s", r)
	}

	// 4. o audit guarda pedido e desfecho com o comando, sem segredo nem token
	evs, err := app.FindAllRecords("audit_events")
	if err != nil {
		t.Fatal(err)
	}
	acoes := map[string]bool{}
	for _, ev := range evs {
		b, _ := json.Marshal(ev)
		for _, proibido := range []string{segredoIA, cliDeTeste, revDeTeste} {
			if strings.Contains(string(b), proibido) {
				t.Fatalf("audit %s vazou segredo ou token", ev.GetString("action"))
			}
		}
		if ev.GetString("alias") == "ia" && strings.Contains(ev.GetString("detail"), marcadorArgv) {
			acoes[ev.GetString("action")] = true
		}
	}
	for _, quer := range []string{"reveal.pending", "reveal.approved", "reveal.denied", "reveal.cooldown"} {
		if !acoes[quer] {
			t.Errorf("audit sem %s com alias e argv (tem %v)", quer, acoes)
		}
	}
}

func TestRevealLocalExpiraSemDecisao(t *testing.T) {
	_, a, srv := servidorEmAprovacao(t)
	a.prazo = 150 * time.Millisecond
	if r := chamarServidor(srv, http.MethodPost, "/api/keyhybrid/reveal", corpoPedido, hdrCLI); !strings.HasPrefix(r, "403 ") || !strings.Contains(r, `"decision":"expired"`) || len(a.listar()) != 0 {
		t.Fatalf("expirar: %s", r)
	}
}

func TestRevealJanelaDoApp(t *testing.T) {
	app, a, srv := servidorEmAprovacao(t)
	fim := revelarEmSegundoPlano(srv, hdrCLI)
	id := esperarPendentes(t, a, 1)[0].ID
	if r := chamarServidor(srv, http.MethodPost, "/api/keyhybrid/approvals/"+id, `{"allow":true,"window_15min":true}`, hdrApp); !strings.HasPrefix(r, "200 ") {
		t.Fatalf("Permitir com janela: %s", r)
	}
	if r := <-fim; !strings.HasPrefix(r, "200 ") || !strings.Contains(r, segredoIA) {
		t.Fatalf("reveal aprovado: %.80s", r)
	}
	// dentro da janela o mesmo pedido sai na hora, sem pendente, e o audit registra reveal.window
	if r := chamarServidor(srv, http.MethodPost, "/api/keyhybrid/reveal", corpoPedido, hdrCLI); !strings.HasPrefix(r, "200 ") || !strings.Contains(r, segredoIA) || len(a.listar()) != 0 {
		t.Fatalf("reveal na janela: %.80s", r)
	}
	if _, err := app.FindFirstRecordByData("audit_events", "action", "reveal.window"); err != nil {
		t.Fatalf("audit sem reveal.window: %v", err)
	}
}

func TestRevealEmAprovacaoRecusaEntradaETokenDeMaquinaPassa(t *testing.T) {
	app, a, srv := servidorEmAprovacao(t)
	for nome, corpo := range map[string]string{
		"all":          `{"all":true,"aliases":["ia"],"comando":{"argv":["x"],"exe":"/x","cwd":"/"}}`,
		"sem comando":  `{"aliases":["ia"]}`,
		"asterisco":    `{"aliases":["*"],"comando":{"argv":["x"],"exe":"/x","cwd":"/"}}`,
		"exe relativo": `{"aliases":["ia"],"comando":{"argv":["x"],"exe":"x","cwd":"/"}}`,
	} {
		if r := chamarServidor(srv, http.MethodPost, "/api/keyhybrid/reveal", corpo, hdrCLI); !strings.HasPrefix(r, "400 ") {
			t.Errorf("%s: %s", nome, r)
		}
	}
	// kh_st_ com escopo reveal é credencial de máquina criada pelo app: não passa pela aprovação
	id, kst := gravarTokenDireto(t, app, "maquina", []string{"reveal"}, "local-reveal", "")
	rec, _ := app.FindRecordById("service_tokens", id)
	rec.Set("namespaces", []string{"*"})
	rec.Set("aliases", []string{"*"})
	if err := app.Save(rec); err != nil {
		t.Fatal(err)
	}
	if r := chamarServidor(srv, http.MethodPost, "/api/keyhybrid/reveal", `{"aliases":["ia"]}`, map[string]string{"X-KeyHybrid-Token": kst}); !strings.HasPrefix(r, "200 ") || !strings.Contains(r, segredoIA) {
		t.Fatalf("kh_st_ reveal: %.80s", r)
	}
	if len(a.listar()) != 0 {
		t.Fatal("entrada recusada ou kh_st_ deixou pedido pendente")
	}
	// as rotas do app recusam o .cli.token, o kh_st_ e o navegador
	for nome, hdr := range map[string]map[string]string{
		"cli":     hdrCLI,
		"kh_st_":  {"X-KeyHybrid-Token": kst},
		"cli+app": {"X-KeyHybrid-Token": cliDeTeste, "X-KeyHybrid-Reveal-Token": cliDeTeste},
	} {
		if r := chamarServidor(srv, http.MethodGet, "/api/keyhybrid/approvals", "", hdr); !strings.HasPrefix(r, "401 ") {
			t.Errorf("GET %s: %s", nome, r)
		}
		if r := chamarServidor(srv, http.MethodPost, "/api/keyhybrid/approvals/x", `{"allow":true}`, hdr); !strings.HasPrefix(r, "401 ") {
			t.Errorf("POST %s: %s", nome, r)
		}
	}
	comOrigem := map[string]string{"X-KeyHybrid-Reveal-Token": revDeTeste, "Origin": "http://localhost:1420"}
	if r := chamarServidor(srv, http.MethodGet, "/api/keyhybrid/approvals", "", comOrigem); !strings.HasPrefix(r, "403 ") {
		t.Errorf("GET com Origin: %s", r)
	}
	if r := decidirPeloApp(t, srv, "desconhecido", true); !strings.HasPrefix(r, "404 ") {
		t.Errorf("id desconhecido: %s", r)
	}
}

func TestRevealAprovadoExigeAuditoriaEChaveViva(t *testing.T) {
	for _, falha := range []string{"reveal.pending", "reveal.approved", "chave apagada"} {
		t.Run(falha, func(t *testing.T) {
			app, a, srv := servidorEmAprovacao(t)
			app.OnRecordCreate("audit_events").BindFunc(func(e *core.RecordEvent) error {
				if e.Record.GetString("action") == falha {
					return errors.New("falha forçada")
				}
				return e.Next()
			})
			fim := revelarEmSegundoPlano(srv, hdrCLI)
			quer := "500 "
			if falha != "reveal.pending" {
				id := esperarPendentes(t, a, 1)[0].ID
				if falha == "chave apagada" {
					quer = "404 "
					rec, _ := app.FindFirstRecordByData("vault_keys", "alias", "ia")
					if err := app.Delete(rec); err != nil {
						t.Fatal(err)
					}
				}
				decidirPeloApp(t, srv, id, true)
			}
			if r := <-fim; !strings.HasPrefix(r, quer) || strings.Contains(r, segredoIA) || len(a.listar()) != 0 {
				t.Fatalf("quer %s sem segredo: %s", quer, r)
			}
		})
	}
}

// O main() passa o .cli.token real ao /reveal: no modo direto, e no modo aprovação com o estrito, ele continua recusado.
func TestRevealRecusaCliTokenForaDaAprovacao(t *testing.T) {
	app := abrirVaultEm(t, t.TempDir())
	aplicar(t, app, "replace", entradaIA("ia", segredoIA, true))
	for _, modo := range []struct {
		nome               string
		aprovacao, estrito bool
	}{{"direto", false, false}, {"estrito em aprovação", true, true}} {
		for _, hdr := range []map[string]string{hdrCLI, {"Authorization": "Bearer " + cliDeTeste}} {
			a := novasAprovacoes()
			a.modoAprovacao = modo.aprovacao
			a.prazo = 50 * time.Millisecond
			req := httptest.NewRequest(http.MethodPost, "/api/keyhybrid/reveal", strings.NewReader(corpoPedido))
			for k, v := range hdr {
				req.Header.Set(k, v)
			}
			ev := &core.RequestEvent{App: app}
			ev.Request, ev.Response = req, httptest.NewRecorder()
			var apiErr *router.ApiError
			if err := revealHandlerWithConfig(app, cliDeTeste, revDeTeste, ServerConfig{RequireScopedTokens: modo.estrito}, a)(ev); !errors.As(err, &apiErr) || apiErr.Status != http.StatusUnauthorized || len(a.listar()) != 0 {
				t.Errorf("%s: o .cli.token passou (%v)", modo.nome, err)
			}
		}
	}
}
