package main

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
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
