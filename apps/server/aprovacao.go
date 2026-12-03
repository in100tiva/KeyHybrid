package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Desfechos de um pedido de revelação (#86).
const (
	desfechoAprovado  = "approved"
	desfechoJanela    = "window"
	desfechoRecusado  = "denied"
	desfechoExpirado  = "expired"
	desfechoCancelado = "cancelled"
	desfechoCheia     = "full"
	desfechoPausa     = "cooldown"
)

var errPedidoInvalido = errors.New("pedido de revelação inválido")

// comandoDeclarado é o que quem pede diz que vai executar; o gateway não confere.
type comandoDeclarado struct {
	Argv       []string `json:"argv"`
	Exe        string   `json:"exe"`
	Cwd        string   `json:"cwd"`
	Ancestrais []string `json:"ancestrais"`
}

type pedidoRevelacao struct {
	ID, Ator, Namespace string
	Aliases             []string
	Comando             comandoDeclarado
	CriadoEm, ExpiraEm  time.Time
	bytes               int
	chave               string      // janela: alvos + comando + pasta
	alvos               []string    // pausa: namespace + alias, um item por alias
	fim                 chan string // buffer 1: decidir nunca bloqueia
}

// visaoPedido é o pedido para exibir: o que foi declarado sai em ASCII visível, sem bidi, ANSI, homóglifo ou invisível.
type visaoPedido struct {
	ID         string    `json:"id"`
	Ator       string    `json:"actor"`
	Namespace  string    `json:"namespace"`
	Aliases    []string  `json:"aliases"`
	Argv       []string  `json:"argv"`
	Exe        string    `json:"exe"`
	Cwd        string    `json:"cwd"`
	Ancestrais []string  `json:"ancestrais"`
	BytesTotal int       `json:"bytes_total"`
	CriadoEm   time.Time `json:"created_at"`
	ExpiraEm   time.Time `json:"expires_at"`
}

// aprovacoes é a fila de pedidos de revelação à espera do dono. Só memória: reiniciar o gateway recusa tudo.
type aprovacoes struct {
	mu                   sync.Mutex
	pendentes            map[string]*pedidoRevelacao
	janelas, pausas      map[string]time.Time
	limite               int
	prazo, janela, pausa time.Duration
}

func novasAprovacoes() *aprovacoes {
	return &aprovacoes{
		pendentes: map[string]*pedidoRevelacao{}, janelas: map[string]time.Time{}, pausas: map[string]time.Time{},
		limite: 8, prazo: 60 * time.Second, janela: 15 * time.Minute, pausa: 30 * time.Second,
	}
}

// novoPedido valida a entrada. Erro de validação embrulha errPedidoInvalido.
func novoPedido(ator, ns string, aliases []string, c comandoDeclarado) (*pedidoRevelacao, error) {
	if len(aliases) < 1 || len(aliases) > 16 {
		return nil, fmt.Errorf("%w: peça de 1 a 16 aliases", errPedidoInvalido)
	}
	alvos := make([]string, 0, len(aliases))
	for _, alias := range aliases {
		if !aliasRe.MatchString(alias) || strings.Trim(alias, ".") == "" {
			return nil, fmt.Errorf("%w: alias %q", errPedidoInvalido, alias)
		}
		alvos = append(alvos, strings.ToLower(ns+"\x00"+alias))
	}
	total, err := validarComando(c)
	if err != nil {
		return nil, err
	}
	id, err := generateRecordID()
	if err != nil {
		return nil, fmt.Errorf("falha ao gerar o id do pedido: %w", err)
	}
	slices.Sort(alvos)
	soma := sha256.Sum256(fmt.Appendf(nil, "%q", []any{alvos, c.Exe, c.Argv, c.Cwd}))
	return &pedidoRevelacao{
		ID: id, Ator: ator, Namespace: ns, Aliases: aliases, Comando: c,
		bytes: total, chave: hex.EncodeToString(soma[:]), alvos: alvos, fim: make(chan string, 1),
	}, nil
}

// validarComando devolve a soma dos bytes declarados.
func validarComando(c comandoDeclarado) (int, error) {
	if len(c.Argv) < 1 || len(c.Argv) > 64 || len(c.Ancestrais) > 8 {
		return 0, fmt.Errorf("%w: argv de 1 a 64 itens e até 8 ancestrais", errPedidoInvalido)
	}
	if !filepath.IsAbs(c.Exe) || !filepath.IsAbs(c.Cwd) {
		return 0, fmt.Errorf("%w: exe e cwd precisam ser caminhos absolutos", errPedidoInvalido)
	}
	total := 0
	for _, s := range slices.Concat([]string{c.Exe, c.Cwd}, c.Argv, c.Ancestrais) {
		if !utf8.ValidString(s) || len(s) > 4096 {
			return 0, fmt.Errorf("%w: texto fora de UTF-8 ou com mais de 4096 bytes", errPedidoInvalido)
		}
		total += len(s)
	}
	if total > 32<<10 {
		return 0, fmt.Errorf("%w: comando com mais de 32 KiB", errPedidoInvalido)
	}
	return total, nil
}

// aguardar bloqueia até a decisão, o prazo ou o fim do ctx. A duração só vem no cooldown: quanto falta da pausa.
func (a *aprovacoes) aguardar(ctx context.Context, p *pedidoRevelacao) (string, time.Duration) {
	if desfecho, falta := a.entrar(p); desfecho != "" {
		return desfecho, falta
	}
	prazo := time.NewTimer(a.prazo)
	defer prazo.Stop()
	desfecho := desfechoExpirado
	select {
	case decidido := <-p.fim:
		return decidido, 0
	case <-prazo.C:
	case <-ctx.Done():
		desfecho = desfechoCancelado
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(p.fim) > 0 { // decidir tirou da fila primeiro: a decisão vale
		return <-p.fim, 0
	}
	delete(a.pendentes, p.ID)
	if desfecho == desfechoCancelado {
		a.pausar(p)
	}
	return desfecho, 0
}

// entrar põe o pedido na fila e devolve "", ou o desfecho imediato.
func (a *aprovacoes) entrar(p *pedidoRevelacao) (string, time.Duration) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !p.CriadoEm.IsZero() { // erro de programação: cada pedido entra na fila uma vez só (no máximo um envio em p.fim)
		panic("aprovacoes: o pedido " + p.ID + " entrou na fila duas vezes")
	}
	agora := relogio()
	vencido := func(_ string, fim time.Time) bool { return !agora.Before(fim) }
	maps.DeleteFunc(a.janelas, vencido)
	maps.DeleteFunc(a.pausas, vencido)
	if _, ok := a.janelas[p.chave]; ok {
		return desfechoJanela, 0
	}
	var falta time.Duration
	for _, alvo := range p.alvos {
		if fim, ok := a.pausas[alvo]; ok {
			falta = max(falta, fim.Sub(agora))
		}
	}
	if falta > 0 {
		return desfechoPausa, falta
	}
	if len(a.pendentes) >= a.limite {
		return desfechoCheia, 0
	}
	p.CriadoEm, p.ExpiraEm = agora, agora.Add(a.prazo)
	a.pendentes[p.ID] = p
	return "", 0
}

// decidir devolve false se o id não está mais pendente (desconhecido, decidido ou vencido).
func (a *aprovacoes) decidir(id string, permitir, janela bool) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	p, ok := a.pendentes[id]
	if !ok || !relogio().Before(p.ExpiraEm) {
		return false
	}
	if !permitir {
		a.pausar(p)
		for outroID, outro := range a.pendentes { // recusa também o resto da fila dos mesmos aliases
			if slices.ContainsFunc(outro.alvos, func(alvo string) bool { return slices.Contains(p.alvos, alvo) }) {
				delete(a.pendentes, outroID)
				delete(a.janelas, outro.chave)
				outro.fim <- desfechoRecusado
			}
		}
		return true
	}
	delete(a.pendentes, id)
	if janela {
		a.janelas[p.chave] = relogio().Add(a.janela)
	}
	p.fim <- desfechoAprovado
	return true
}

// pausar exige a.mu travado.
func (a *aprovacoes) pausar(p *pedidoRevelacao) {
	for _, alvo := range p.alvos {
		a.pausas[alvo] = relogio().Add(a.pausa)
	}
}

// listar devolve os pendentes em ordem de chegada.
func (a *aprovacoes) listar() []visaoPedido {
	a.mu.Lock()
	defer a.mu.Unlock()
	lista := make([]visaoPedido, 0, len(a.pendentes))
	for _, p := range a.pendentes {
		lista = append(lista, visaoPedido{
			ID: p.ID, Ator: strconv.QuoteToASCII(p.Ator), Namespace: strconv.QuoteToASCII(p.Namespace), Aliases: slices.Clone(p.Aliases),
			Argv: escapar(p.Comando.Argv), Exe: strconv.QuoteToASCII(p.Comando.Exe),
			Cwd: strconv.QuoteToASCII(p.Comando.Cwd), Ancestrais: escapar(p.Comando.Ancestrais),
			BytesTotal: p.bytes, CriadoEm: p.CriadoEm, ExpiraEm: p.ExpiraEm,
		})
	}
	slices.SortFunc(lista, func(x, y visaoPedido) int {
		if c := x.CriadoEm.Compare(y.CriadoEm); c != 0 {
			return c
		}
		return strings.Compare(x.ID, y.ID)
	})
	return lista
}

func escapar(itens []string) []string {
	saida := make([]string, len(itens))
	for i, s := range itens {
		saida[i] = strconv.QuoteToASCII(s)
	}
	return saida
}

// relogio tira a leitura monotônica: no Linux ela para com a máquina suspensa e esticaria a janela de 15 min.
func relogio() time.Time { return time.Now().Round(0) }
