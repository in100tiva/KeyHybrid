package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// lerEventosAudit decodifica a resposta do GET /audit e falha se não for 200.
func lerEventosAudit(t *testing.T, res *httptest.ResponseRecorder) []AuditEvent {
	t.Helper()
	if res.Code != http.StatusOK {
		t.Fatalf("GET /audit = %d", res.Code)
	}
	var out []AuditEvent
	if err := json.Unmarshal(res.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode audit: %v", err)
	}
	return out
}

func TestAuditDetailSoPeloCanalDoApp(t *testing.T) {
	app := abrirVaultEm(t, t.TempDir())
	mux, cliTok, revTok := fullTestServer(t, app, ServerConfig{}, newSecretBroker())

	marcador := "argv-marcador-7f3c"
	longo := strings.Repeat("a", 30<<10)
	if err := recordAuditDetalhe(app, nil, "local-reveal", "", "teste.detalhe", "app/prod", "DB_URL", http.StatusOK,
		map[string]any{"argv": []string{"psql", marcador, longo}, "cwd": "/tmp/projeto"}); err != nil {
		t.Fatalf("recordAuditDetalhe: %v", err)
	}
	recordAudit(app, nil, "local-cli", "", "teste.sem_detalhe", "", "", http.StatusOK)

	const rota = "/api/keyhybrid/audit?action=teste.detalhe"
	cli := map[string]string{"X-KeyHybrid-Token": cliTok}
	cliComOrigem := map[string]string{"X-KeyHybrid-Token": cliTok, "X-KeyHybrid-Reveal-Token": revTok, "Origin": "http://localhost:1420"}
	cliERevelacao := map[string]string{"X-KeyHybrid-Token": cliTok, "X-KeyHybrid-Reveal-Token": revTok}
	soRevelacao := map[string]string{"X-KeyHybrid-Reveal-Token": revTok}
	semDetalhe := func(t *testing.T, res *httptest.ResponseRecorder) {
		t.Helper()
		corpo := res.Body.String()
		if strings.Contains(corpo, marcador) || strings.Contains(corpo, `"detail"`) {
			t.Fatalf("detail vazou fora do canal do app (status %d)", res.Code)
		}
	}

	// a) só o .cli.token: sem detail
	resA := chamarLocal(t, mux, http.MethodGet, rota, "", cli)
	if n := len(lerEventosAudit(t, resA)); n != 1 {
		t.Fatalf("cli: %d eventos, want 1", n)
	}
	semDetalhe(t, resA)

	// b) cli + reveal com Origin: cabeçalho do app não vale com Origin
	resB := chamarLocal(t, mux, http.MethodGet, rota, "", cliComOrigem)
	if n := len(lerEventosAudit(t, resB)); n != 1 {
		t.Fatalf("cli+reveal com Origin: %d eventos, want 1", n)
	}
	semDetalhe(t, resB)

	// c) só o token de revelação: detail volta inteiro
	resC := chamarLocal(t, mux, http.MethodGet, rota, "", soRevelacao)
	evC := lerEventosAudit(t, resC)
	if len(evC) != 1 {
		t.Fatalf("reveal: %d eventos, want 1", len(evC))
	}
	var det struct {
		Argv []string `json:"argv"`
		Cwd  string   `json:"cwd"`
	}
	if err := json.Unmarshal(evC[0].Detail, &det); err != nil {
		t.Fatalf("decode detail: %v", err)
	}
	if len(det.Argv) != 3 || det.Argv[1] != marcador || len(det.Argv[2]) != 30<<10 || det.Cwd != "/tmp/projeto" {
		t.Fatalf("detail do reveal não voltou inteiro: argv com %d itens, cwd %q", len(det.Argv), det.Cwd)
	}

	// d) cli + reveal sem Origin: mesmo detail do item c
	resD := chamarLocal(t, mux, http.MethodGet, rota, "", cliERevelacao)
	evD := lerEventosAudit(t, resD)
	if len(evD) != 1 || string(evD[0].Detail) != string(evC[0].Detail) {
		t.Fatalf("cli + reveal: detail diferente do canal reveal")
	}

	// e) reveal com Origin e sem cli: 401
	resE := chamarLocal(t, mux, http.MethodGet, rota, "", map[string]string{"X-KeyHybrid-Reveal-Token": revTok, "Origin": "http://localhost:1420"})
	if resE.Code != http.StatusUnauthorized {
		t.Fatalf("reveal com Origin sem cli = %d, want 401", resE.Code)
	}
	semDetalhe(t, resE)

	// f) kh_st_ no Bearer: 401, sem ler argv nem pasta
	_, katTok := criarTokenViaAPI(t, mux, cliTok, map[string]any{
		"name":       "lista-audit",
		"scopes":     []string{"list"},
		"namespaces": []string{"app/prod"},
		"aliases":    []string{"DB_URL"},
	})
	resF := chamarLocal(t, mux, http.MethodGet, rota, "", map[string]string{"Authorization": "Bearer " + katTok})
	if resF.Code != http.StatusUnauthorized {
		t.Fatalf("kh_st_ no Bearer = %d, want 401", resF.Code)
	}
	semDetalhe(t, resF)

	// g) sem token: 401
	resG := chamarLocal(t, mux, http.MethodGet, rota, "", nil)
	if resG.Code != http.StatusUnauthorized {
		t.Fatalf("sem token = %d, want 401", resG.Code)
	}
	semDetalhe(t, resG)

	// h) evento sem detalhe: o canal do app recebe o evento sem campo detail
	resH := chamarLocal(t, mux, http.MethodGet, "/api/keyhybrid/audit?action=teste.sem_detalhe", "", soRevelacao)
	evH := lerEventosAudit(t, resH)
	if len(evH) != 1 || len(evH[0].Detail) != 0 || strings.Contains(resH.Body.String(), `"detail"`) {
		t.Fatalf("evento sem detalhe saiu com detail")
	}
}

func TestRecordAuditDetalheDevolveErro(t *testing.T) {
	app := abrirVaultEm(t, t.TempDir())

	if err := recordAuditDetalhe(nil, nil, "local-reveal", "", "teste.erro", "", "", http.StatusOK, nil); err == nil {
		t.Fatalf("app nil devolveu nil")
	}
	if err := recordAuditDetalhe(app, nil, "local-reveal", "", "", "", "", http.StatusOK, nil); err == nil {
		t.Fatalf("ação vazia devolveu nil")
	}

	if err := recordAuditDetalhe(app, nil, "local-reveal", "", "teste.erro", "", "", http.StatusOK, map[string]any{"x": make(chan int)}); err == nil {
		t.Fatalf("detail que não serializa devolveu nil")
	}

	app.OnRecordCreate("audit_events").BindFunc(func(e *core.RecordEvent) error { return fmt.Errorf("falha forçada") })
	if err := recordAuditDetalhe(app, nil, "local-reveal", "", "teste.erro", "", "", http.StatusOK, map[string]any{"argv": []string{"x"}}); err == nil {
		t.Fatalf("falha de gravação sumiu: recordAuditDetalhe devolveu nil")
	}

	var buf strings.Builder
	log.SetOutput(&buf)
	defer log.SetOutput(os.Stderr)
	recordAudit(app, nil, "local-cli", "", "teste.erro", "", "", http.StatusOK)
	if !strings.Contains(buf.String(), "falha ao gravar audit_events") {
		t.Fatalf("recordAudit não logou a falha de gravação")
	}
}

func TestAuditEventsGanhaDetailNaMigracao(t *testing.T) {
	app := abrirVaultEm(t, t.TempDir())

	col, err := app.FindCollectionByNameOrId("audit_events")
	if err != nil {
		t.Fatalf("coleção audit_events: %v", err)
	}
	if _, ok := col.Fields.GetByName("detail").(*core.JSONField); !ok {
		t.Fatalf("detail novo não é JSONField")
	}

	// cofre antigo: sem detail, o boot tem que migrar
	col.Fields.RemoveByName("detail")
	if err := app.Save(col); err != nil {
		t.Fatalf("remover detail: %v", err)
	}
	if err := app.ResetBootstrapState(); err != nil {
		t.Fatalf("reset do bootstrap: %v", err)
	}
	if err := app.Bootstrap(); err != nil {
		t.Fatalf("bootstrap com migração: %v", err)
	}
	col, err = app.FindCollectionByNameOrId("audit_events")
	if err != nil {
		t.Fatalf("coleção audit_events após migração: %v", err)
	}
	if _, ok := col.Fields.GetByName("detail").(*core.JSONField); !ok {
		t.Fatalf("migração não devolveu detail como JSONField")
	}
	if err := recordAuditDetalhe(app, nil, "local-reveal", "", "teste.migracao", "", "", http.StatusOK, map[string]any{"argv": []string{"x"}}); err != nil {
		t.Fatalf("gravar detail depois da migração: %v", err)
	}

	// migração que falha tem que derrubar o boot
	col.Fields.RemoveByName("detail")
	if err := app.Save(col); err != nil {
		t.Fatalf("remover detail (falha): %v", err)
	}
	if err := recordAuditDetalhe(app, nil, "local-reveal", "", "teste.migracao", "", "", http.StatusOK, map[string]any{"argv": []string{"x"}}); err == nil {
		t.Fatalf("detail sem a coluna devolveu nil")
	}
	app.OnCollectionUpdate("audit_events").BindFunc(func(e *core.CollectionEvent) error { return fmt.Errorf("falha forçada") })
	if err := app.ResetBootstrapState(); err != nil {
		t.Fatalf("reset do bootstrap (falha): %v", err)
	}
	if err := app.Bootstrap(); err == nil {
		t.Fatalf("boot seguiu com a migração de detail falhando")
	}
}
