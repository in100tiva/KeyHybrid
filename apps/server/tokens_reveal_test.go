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

func TestEscopoRevealExigeTokenDeRevelacao(t *testing.T) {
	app := abrirVaultEm(t, t.TempDir())
	mux, cliTok, revTok := fullTestServer(t, app, ServerConfig{}, newSecretBroker())

	cli := map[string]string{"X-KeyHybrid-Token": cliTok}
	ambos := map[string]string{"X-KeyHybrid-Token": cliTok, "X-KeyHybrid-Reveal-Token": revTok}
	errado := map[string]string{"X-KeyHybrid-Token": cliTok, "X-KeyHybrid-Reveal-Token": cliTok}
	soRevelacao := map[string]string{"X-KeyHybrid-Reveal-Token": revTok}
	base := func(nome string, scopes ...string) map[string]any {
		return map[string]any{
			"name":       nome,
			"scopes":     scopes,
			"namespaces": []string{"app/prod"},
			"aliases":    []string{"DB_URL"},
		}
	}

	casos := []struct {
		nome    string
		payload map[string]any
		hdr     map[string]string
		want    int
	}{
		{"reveal só com o cli", base("reveal-cli", "reveal"), cli, http.StatusForbidden},
		{"REVEAL em maiúscula", base("reveal-maiusc", "REVEAL"), cli, http.StatusForbidden},
		{"reveal com espaços", base("reveal-espaco", " reveal "), cli, http.StatusForbidden},
		{"list mais REVEAL", base("reveal-lista", "list", "REVEAL"), cli, http.StatusForbidden},
		{"reveal sem name", map[string]any{"scopes": []string{"reveal"}}, cli, http.StatusForbidden},
		{"cli com revelação errada", base("reveal-errado", "reveal"), errado, http.StatusForbidden},
		{"só revelação, sem cli", base("reveal-so-rev", "reveal"), soRevelacao, http.StatusUnauthorized},
		{"reveal com Origin", base("reveal-origin", "reveal"), map[string]string{"X-KeyHybrid-Token": cliTok, "X-KeyHybrid-Reveal-Token": revTok, "Origin": "http://localhost:1420"}, http.StatusForbidden},
		{"list só com cli", base("lista-ok", "list"), cli, http.StatusCreated},
		{"reveal com cli e revelação", base("reveal-ok", "reveal"), ambos, http.StatusCreated},
	}
	for _, c := range casos {
		res := criarTokenBruto(t, mux, c.payload, c.hdr)
		if res.Code != c.want {
			t.Fatalf("%s: deu %d, want %d: %s", c.nome, res.Code, c.want, res.Body.String())
		}
	}

	res := chamarLocal(t, mux, http.MethodGet, "/api/keyhybrid/tokens", "", cli)
	var lista []ServiceToken
	if err := json.Unmarshal(res.Body.Bytes(), &lista); err != nil {
		t.Fatalf("decodificar lista: %v", err)
	}
	atores := map[string]string{}
	for _, tk := range lista {
		atores[tk.Name] = tk.CreatedBy
	}
	if len(lista) != 2 || atores["lista-ok"] != "local-cli" || atores["reveal-ok"] != "local-reveal" {
		t.Fatalf("lista de tokens = %v, want lista-ok/local-cli e reveal-ok/local-reveal", atores)
	}

	contagem := contarCriacoes(t, app)
	esperado := map[string]int{
		"403 local-cli":    7,
		"401 anonymous":    1,
		"201 local-cli":    1,
		"201 local-reveal": 1,
	}
	if fmt.Sprint(contagem) != fmt.Sprint(esperado) {
		t.Fatalf("auditoria tokens.create = %v, want %v", contagem, esperado)
	}
}

func TestRevogaTokensRevealAntigosNoBoot(t *testing.T) {
	globalTokenLimiter.reset("")
	app := abrirVaultEm(t, t.TempDir())

	col, err := app.FindCollectionByNameOrId("service_tokens")
	if err != nil {
		t.Fatalf("coleção service_tokens: %v", err)
	}
	col.Fields.RemoveByName("created_by")
	if err := app.Save(col); err != nil {
		t.Fatalf("remover created_by: %v", err)
	}
	idVelhoReveal, plainVelhoReveal := gravarTokenDireto(t, app, "velho-reveal", []string{"list", "reveal"}, "", "")
	idRevealCli, _ := gravarTokenDireto(t, app, "reveal-cli", []string{"reveal"}, "local-cli", "")
	idVelhoList, plainVelhoList := gravarTokenDireto(t, app, "velho-list", []string{"list"}, "", "")
	idJaRevogado, _ := gravarTokenDireto(t, app, "ja-revogado", []string{"list", "reveal"}, "", "2026-01-01T00:00:00Z")

	var buf strings.Builder
	log.SetOutput(&buf)
	defer log.SetOutput(os.Stderr)
	if err := app.ResetBootstrapState(); err != nil {
		t.Fatalf("reset do bootstrap: %v", err)
	}
	if err := app.Bootstrap(); err != nil {
		t.Fatalf("bootstrap com migração e revogação: %v", err)
	}
	log.SetOutput(os.Stderr)

	col, err = app.FindCollectionByNameOrId("service_tokens")
	if err != nil || col.Fields.GetByName("created_by") == nil {
		t.Fatalf("created_by não foi recriado no cofre antigo (err=%v)", err)
	}
	for _, id := range []string{idVelhoReveal, idRevealCli} {
		if revokedAtDe(t, app, id) == "" {
			t.Fatalf("token reveal antigo %s deveria ter sido revogado no boot", id)
		}
	}
	if _, status, _ := authenticateScopedToken(app, plainVelhoReveal); status != http.StatusUnauthorized {
		t.Fatalf("reveal revogado autenticou com status %d, want 401", status)
	}
	if revokedAtDe(t, app, idJaRevogado) != "2026-01-01T00:00:00Z" {
		t.Fatalf("token já revogado teve a data trocada")
	}
	if _, status, _ := authenticateScopedToken(app, plainVelhoList); status != 0 {
		t.Fatalf("token sem escopo reveal foi afetado: status %d", status)
	}
	for _, id := range []string{idVelhoReveal, idRevealCli} {
		if !strings.Contains(buf.String(), id) {
			t.Fatalf("aviso de revogação sem o id %s: %q", id, buf.String())
		}
	}
	for _, id := range []string{idVelhoList, idJaRevogado} {
		if strings.Contains(buf.String(), id) {
			t.Fatalf("aviso citou token que não deveria ser revogado (%s)", id)
		}
	}
	if strings.Contains(buf.String(), plainVelhoReveal) {
		t.Fatalf("aviso vazou o token em claro")
	}

	mux, cliTok, revTok := fullTestServer(t, app, ServerConfig{}, newSecretBroker())
	_, tokNovo := criarTokenViaAPI(t, mux, cliTok, map[string]any{
		"name":       "novo-reveal",
		"scopes":     []string{"reveal"},
		"namespaces": []string{"app/prod"},
		"aliases":    []string{"DB_URL"},
	}, map[string]string{"X-KeyHybrid-Reveal-Token": revTok})
	idTardio, _ := gravarTokenDireto(t, app, "tardio-cli", []string{"reveal"}, "local-cli", "")
	antes := revokedAtDe(t, app, idVelhoReveal)
	if n, err := revogarTokensRevealAntigos(app); err != nil || n != 1 {
		t.Fatalf("segunda passada revogou %d (err=%v), want 1 (só o tardio)", n, err)
	}
	if revokedAtDe(t, app, idVelhoReveal) != antes {
		t.Fatalf("segunda passada mudou o revoked_at já gravado")
	}
	if revokedAtDe(t, app, idTardio) == "" {
		t.Fatalf("reveal com created_by local-cli não foi revogado na segunda passada")
	}
	tok, status, _ := authenticateScopedToken(app, tokNovo)
	if status != 0 || tok == nil || tok.CreatedBy != "local-reveal" {
		t.Fatalf("reveal novo não autenticou com created_by local-reveal: status %d", status)
	}

	// Falha da revogação no boot tem que derrubar o boot: se virar log, o reveal antigo segue ativo.
	gravarTokenDireto(t, app, "falha-boot", []string{"list", "reveal"}, "", "")
	app.OnRecordUpdate("service_tokens").BindFunc(func(e *core.RecordEvent) error { return fmt.Errorf("falha forçada") })
	if err := app.ResetBootstrapState(); err != nil {
		t.Fatalf("reset do bootstrap (falha): %v", err)
	}
	if err := app.Bootstrap(); err == nil {
		t.Fatalf("boot seguiu com a revogação falhando")
	}
}

func contarCriacoes(t *testing.T, app core.App) map[string]int {
	t.Helper()
	evs, err := app.FindAllRecords("audit_events")
	if err != nil {
		t.Fatalf("listar audit_events: %v", err)
	}
	contagem := map[string]int{}
	for _, ev := range evs {
		if ev.GetString("action") == "tokens.create" {
			contagem[fmt.Sprintf("%d %s", int(ev.GetFloat("status")), ev.GetString("actor"))]++
		}
	}
	return contagem
}

func gravarTokenDireto(t *testing.T, app core.App, nome string, scopes []string, createdBy, revogadoEm string) (string, string) {
	t.Helper()
	col, err := app.FindCollectionByNameOrId("service_tokens")
	if err != nil {
		t.Fatalf("coleção service_tokens: %v", err)
	}
	id, err := generateRecordID()
	if err != nil {
		t.Fatalf("generateRecordID: %v", err)
	}
	plain, hash, err := generateScopedToken(id)
	if err != nil {
		t.Fatalf("generateScopedToken: %v", err)
	}
	rec := core.NewRecord(col)
	rec.Id = id
	rec.Set("name", nome)
	rec.Set("token_hash", hash)
	rec.Set("scopes", scopes)
	rec.Set("namespaces", []string{})
	rec.Set("aliases", []string{})
	rec.Set("expires_at", "")
	rec.Set("revoked_at", revogadoEm)
	rec.Set("rate_limit_rpm", 60)
	rec.Set("created_at", "2026-01-01T00:00:00Z")
	if createdBy != "" {
		rec.Set("created_by", createdBy)
	}
	if err := app.Save(rec); err != nil {
		t.Fatalf("salvar token %s: %v", nome, err)
	}
	return id, plain
}

func revokedAtDe(t *testing.T, app core.App, id string) string {
	t.Helper()
	rec, err := app.FindRecordById("service_tokens", id)
	if err != nil {
		t.Fatalf("buscar token %s: %v", id, err)
	}
	return rec.GetString("revoked_at")
}

func criarTokenBruto(t *testing.T, mux http.Handler, payload map[string]any, hdr map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	b, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	return chamarLocal(t, mux, http.MethodPost, "/api/keyhybrid/tokens", string(b), hdr)
}
