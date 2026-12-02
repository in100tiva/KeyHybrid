package main

import (
	"bytes"
	"errors"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/router"
)

func TestUsageRegistraStatusPorAlias(t *testing.T) {
	recordUsage("OpenRouter", 401)
	recordUsage("groq", 200)
	recordUsage("", 200)    // sem alias não registra
	recordUsage("vazio", 0) // sem status não registra
	u, ok := lastUsage("openrouter")
	if !ok || u.status != 401 || time.Since(u.at) > time.Minute {
		t.Fatalf("openrouter = %+v, %v; want 401 recente", u, ok)
	}
	recordUsage("openrouter", 200)
	if u, _ := lastUsage("OPENROUTER"); u.status != 200 {
		t.Fatalf("último status = %d, want 200", u.status)
	}
	if u, _ := lastUsage("groq"); u.status != 200 {
		t.Fatalf("groq = %d, want 200", u.status)
	}
	if _, ok := lastUsage("vazio"); ok {
		t.Fatal("status 0 não deveria registrar")
	}
}

func TestErrStatus(t *testing.T) {
	if got := errStatus(router.NewNotFoundError("x", nil)); got != http.StatusNotFound {
		t.Errorf("ApiError = %d, want 404", got)
	}
	if got := errStatus(errors.New("x")); got != 500 {
		t.Errorf("erro comum = %d, want 500", got)
	}
	if got := errStatus(nil); got != 0 {
		t.Errorf("nil = %d, want 0", got)
	}
}

func TestLogV1SemSegredo(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	// O corpo da resposta traz o segredo em outro campo: só o "model" pode sair
	body := []byte(`{"model":"openai/gpt-4o","choices":[{"message":{"content":"` + segredoTeste + `"}}]}`)
	finishV1("openrouter", "openrouter/auto", modelFromBody(body), 401, time.Now())

	out := buf.String()
	for _, want := range []string{`alias="openrouter"`, `modelo="openrouter/auto"`, `devolvido="openai/gpt-4o"`, "status=401"} {
		if !strings.Contains(out, want) {
			t.Errorf("log sem %q: %s", want, out)
		}
	}
	if strings.Contains(out, segredoTeste) {
		t.Fatalf("log vazou o segredo: %s", out)
	}
	if modelFromBody([]byte("data: {}")) != "-" {
		t.Error("corpo que não é JSON deveria virar -")
	}
}

func TestLogV1SemChaveNaoRegistraUso(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	finishV1("", "", "", http.StatusNotFound, time.Now())
	if out := buf.String(); !strings.Contains(out, `alias="-"`) || !strings.Contains(out, "status=404") {
		t.Fatalf("log = %s", out)
	}
	if _, ok := lastUsage(""); ok {
		t.Fatal("requisição sem chave não deveria registrar uso")
	}
}

func gravarUltimoUso(t *testing.T, app core.App, rec *core.Record, valor string) {
	t.Helper()
	rec.IgnoreUnchangedFields(true)
	rec.Set("ultimo_uso_em", valor)
	if err := app.SaveNoValidate(rec); err != nil {
		t.Fatalf("gravar ultimo_uso_em: %v", err)
	}
}

func lerRegistro(t *testing.T, app core.App, id string) *core.Record {
	t.Helper()
	rec, err := app.FindRecordById("vault_keys", id)
	if err != nil {
		t.Fatalf("ler %s: %v", id, err)
	}
	return rec
}

func TestDiasSemUso(t *testing.T) {
	app := abrirVaultEm(t, t.TempDir())
	col, err := app.FindCollectionByNameOrId("vault_keys")
	if err != nil {
		t.Fatalf("coleção: %v", err)
	}
	agora := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	dia := func(d time.Duration) string { return agora.Add(d).Format(time.RFC3339) }
	casos := []struct {
		nome, uso, atualizado string
		want                  int
		ok                    bool
	}{
		{"uso recente vence a rotação antiga", dia(-3 * 24 * time.Hour), dia(-10 * 24 * time.Hour), 3, true},
		{"só updated_at em RFC3339", "", dia(-5 * 24 * time.Hour), 5, true},
		{"fração de dia não conta", dia(-30 * time.Hour), "", 1, true},
		{"29d23h ainda conta 29", dia(-(29*24 + 23) * time.Hour), "", 29, true},
		{"data no futuro vira zero", dia(48 * time.Hour), "", 0, true},
		{"rotação recente com uso antigo", dia(-40 * 24 * time.Hour), dia(-3 * 24 * time.Hour), 3, true},
		{"updated_at no formato legado do PocketBase", "", "2026-11-27 12:00:00.000Z", 5, true},
		{"texto que não é data", "lixo", "lixo", 0, false},
		{"sem nenhuma data", "", "", 0, false},
	}
	for _, c := range casos {
		rec := core.NewRecord(col)
		rec.Set("ultimo_uso_em", c.uso)
		rec.Set("updated_at", c.atualizado)
		got, ok := diasSemUso(rec, agora)
		if got != c.want || ok != c.ok {
			t.Errorf("%s: got (%d, %v), quero (%d, %v)", c.nome, got, ok, c.want, c.ok)
		}
	}
}

func TestMarcarUsoNaoDesfazRotacao(t *testing.T) {
	app := abrirVaultEm(t, t.TempDir())
	rec := novaChave(t, app, "ia", "ai", true, "openrouter/auto", "")
	lido := lerRegistro(t, app, rec.Id) // leitura antes da rotação
	rot := lerRegistro(t, app, rec.Id)
	enc, err := encryptSecretAtRest("segredo-rotacionado")
	if err != nil {
		t.Fatalf("cifrar: %v", err)
	}
	rot.Set("secret_key", enc)
	if err := app.Save(rot); err != nil {
		t.Fatalf("rotacionar: %v", err)
	}

	marcarUso(app, lido)

	depois := lerRegistro(t, app, rec.Id)
	if depois.GetString("secret_key") != enc {
		t.Fatal("marcarUso desfez a rotação feita depois da leitura")
	}
	hoje := time.Now().UTC().Format(time.DateOnly)
	if !strings.HasPrefix(depois.GetString("ultimo_uso_em"), hoje) {
		t.Fatalf("marcarUso não gravou o último uso de hoje: %q", depois.GetString("ultimo_uso_em"))
	}
	// já gravado hoje: a próxima leitura não reescreve a coluna
	gravarUltimoUso(t, app, depois, hoje+"T00:00:01Z")
	marcarUso(app, lerRegistro(t, app, rec.Id))
	if got := lerRegistro(t, app, rec.Id).GetString("ultimo_uso_em"); got != hoje+"T00:00:01Z" {
		t.Fatalf("segunda leitura do dia reescreveu ultimo_uso_em: %q", got)
	}
}

func TestUsoPeloV1MarcaUltimoUso(t *testing.T) {
	app := abrirVaultEm(t, t.TempDir())
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"model":"openrouter/auto","choices":[]}`))
	}))
	defer up.Close()
	rec := novaChave(t, app, "or", "ai", true, "openrouter/auto", up.URL)
	gravarUltimoUso(t, app, rec, time.Now().UTC().Add(-24*time.Hour).Format(time.RFC3339))

	res := chamar(t, muxGateway(t, app), http.MethodPost, "/v1/chat/completions",
		`{"model":"openrouter/auto","messages":[{"role":"user","content":"oi"}]}`,
		map[string]string{"Authorization": "Bearer kh-or"})
	if res.Code != http.StatusOK {
		t.Fatalf("status %d: %s", res.Code, res.Body.String())
	}
	if got, hoje := lerRegistro(t, app, rec.Id).GetString("ultimo_uso_em"), time.Now().UTC().Format(time.DateOnly); !strings.HasPrefix(got, hoje) {
		t.Fatalf("uso pelo /v1 não gravou o último uso de hoje: %q", got)
	}
}

func TestRevelacao304MarcaUso(t *testing.T) {
	app := abrirVaultEm(t, t.TempDir())
	aplicar(t, app, "replace", entradaIA("ia", segredoIA, true))
	recs, err := app.FindAllRecords("vault_keys")
	if err != nil || len(recs) != 1 {
		t.Fatalf("esperava 1 chave: %v (%d)", err, len(recs))
	}
	rec := recs[0]
	rev := loadOrCreateRevealToken()
	hoje := time.Now().UTC().Format(time.DateOnly)

	gravarUltimoUso(t, app, rec, time.Now().UTC().Add(-24*time.Hour).Format(time.RFC3339))
	etag := computeRevealETag("", []*core.Record{lerRegistro(t, app, rec.Id)})
	hdr := map[string]string{"X-KeyHybrid-Reveal-Token": rev, "If-None-Match": etag}
	if st, _ := chamarReveal(t, app, rev, hdr); st != http.StatusNotModified {
		t.Fatalf("status %d, quero 304", st)
	}
	if got := lerRegistro(t, app, rec.Id).GetString("ultimo_uso_em"); !strings.HasPrefix(got, hoje) {
		t.Fatalf("304 não contou como uso: ultimo_uso_em=%q", got)
	}
	if st, _ := chamarReveal(t, app, rev, hdr); st != http.StatusNotModified {
		t.Fatalf("marcar uso mudou o ETag: status %d, quero 304", st)
	}
}

func TestBootstrapSemeiaUltimoUso(t *testing.T) {
	home := t.TempDir()
	app := abrirVaultEm(t, home)
	aplicar(t, app, "replace", entradaIA("ia", segredoIA, true))
	recs, err := app.FindAllRecords("vault_keys")
	if err != nil || len(recs) != 1 {
		t.Fatalf("esperava 1 chave: %v (%d)", err, len(recs))
	}
	// chave antiga: updated_at de 90 dias atrás; a semeadura não pode mexer nele nem no segredo
	a := recs[0]
	a.IgnoreUnchangedFields(true)
	a.Set("updated_at", time.Now().UTC().Add(-90*24*time.Hour).Format(time.RFC3339))
	if err := app.SaveNoValidate(a); err != nil {
		t.Fatalf("envelhecer a chave: %v", err)
	}
	a = lerRegistro(t, app, a.Id)
	segredoA, atualizadoA := a.GetString("secret_key"), a.GetString("updated_at")

	col, err := app.FindCollectionByNameOrId("vault_keys")
	if err != nil {
		t.Fatalf("coleção: %v", err)
	}
	// registro antigo que não passa na validação (sem provider nem segredo): o boot não pode cair por ele
	b := core.NewRecord(col)
	b.Set("alias", "invalida")
	b.Set("version", 1)
	b.Set("updated_at", time.Now().UTC().Add(-90*24*time.Hour).Format(time.RFC3339))
	if err := app.SaveNoValidate(b); err != nil {
		t.Fatalf("plantar registro inválido: %v", err)
	}

	// schema anterior ao #87: sem a coluna, e a chave nunca registrou uso
	col.Fields.RemoveByName("ultimo_uso_em")
	if err := app.Save(col); err != nil {
		t.Fatalf("remover coluna: %v", err)
	}
	_ = app.ResetBootstrapState()

	app2 := abrirVaultEm(t, home)
	col2, err := app2.FindCollectionByNameOrId("vault_keys")
	if err != nil {
		t.Fatalf("coleção após reabrir: %v", err)
	}
	if col2.Fields.GetByName("ultimo_uso_em") == nil {
		t.Fatal("bootstrap não recriou a coluna ultimo_uso_em")
	}
	a2, b2 := lerRegistro(t, app2, a.Id), lerRegistro(t, app2, b.Id)
	hoje := time.Now().UTC().Format(time.DateOnly)
	if got := a2.GetString("ultimo_uso_em"); !strings.HasPrefix(got, hoje) {
		t.Fatalf("semeadura: ultimo_uso_em=%q, quero data de hoje %s", got, hoje)
	}
	if got := b2.GetString("ultimo_uso_em"); !strings.HasPrefix(got, hoje) {
		t.Fatalf("semeadura do registro inválido: ultimo_uso_em=%q, quero data de hoje %s", got, hoje)
	}
	if a2.GetString("secret_key") != segredoA {
		t.Fatal("a semeadura mexeu no segredo")
	}
	if a2.GetString("updated_at") != atualizadoA {
		t.Fatalf("a semeadura mexeu no updated_at: %q, quero %q", a2.GetString("updated_at"), atualizadoA)
	}
	if v := keyView(a2); v.DiasSemUso == nil || *v.DiasSemUso != 0 {
		t.Fatal("dias_sem_uso deveria ser 0 logo após a semeadura")
	}
	if b2.GetString("provider") != "" {
		t.Fatal("o boot alterou o registro inválido")
	}

	// segundo boot com a coluna já existente: a semeadura não roda de novo, então a chave continua contando do updated_at
	gravarUltimoUso(t, app2, a2, "")
	_ = app2.ResetBootstrapState()
	a3 := lerRegistro(t, abrirVaultEm(t, home), a.Id)
	if a3.GetString("ultimo_uso_em") != "" {
		t.Fatalf("segundo boot semeou de novo: ultimo_uso_em=%q", a3.GetString("ultimo_uso_em"))
	}
	if v := keyView(a3); v.DiasSemUso == nil || *v.DiasSemUso != 90 {
		t.Fatal("dias_sem_uso deveria contar do updated_at de 90 dias")
	}
}

func TestMarcarUsoSemColunaFalhaAlto(t *testing.T) {
	app := abrirVaultEm(t, t.TempDir())
	col, err := app.FindCollectionByNameOrId("vault_keys")
	if err != nil {
		t.Fatalf("coleção: %v", err)
	}
	col.Fields.RemoveByName("ultimo_uso_em") // cópia lida do banco, não é salva
	r := core.NewRecord(col)
	r.Set("alias", "sem-coluna")
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	marcarUso(app, r)
	if !strings.Contains(buf.String(), "cofre sem a coluna ultimo_uso_em") {
		t.Fatalf("marcarUso sem a coluna não logou a falha: %q", buf.String())
	}
}
