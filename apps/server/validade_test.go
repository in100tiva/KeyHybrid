package main

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

func TestAvisoDaChave(t *testing.T) {
	agora := time.Date(2026, 12, 2, 12, 0, 0, 0, time.FixedZone("BRT", -3*3600))
	dias := func(n int) *int { return &n }
	casos := []struct {
		nome     string
		expira   string
		semUso   *int
		esperado string
	}{
		{"sem validade e sem uso", "", nil, ""},
		{"sem validade e uso recente", "", dias(2), ""},
		{"vence em 7 dias", "2026-12-09", nil, "vence em 7 dias"},
		{"vence em 8 dias não avisa", "2026-12-10", nil, ""},
		{"vence em 1 dia", "2026-12-03", nil, "vence em 1 dia"},
		{"vence hoje", "2026-12-02", nil, "vence hoje"},
		{"venceu ontem", "2026-12-01", nil, "vencida há 1 dia"},
		{"venceu há 30 dias", "2026-11-02", nil, "vencida há 30 dias"},
		{"sem uso há 30 dias", "", dias(30), "sem uso há 30 dias: revogue no provedor se não precisar"},
		{"sem uso há 29 dias não avisa", "", dias(29), ""},
		{"vencida e sem uso", "2026-12-01", dias(45), "vencida há 1 dia · sem uso há 45 dias: revogue no provedor se não precisar"},
		{"data ilegível", "lixo", nil, "validade ilegível"},
	}
	for _, c := range casos {
		if got := avisoDaChave(c.expira, c.semUso, agora); got != c.esperado {
			t.Errorf("%s: aviso = %q, quero %q", c.nome, got, c.esperado)
		}
	}

	// Borda de fuso: 22:30 em BRT já é 03/12 em UTC, mas o aviso segue o fuso de agora
	tarde := time.Date(2026, 12, 2, 22, 30, 0, 0, time.FixedZone("BRT", -3*3600))
	if got := avisoDaChave("2026-12-02", nil, tarde); got != "vence hoje" {
		t.Errorf("fuso: 02/12 às 22:30 BRT deu %q, quero \"vence hoje\"", got)
	}
	if got := avisoDaChave("2026-12-03", nil, tarde); got != "vence em 1 dia" {
		t.Errorf("fuso: 03/12 às 22:30 BRT deu %q, quero \"vence em 1 dia\"", got)
	}
}

func TestValidarMetaChave(t *testing.T) {
	const segredo = "sk-or-segredo-de-teste-123456"
	erros := []struct {
		nome   string
		expira string
		escopo string
	}{
		{"data com barras", "31/01/2027", ""},
		{"dia inexistente", "2027-02-30", ""},
		{"sem zero à esquerda", "2027-1-5", ""},
		{"escopo com 201 caracteres", "", strings.Repeat("a", 201)},
		{"ANSI/ESC", "", "\x1b[31mvermelho"},
		{"TAB", "", "a\tb"},
		{"bidi U+202E", "", "abc\u202edef"},
		{"largura zero U+200B", "", "a\u200bb"},
		{"seletor de variação U+FE0F", "", "a\ufe0fb"},
		{"seletor suplementar U+E0100", "", "a\U000E0100b"},
		{"preenchedor Hangul U+3164", "", "a\u3164b"},
		{"combinador invisível U+034F", "", "a\u034fb"},
		{"braille vazio U+2800", "", "a\u2800b"},
		{"UTF-8 inválido", "", "\xff"},
		{"escopo contém o segredo", "", "usa " + segredo},
	}
	for _, c := range erros {
		_, _, err := validarMetaChave(c.expira, c.escopo, segredo)
		if err == nil {
			t.Errorf("%s: deveria dar erro", c.nome)
			continue
		}
		msg := err.Error()
		for _, p := range []string{c.expira, c.escopo, segredo, "vermelho"} {
			if p != "" && strings.Contains(msg, p) {
				t.Errorf("%s: a mensagem de erro repete a entrada: %q", c.nome, msg)
			}
		}
	}

	sucessos := []struct {
		nome                  string
		expira, escopo        string
		segredo               string
		esperaExpira, esperaE string
	}{
		{"vazio", "", "", segredo, "", ""},
		{"espaços e emoji", "  2027-01-31  ", "  só leitura 🔑  ", segredo, "2027-01-31", "só leitura 🔑"},
		{"200 runas com acento", "", strings.Repeat("é", 200), segredo, "", strings.Repeat("é", 200)},
		{"sem segredo não compara", "", "usa " + segredo, "", "", "usa " + segredo},
		{"segredo curto não é comparado", "", "pin 4821", "4821", "", "pin 4821"},
	}
	for _, c := range sucessos {
		expira, escopo, err := validarMetaChave(c.expira, c.escopo, c.segredo)
		if err != nil {
			t.Errorf("%s: erro inesperado: %v", c.nome, err)
			continue
		}
		if expira != c.esperaExpira || escopo != c.esperaE {
			t.Errorf("%s: (%q, %q), quero (%q, %q)", c.nome, expira, escopo, c.esperaExpira, c.esperaE)
		}
	}
}

func TestRotaMetaDaChave(t *testing.T) {
	const segredo = "sk-or-segredo-meta-123456"
	const corpoValido = `{"expira_em":"2020-01-01","escopo_provedor":"só leitura de projetos"}`
	app := abrirVaultEm(t, t.TempDir())
	mux, cliTok, _ := fullTestServer(t, app, ServerConfig{}, newSecretBroker())

	// 1. Cadastro da chave, sem validade e sem escopo
	res := chamarLocal(t, mux, http.MethodPost, "/api/keyhybrid/keys",
		`{"alias":"ia","provider":"openrouter","secret_key":"`+segredo+`"}`,
		map[string]string{"X-KeyHybrid-Token": cliTok})
	if res.Code != http.StatusOK {
		t.Fatalf("POST keys = %d: %s", res.Code, res.Body.String())
	}
	var criada KeySafeView
	if err := json.Unmarshal(res.Body.Bytes(), &criada); err != nil || criada.Id == "" {
		t.Fatalf("resposta do cadastro sem id: %v\n%s", err, res.Body.String())
	}
	id := criada.Id
	rota := "/api/keyhybrid/keys/" + id + "/meta"

	// 2. Estado antes da edição: version, updated_at e ETag da revelação
	antes := lerRegistro(t, app, id)
	etagAntes := computeRevealETag("", []*core.Record{antes})

	// 3. Recusas: nada pode ser gravado
	_, tokList := criarTokenViaAPI(t, mux, cliTok, map[string]any{
		"name":   "so-list",
		"scopes": []string{"list"},
	})
	_, tokOutro := criarTokenViaAPI(t, mux, cliTok, map[string]any{
		"name":    "write-outro",
		"scopes":  []string{"write"},
		"aliases": []string{"outro"},
	})
	recusas := []struct {
		nome  string
		path  string
		corpo string
		hdr   map[string]string
		want  int
	}{
		{"sem token", rota, corpoValido, nil, http.StatusUnauthorized},
		{"kh_st_ só com list", rota, corpoValido, map[string]string{"Authorization": "Bearer " + tokList}, http.StatusForbidden},
		{"kh_st_ write de outro alias", rota, corpoValido, map[string]string{"Authorization": "Bearer " + tokOutro}, http.StatusForbidden},
		{"id inexistente", "/api/keyhybrid/keys/naoexiste123/meta", corpoValido, map[string]string{"X-KeyHybrid-Token": cliTok}, http.StatusNotFound},
		{"data inválida", rota, `{"expira_em":"31/01/2027"}`, map[string]string{"X-KeyHybrid-Token": cliTok}, http.StatusBadRequest},
		{"escopo com a chave", rota, `{"escopo_provedor":"usa ` + segredo + `"}`, map[string]string{"X-KeyHybrid-Token": cliTok}, http.StatusBadRequest},
	}
	for _, c := range recusas {
		r := chamarLocal(t, mux, http.MethodPost, c.path, c.corpo, c.hdr)
		if r.Code != c.want {
			t.Fatalf("%s: status %d, quero %d: %s", c.nome, r.Code, c.want, r.Body.String())
		}
		if strings.Contains(r.Body.String(), segredo) {
			t.Fatalf("%s: corpo da recusa vazou o segredo", c.nome)
		}
		if depois := lerRegistro(t, app, id); depois.GetString("expira_em") != "" || depois.GetString("escopo_provedor") != "" {
			t.Fatalf("%s: gravou campo mesmo com a recusa", c.nome)
		}
	}

	// 4. Sucesso: o aviso vem pronto, a data já passou
	res = chamarLocal(t, mux, http.MethodPost, rota, corpoValido, map[string]string{"X-KeyHybrid-Token": cliTok})
	if res.Code != http.StatusOK {
		t.Fatalf("meta válida = %d: %s", res.Code, res.Body.String())
	}
	var view KeySafeView
	if err := json.Unmarshal(res.Body.Bytes(), &view); err != nil {
		t.Fatalf("decode da resposta: %v", err)
	}
	if view.ExpiraEm != "2020-01-01" || view.EscopoProvedor != "só leitura de projetos" || !strings.HasPrefix(view.Aviso, "vencida há") {
		t.Fatalf("KeySafeView inesperada: %+v", view)
	}

	// 5. Só os dois campos mudaram: version, updated_at, ETag e segredo intactos
	depois := lerRegistro(t, app, id)
	if depois.GetString("expira_em") != "2020-01-01" || depois.GetString("escopo_provedor") != "só leitura de projetos" {
		t.Fatalf("a edição de meta não gravou no banco: expira_em=%q escopo_provedor=%q", depois.GetString("expira_em"), depois.GetString("escopo_provedor"))
	}
	if computeRevealETag("", []*core.Record{depois}) != etagAntes {
		t.Fatalf("a edição de meta mudou o ETag da revelação")
	}
	if recordVersion(depois) != recordVersion(antes) || depois.GetString("updated_at") != antes.GetString("updated_at") {
		t.Fatalf("a edição de meta mexeu em version ou updated_at")
	}
	if s, err := decryptRecordSecret(depois); err != nil || s != segredo {
		t.Fatalf("segredo não decifra após a edição de meta: %v", err)
	}

	// 6. Listagem sem token não expõe validade nem escopo
	res = chamarLocal(t, mux, http.MethodGet, "/api/keyhybrid/keys", "", nil)
	for _, p := range []string{"expira_em", "escopo_provedor", "só leitura"} {
		if strings.Contains(res.Body.String(), p) {
			t.Fatalf("listagem sem token vazou %q: %s", p, res.Body.String())
		}
	}

	// 7. Auditoria: sucesso, recusa por escopo do token (403) e recusa por validação (400)
	evs, err := app.FindAllRecords("audit_events")
	if err != nil {
		t.Fatalf("listar audit_events: %v", err)
	}
	ok200, ok403, ok400 := false, false, false
	for _, ev := range evs {
		if ev.GetString("action") != "keys.meta" || ev.GetString("alias") != "ia" {
			continue
		}
		switch int(ev.GetFloat("status")) {
		case http.StatusOK:
			ok200 = true
		case http.StatusForbidden:
			ok403 = true
		case http.StatusBadRequest:
			ok400 = true
		}
	}
	if !ok200 || !ok403 || !ok400 {
		t.Fatalf("auditoria keys.meta incompleta: 200=%v 403=%v 400=%v", ok200, ok403, ok400)
	}

	// 8. Corpo vazio limpa os dois campos
	res = chamarLocal(t, mux, http.MethodPost, rota, `{}`, map[string]string{"X-KeyHybrid-Token": cliTok})
	if res.Code != http.StatusOK {
		t.Fatalf("meta vazia = %d: %s", res.Code, res.Body.String())
	}
	var limpa KeySafeView
	if err := json.Unmarshal(res.Body.Bytes(), &limpa); err != nil {
		t.Fatalf("decode da resposta vazia: %v", err)
	}
	if limpa.ExpiraEm != "" || limpa.EscopoProvedor != "" {
		t.Fatalf("corpo vazio não limpou os campos: %+v", limpa)
	}
	if r := lerRegistro(t, app, id); r.GetString("expira_em") != "" || r.GetString("escopo_provedor") != "" {
		t.Fatalf("corpo vazio não limpou os campos no banco")
	}

	// 9. Até 6 edições por minuto por chave: a recusa por "contém a chave" não vira teste de palpite em massa
	st := 0
	for i := 0; i < 7 && st != http.StatusTooManyRequests; i++ {
		st = chamarLocal(t, mux, http.MethodPost, rota, `{}`, map[string]string{"X-KeyHybrid-Token": cliTok}).Code
	}
	if st != http.StatusTooManyRequests {
		t.Fatalf("7 edições seguidas da mesma chave sem 429")
	}
}
