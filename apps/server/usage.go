package main

import (
	"encoding/json"
	"errors"
	"log"
	"strings"
	"sync"
	"time"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/router"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/types"
)

// Último uso e status por alias (#55): só em memória, zera quando o gateway reinicia; o persistido é o ultimo_uso_em (#87).
type aliasUsage struct {
	at     time.Time
	status int
}

var (
	usageMu sync.Mutex
	usage   = map[string]aliasUsage{}
)

func recordUsage(alias string, status int) {
	if alias == "" || status == 0 {
		return
	}
	usageMu.Lock()
	usage[strings.ToLower(alias)] = aliasUsage{at: time.Now(), status: status}
	usageMu.Unlock()
}

func lastUsage(alias string) (aliasUsage, bool) {
	usageMu.Lock()
	defer usageMu.Unlock()
	u, ok := usage[strings.ToLower(alias)]
	return u, ok
}

// Último uso persistido (#87): sobrevive ao restart, ao contrário do mapa da #55.
// Grava só a coluna ultimo_uso_em, uma vez por chave por dia (UTC); chamadas simultâneas no primeiro uso do dia podem regravar, sem perda.
func marcarUso(app core.App, rec *core.Record) {
	agora := time.Now().UTC()
	// sem a coluna o Save volta nil sem gravar
	if rec.Collection().Fields.GetByName("ultimo_uso_em") == nil {
		log.Printf("[KeyHybrid] cofre sem a coluna ultimo_uso_em: último uso do alias %s não gravado\n", rec.GetString("alias"))
		return
	}
	if strings.HasPrefix(rec.GetString("ultimo_uso_em"), agora.Format(time.DateOnly)) {
		return
	}
	// Sem isto o Save grava todas as colunas, e um registro lido antes de uma rotação regravaria o segredo antigo
	rec.IgnoreUnchangedFields(true)
	rec.Set("ultimo_uso_em", agora.Format(time.RFC3339))
	if err := app.SaveNoValidate(rec); err != nil {
		log.Printf("[KeyHybrid] falha ao gravar o último uso do alias %s: %v\n", rec.GetString("alias"), err)
	}
}

// Dias desde o mais recente entre ultimo_uso_em e updated_at (a rotação também recomeça a contagem).
// ok=false quando nenhuma das duas é data: o ParseDateTime não devolve erro, devolve hora zero.
func diasSemUso(rec *core.Record, agora time.Time) (int, bool) {
	var base time.Time
	for _, campo := range []string{"ultimo_uso_em", "updated_at"} {
		dt, _ := types.ParseDateTime(rec.GetString(campo))
		if t := dt.Time(); !t.IsZero() && t.After(base) {
			base = t
		}
	}
	if base.IsZero() {
		return 0, false
	}
	return max(0, int(agora.Sub(base)/(24*time.Hour))), true
}

// Status de uma requisição que terminou em erro do próprio handler (ApiError vira resposta depois).
func errStatus(err error) int {
	var apiErr *router.ApiError
	if errors.As(err, &apiErr) {
		return apiErr.Status
	}
	if err != nil {
		return 500
	}
	return 0
}

// Só o campo "model" da resposta; qualquer outra coisa (inclusive corpo inválido) vira "-".
func modelFromBody(body []byte) string {
	var r struct {
		Model string `json:"model"`
	}
	if json.Unmarshal(body, &r) != nil || r.Model == "" {
		return "-"
	}
	return r.Model
}

// Uma linha por requisição do /v1: nunca corpo, cabeçalho ou segredo.
func finishV1(alias, requested, returned string, status int, start time.Time) {
	recordUsage(alias, status)
	if alias == "" {
		alias = "-" // requisição recusada antes de achar a chave
	}
	if requested == "" {
		requested = "-"
	}
	if returned == "" {
		returned = "-"
	}
	log.Printf("[KeyHybrid] v1 alias=%q modelo=%q devolvido=%q status=%d duracao=%s\n",
		alias, requested, returned, status, time.Since(start).Round(time.Millisecond))
}
