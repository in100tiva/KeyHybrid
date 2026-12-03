package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

type AuditEvent struct {
	ID        string          `json:"id"`
	Timestamp string          `json:"timestamp"`
	Actor     string          `json:"actor"`
	TokenID   string          `json:"token_id,omitempty"`
	Action    string          `json:"action"`
	Namespace string          `json:"namespace,omitempty"`
	Alias     string          `json:"alias,omitempty"`
	Status    int             `json:"status"`
	IP        string          `json:"ip"`
	Detail    json.RawMessage `json:"detail,omitempty"`
}

// Coleção SQLite audit_events no bootstrap; o que pode ir em detail está no comentário do recordAuditDetalhe.
func vincularBootstrapAuditEvents(app core.App) {
	app.OnBootstrap().BindFunc(func(e *core.BootstrapEvent) error {
		if err := e.Next(); err != nil {
			return err
		}
		existente, err := app.FindCollectionByNameOrId("audit_events")
		if err != nil {
			log.Println("[KeyHybrid] Criando coleção 'audit_events'...")
			col := core.NewBaseCollection("audit_events")
			col.Fields.Add(&core.TextField{Name: "timestamp", Required: true})
			col.Fields.Add(&core.TextField{Name: "actor"})
			col.Fields.Add(&core.TextField{Name: "token_id"})
			col.Fields.Add(&core.TextField{Name: "action", Required: true})
			col.Fields.Add(&core.TextField{Name: "namespace"})
			col.Fields.Add(&core.TextField{Name: "alias"})
			col.Fields.Add(&core.NumberField{Name: "status", OnlyInt: true})
			col.Fields.Add(&core.TextField{Name: "ip"})
			col.Fields.Add(&core.JSONField{Name: "detail"})
			col.AddIndex("idx_audit_events_timestamp", false, "timestamp", "")
			if err := app.Save(col); err != nil {
				log.Printf("[KeyHybrid] Erro ao criar coleção audit_events: %v\n", err)
			}
		} else if existente.Fields.GetByName("detail") == nil {
			// cofre antigo ganha o campo; falha aqui derruba o boot, como em service_tokens
			existente.Fields.Add(&core.JSONField{Name: "detail"})
			if err := app.Save(existente); err != nil {
				return fmt.Errorf("audit_events: falha ao migrar detail: %w", err)
			}
		}
		return nil
	})
}

func requestIP(evt *core.RequestEvent) string {
	if evt == nil || evt.Request == nil {
		return ""
	}
	if isUnixSocketRequest(evt.Request) {
		return "unix"
	}
	if ip := strings.TrimSpace(evt.RealIP()); ip != "" {
		return ip
	}
	host, _, err := net.SplitHostPort(evt.Request.RemoteAddr)
	if err == nil {
		return host
	}
	return evt.Request.RemoteAddr
}

// recordAuditDetalhe grava como o recordAudit e devolve o erro: quem não pode seguir sem o registro recusa a entrega.
// detail (struct ou map, nunca string pronta) vai num JSONField sem filtro: quem chama não põe nele segredo do cofre, token do gateway nem valor de cabeçalho do pedido.
func recordAuditDetalhe(app core.App, evt *core.RequestEvent, actor, tokenID, action, namespace, alias string, status int, detail any) error {
	if app == nil || action == "" {
		return errors.New("audit_events: app ausente ou ação vazia")
	}
	col, err := app.FindCollectionByNameOrId("audit_events")
	if err != nil {
		return fmt.Errorf("audit_events: coleção ausente: %w", err)
	}
	rec := core.NewRecord(col)
	rec.Set("timestamp", time.Now().UTC().Format(time.RFC3339Nano))
	rec.Set("actor", actor)
	rec.Set("token_id", tokenID)
	rec.Set("action", action)
	rec.Set("namespace", namespace)
	rec.Set("alias", alias)
	rec.Set("status", status)
	rec.Set("ip", requestIP(evt))
	if detail != nil {
		rec.Set("detail", detail)
		// o Set do PocketBase descarta o erro de serialização, e sem a coluna o Save volta nil sem gravar
		if d := rec.GetString("detail"); d == "" || d == "null" {
			return errors.New("audit_events: detail não serializa ou coluna ausente")
		}
	}
	if err := app.Save(rec); err != nil {
		return fmt.Errorf("audit_events: %w", err)
	}
	return nil
}

func recordAudit(app core.App, evt *core.RequestEvent, actor, tokenID, action, namespace, alias string, status int) {
	if app == nil || action == "" {
		return
	}
	if err := recordAuditDetalhe(app, evt, actor, tokenID, action, namespace, alias, status, nil); err != nil {
		log.Printf("[KeyHybrid] falha ao gravar audit_events: %v\n", err)
	}
}

func bindAuditRoutes(app core.App, cliToken, revealToken string, regGET func(string, func(*core.RequestEvent) error)) {
	regGET("/api/keyhybrid/audit", func(evt *core.RequestEvent) error {
		doApp := canalDoApp(evt.Request, revealToken)
		if !doApp && !tokenValid(evt.Request, cliToken) {
			return evt.UnauthorizedError("Token local inválido", nil)
		}
		q := evt.Request.URL.Query()
		hasNS := q.Has("namespace")
		nsFilter := q.Get("namespace")
		aliasFilter := strings.TrimSpace(q.Get("alias"))
		tokenFilter := strings.TrimSpace(q.Get("token_id"))
		actionFilter := strings.TrimSpace(q.Get("action"))

		limit := 100
		if rawLimit := strings.TrimSpace(q.Get("limit")); rawLimit != "" {
			if parsed, err := strconv.Atoi(rawLimit); err == nil && parsed > 0 {
				if parsed > 500 {
					parsed = 500
				}
				limit = parsed
			}
		}

		recs, err := app.FindAllRecords("audit_events")
		if err != nil {
			return evt.JSON(http.StatusOK, []AuditEvent{})
		}
		sort.SliceStable(recs, func(i, j int) bool {
			return recs[i].GetString("timestamp") > recs[j].GetString("timestamp")
		})

		out := []AuditEvent{}
		for _, rec := range recs {
			if hasNS && !strings.EqualFold(rec.GetString("namespace"), nsFilter) {
				continue
			}
			if aliasFilter != "" && !strings.EqualFold(rec.GetString("alias"), aliasFilter) {
				continue
			}
			if tokenFilter != "" && rec.GetString("token_id") != tokenFilter {
				continue
			}
			if actionFilter != "" && rec.GetString("action") != actionFilter {
				continue
			}
			ev := AuditEvent{
				ID:        rec.Id,
				Timestamp: rec.GetString("timestamp"),
				Actor:     rec.GetString("actor"),
				TokenID:   rec.GetString("token_id"),
				Action:    rec.GetString("action"),
				Namespace: rec.GetString("namespace"),
				Alias:     rec.GetString("alias"),
				Status:    int(rec.GetFloat("status")),
				IP:        rec.GetString("ip"),
			}
			// detail só pelo canal do app: o argv pode levar credencial de fora do cofre (URL do psql, curl -u)
			if doApp {
				if d := rec.GetString("detail"); d != "" && d != "null" {
					ev.Detail = json.RawMessage(d)
				}
			}
			out = append(out, ev)
			if len(out) >= limit {
				break
			}
		}
		return evt.JSON(http.StatusOK, out)
	})
}
