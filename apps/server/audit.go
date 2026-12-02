package main

import (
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
	ID        string `json:"id"`
	Timestamp string `json:"timestamp"`
	Actor     string `json:"actor"`
	TokenID   string `json:"token_id,omitempty"`
	Action    string `json:"action"`
	Namespace string `json:"namespace,omitempty"`
	Alias     string `json:"alias,omitempty"`
	Status    int    `json:"status"`
	IP        string `json:"ip"`
}

// Coleção SQLite audit_events no bootstrap: nunca grava segredos ou tokens em claro.
func vincularBootstrapAuditEvents(app core.App) {
	app.OnBootstrap().BindFunc(func(e *core.BootstrapEvent) error {
		if err := e.Next(); err != nil {
			return err
		}
		if _, err := app.FindCollectionByNameOrId("audit_events"); err != nil {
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
			col.AddIndex("idx_audit_events_timestamp", false, "timestamp", "")
			if err := app.Save(col); err != nil {
				log.Printf("[KeyHybrid] Erro ao criar coleção audit_events: %v\n", err)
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

func recordAudit(app core.App, evt *core.RequestEvent, actor, tokenID, action, namespace, alias string, status int) {
	if app == nil || action == "" {
		return
	}
	col, err := app.FindCollectionByNameOrId("audit_events")
	if err != nil {
		return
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
	if err := app.Save(rec); err != nil {
		log.Printf("[KeyHybrid] falha ao gravar audit_events: %v\n", err)
	}
}

func bindAuditRoutes(app core.App, cliToken string, regGET func(string, func(*core.RequestEvent) error)) {
	regGET("/api/keyhybrid/audit", func(evt *core.RequestEvent) error {
		if !tokenValid(evt.Request, cliToken) {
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
			out = append(out, AuditEvent{
				ID:        rec.Id,
				Timestamp: rec.GetString("timestamp"),
				Actor:     rec.GetString("actor"),
				TokenID:   rec.GetString("token_id"),
				Action:    rec.GetString("action"),
				Namespace: rec.GetString("namespace"),
				Alias:     rec.GetString("alias"),
				Status:    int(rec.GetFloat("status")),
				IP:        rec.GetString("ip"),
			})
			if len(out) >= limit {
				break
			}
		}
		return evt.JSON(http.StatusOK, out)
	})
}
