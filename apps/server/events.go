package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// SecretEvent é emitido via SSE (GET /api/keyhybrid/events) sem nunca carregar o valor do segredo.
type SecretEvent struct {
	Event     string `json:"event"`
	Namespace string `json:"namespace"`
	Alias     string `json:"alias"`
	Version   int    `json:"version"`
	Action    string `json:"action,omitempty"`
	Timestamp string `json:"timestamp,omitempty"`
}

type secretSubscriber struct {
	token     *ServiceToken // nil = admin local (.cli.token)
	hasNS     bool
	namespace string
	ch        chan SecretEvent
}

type secretBroker struct {
	mu           sync.Mutex
	subs         map[*secretSubscriber]struct{}
	pingInterval time.Duration
}

func newSecretBroker() *secretBroker {
	return &secretBroker{
		subs:         map[*secretSubscriber]struct{}{},
		pingInterval: 30 * time.Second,
	}
}

func (b *secretBroker) subscribe(tok *ServiceToken, hasNS bool, namespace string) (*secretSubscriber, func()) {
	sub := &secretSubscriber{
		token:     tok,
		hasNS:     hasNS,
		namespace: namespace,
		ch:        make(chan SecretEvent, 64),
	}
	b.mu.Lock()
	b.subs[sub] = struct{}{}
	b.mu.Unlock()
	return sub, func() {
		b.mu.Lock()
		delete(b.subs, sub)
		b.mu.Unlock()
	}
}

func (b *secretBroker) publish(ev SecretEvent) {
	if b == nil {
		return
	}
	if ev.Event == "" {
		ev.Event = "secret.updated"
	}
	if ev.Timestamp == "" {
		ev.Timestamp = time.Now().UTC().Format(time.RFC3339)
	}
	b.mu.Lock()
	subs := make([]*secretSubscriber, 0, len(b.subs))
	for s := range b.subs {
		subs = append(subs, s)
	}
	b.mu.Unlock()

	for _, s := range subs {
		if s.hasNS && !strings.EqualFold(s.namespace, ev.Namespace) {
			continue
		}
		if s.token != nil && (!s.token.AllowsNamespace(ev.Namespace) || !s.token.AllowsAlias(ev.Alias)) {
			continue
		}
		select {
		case s.ch <- ev:
		default:
			// Canal cheio: não bloqueia escrita do cofre nem outros assinantes
		}
	}
}

func eventsHandler(app core.App, cliToken string, cfg ServerConfig, broker *secretBroker) func(*core.RequestEvent) error {
	return func(evt *core.RequestEvent) error {
		actor, scopedTok, st, msg := authorizeRequest(app, evt.Request, cliToken, "", true, "list", "reveal")
		if st != 0 {
			recordAudit(app, evt, actor, tokenIDOf(scopedTok), "events.subscribe", "", "", st)
			if st == http.StatusTooManyRequests {
				return evt.Error(http.StatusTooManyRequests, msg, nil)
			}
			if st == http.StatusForbidden {
				return evt.ForbiddenError(msg, nil)
			}
			return evt.UnauthorizedError(msg, nil)
		}
		_ = cfg

		q := evt.Request.URL.Query()
		hasNS := q.Has("namespace")
		nsFilter := strings.TrimSpace(q.Get("namespace"))
		if hasNS && nsFilter != "" {
			norm, err := validateNamespace(nsFilter)
			if err != nil {
				return evt.BadRequestError(err.Error(), nil)
			}
			nsFilter = norm
		}
		if hasNS && scopedTok != nil && !scopedTok.AllowsNamespace(nsFilter) {
			recordAudit(app, evt, actor, scopedTok.ID, "events.subscribe", nsFilter, "", http.StatusForbidden)
			return evt.ForbiddenError("Token sem permissão para o namespace solicitado", nil)
		}

		recordAudit(app, evt, actor, tokenIDOf(scopedTok), "events.subscribe", nsFilter, "", http.StatusOK)

		if broker == nil {
			broker = newSecretBroker()
		}
		sub, unsub := broker.subscribe(scopedTok, hasNS, nsFilter)
		defer unsub()

		// Zera WriteDeadline nesta conexão para SSE de longa duração sem afetar endpoints normais
		rc := http.NewResponseController(evt.Response)
		_ = rc.SetWriteDeadline(time.Time{})

		h := evt.Response.Header()
		h.Set("Content-Type", "text/event-stream")
		h.Set("Cache-Control", "no-cache")
		h.Set("Connection", "keep-alive")
		h.Set("X-Accel-Buffering", "no")
		evt.Response.WriteHeader(http.StatusOK)

		flusher, _ := evt.Response.(http.Flusher)
		_, _ = fmt.Fprint(evt.Response, ": connected\n\n")
		if flusher != nil {
			flusher.Flush()
		}

		pingInterval := broker.pingInterval
		if pingInterval <= 0 {
			pingInterval = 30 * time.Second
		}
		ticker := time.NewTicker(pingInterval)
		defer ticker.Stop()

		ctx := evt.Request.Context()
		for {
			select {
			case <-ctx.Done():
				return nil
			case ev := <-sub.ch:
				data, err := json.Marshal(ev)
				if err != nil {
					continue
				}
				if _, err := fmt.Fprintf(evt.Response, "event: %s\ndata: %s\n\n", ev.Event, data); err != nil {
					return nil
				}
				if flusher != nil {
					flusher.Flush()
				}
			case <-ticker.C:
				if _, err := fmt.Fprint(evt.Response, ": ping\n\n"); err != nil {
					return nil
				}
				if flusher != nil {
					flusher.Flush()
				}
			}
		}
	}
}
