package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"text/tabwriter"
)

// Só o que o agente precisa para montar o kh run e ver a validade: nunca segredo, máscara, base_url, cabeçalho nem escopo do provedor
type khListItem struct {
	Alias        string `json:"alias"`
	Kind         string `json:"kind"`
	Provider     string `json:"provider"`
	DefaultModel string `json:"default_model"`
	// sempre presente: null com gateway anterior ao #87 ou quando o gateway não aceitou o token
	DiasSemUso *int   `json:"dias_sem_uso"`
	ExpiraEm   string `json:"expira_em"`
	Aviso      string `json:"aviso"`
	Namespace  string `json:"namespace,omitempty"`
}

// kh list [--json] [-n|--namespace ns]: aliases do cofre pelo GET /api/keyhybrid/keys
func listCmd(args []string, out io.Writer) int {
	asJSON := false
	hasNS := false
	namespace := ""
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--json":
			asJSON = true
		case a == "-n" || a == "--namespace":
			if i+1 >= len(args) {
				fmt.Fprintln(os.Stderr, "kh list: falta valor para", a)
				return 2
			}
			i++
			namespace = args[i]
			hasNS = true
		case strings.HasPrefix(a, "--namespace="):
			namespace = strings.TrimPrefix(a, "--namespace=")
			hasNS = true
		default:
			fmt.Fprintln(os.Stderr, "kh list: opção desconhecida:", a)
			fmt.Fprintln(os.Stderr, "uso: kh list [--json] [-n|--namespace ns]")
			return 2
		}
	}
	gw, token, code := gatewayAndToken("kh list")
	if code != 0 {
		return code
	}
	endpoint := khHTTPBaseURL(gw) + "/api/keyhybrid/keys"
	if hasNS {
		endpoint += "?namespace=" + url.QueryEscape(namespace)
	}
	req, err := http.NewRequest(http.MethodGet, endpoint, nil)
	if err != nil {
		fmt.Fprintln(os.Stderr, "kh list: gateway inválido")
		return 2
	}
	req.Header.Set("X-KeyHybrid-Token", token)
	resp, err := khClientForGateway(gw).Do(req)
	if err != nil {
		fmt.Fprintln(os.Stderr, "kh list: KeyHybrid não está respondendo em", gw)
		return 1
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintln(os.Stderr, "kh list: gateway respondeu HTTP", resp.StatusCode)
		return 1
	}
	// Decodifica direto nos campos permitidos: o resto da resposta é descartado
	items := []khListItem{}
	if json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&items) != nil {
		fmt.Fprintln(os.Stderr, "kh list: resposta inesperada do gateway")
		return 1
	}

	if asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		_ = enc.Encode(items)
		return 0
	}
	hasAnyNS := false
	for _, it := range items {
		if it.Namespace != "" {
			hasAnyNS = true
			break
		}
	}
	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	if hasAnyNS {
		fmt.Fprintln(tw, "NAMESPACE\tALIAS\tTIPO\tPROVEDOR\tMODELO PADRÃO\tAVISO")
	} else {
		fmt.Fprintln(tw, "ALIAS\tTIPO\tPROVEDOR\tMODELO PADRÃO\tAVISO")
	}
	for _, it := range items {
		tipo, modelo := "IA", it.DefaultModel
		switch it.Kind {
		case "service":
			tipo, modelo = "serviço", "—"
		case "secret":
			tipo, modelo = "segredo", "—"
		}
		if hasAnyNS {
			ns := it.Namespace
			if ns == "" {
				ns = "-"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", ns, it.Alias, tipo, it.Provider, modelo, it.Aviso)
		} else {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", it.Alias, tipo, it.Provider, modelo, it.Aviso)
		}
	}
	_ = tw.Flush()
	return 0
}
