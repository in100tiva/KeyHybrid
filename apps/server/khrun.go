package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"time"
)

const khDefaultGateway = "http://127.0.0.1:8090"

// kh run [-n namespace] -e NOME=alias [-e ...] -- comando: entrega segredos no ambiente do filho, sem imprimi-los
func runCmd(args []string) int {
	var pairs []string
	var fdAliases []string
	var namespace string
	sep := false
	i := 0
	for ; i < len(args) && !sep; i++ {
		switch a := args[i]; {
		case a == "--":
			sep = true
		case a == "-n" || a == "--namespace":
			if i+1 >= len(args) {
				return usoRun("falta valor para " + a)
			}
			i++
			namespace = args[i]
		case strings.HasPrefix(a, "--namespace="):
			namespace = strings.TrimPrefix(a, "--namespace=")
		case a == "-e" || a == "--env":
			if i+1 >= len(args) {
				return usoRun("falta valor para " + a)
			}
			i++
			pairs = append(pairs, args[i])
		case strings.HasPrefix(a, "--env="):
			pairs = append(pairs, strings.TrimPrefix(a, "--env="))
		case a == "--fd":
			if i+1 >= len(args) {
				return usoRun("falta valor para " + a)
			}
			i++
			fdAliases = append(fdAliases, args[i])
		case strings.HasPrefix(a, "--fd="):
			fdAliases = append(fdAliases, strings.TrimPrefix(a, "--fd="))
		default:
			return usoRun("opção desconhecida: " + a)
		}
	}
	if !sep || i >= len(args) {
		return usoRun("falta -- antes do comando")
	}
	cmdArgs := args[i:]

	if namespace != "" {
		norm, err := validateNamespace(namespace)
		if err != nil {
			return usoRun(err.Error())
		}
		namespace = norm
	}

	envNames := map[string]string{}
	var aliases []string
	seen := map[string]bool{}
	for _, p := range pairs {
		name, alias, ok := strings.Cut(p, "=")
		if !ok || !envNameRe.MatchString(name) || !aliasRe.MatchString(alias) {
			return usoRun("use NOME=alias (NOME: letras, números e _; alias: letras, números, . _ -)")
		}
		envNames[name] = alias
		if !seen[alias] {
			seen[alias] = true
			aliases = append(aliases, alias)
		}
	}
	for _, fda := range fdAliases {
		alias := fda
		if _, a, ok := strings.Cut(fda, "="); ok {
			alias = a
		}
		if !aliasRe.MatchString(alias) {
			return usoRun("alias de fd inválido: " + alias)
		}
		if !seen[alias] {
			seen[alias] = true
			aliases = append(aliases, alias)
		}
	}

	// O /reveal só aceita o token de revelação (#44) ou scoped token (kh_st_*) com escopo reveal
	gw, token, code := gatewayComToken("kh run", revealTokenPath(), "token de revelação", khReiniciaServico)
	if code != 0 {
		return code
	}
	secrets, code := revealSecretsNamespace(os.Stderr, gw, token, namespace, aliases)
	if code != 0 {
		return code
	}

	env := os.Environ()
	var masks [][]byte
	for name, alias := range envNames {
		val := secrets[alias]
		env = append(env, name+"="+val)
		if len(val) >= 8 {
			masks = append(masks, []byte(val))
		}
	}

	var extraFiles []*os.File
	for _, fda := range fdAliases {
		alias := fda
		if _, a, ok := strings.Cut(fda, "="); ok {
			alias = a
		}
		val := secrets[alias]
		if len(val) >= 8 {
			masks = append(masks, []byte(val))
		}
		pr, pw, err := os.Pipe()
		if err == nil {
			go func(w *os.File, secret string) {
				_, _ = w.WriteString(secret)
				_ = w.Close()
			}(pw, val)
			extraFiles = append(extraFiles, pr)
		}
	}

	cmd := exec.Command(cmdArgs[0], cmdArgs[1:]...)
	cmd.Env = env
	if len(extraFiles) > 0 {
		cmd.ExtraFiles = extraFiles
	}
	cmd.Stdin = os.Stdin
	cmd.Stdout = outWriter(os.Stdout, masks)
	cmd.Stderr = outWriter(os.Stderr, masks)
	runErr := cmd.Run()
	flushMask(cmd.Stdout)
	flushMask(cmd.Stderr)
	if runErr == nil {
		return 0
	}
	var ee *exec.ExitError
	if errors.As(runErr, &ee) {
		if c := ee.ExitCode(); c >= 0 {
			return c
		}
		return 1
	}
	fmt.Fprintln(os.Stderr, "kh run: não foi possível executar", cmdArgs[0])
	return 127
}

func usoRun(motivo string) int {
	fmt.Fprintln(os.Stderr, "kh run:", motivo)
	fmt.Fprintln(os.Stderr, "uso: kh run [-n namespace] [-e NOME=alias]... [--fd [NOME=]alias]... -- comando [args]")
	return 2
}

// KH_GATEWAY e o token local do proxy, usados pelo kh list e kh token
func gatewayAndToken(cmd string) (string, string, int) {
	return gatewayComToken(cmd, cliTokenPath(), "token local", khSobeServico)
}

func tlsClientConfigured() bool {
	return os.Getenv("KEYHYBRID_ALLOW_HTTPS") == "1" ||
		os.Getenv("KEYHYBRID_TLS_CA") != "" ||
		os.Getenv("KEYHYBRID_TLS_CERT") != "" ||
		os.Getenv("KEYHYBRID_TLS_KEY") != "" ||
		os.Getenv("KEYHYBRID_TLS_CLIENT_CA") != ""
}

// KH_GATEWAY e o token do arquivo path (ou KH_TOKEN/KEYHYBRID_TOKEN); recusa HTTP remoto sem TLS.
func gatewayComToken(cmd, path, nome, proximo string) (string, string, int) {
	gw := strings.TrimSpace(os.Getenv("KH_GATEWAY"))
	if gw == "" {
		if sock := strings.TrimSpace(os.Getenv("KEYHYBRID_UNIX_SOCKET")); sock != "" {
			gw = "unix://" + sock
		} else {
			gw = khDefaultGateway
		}
	}
	gu, err := url.Parse(gw)
	if err != nil {
		fmt.Fprintln(os.Stderr, cmd+": KH_GATEWAY inválido")
		return "", "", 2
	}
	switch strings.ToLower(gu.Scheme) {
	case "http":
		if !hostAllowed(gu.Host) {
			fmt.Fprintln(os.Stderr, cmd+": KH_GATEWAY http:// só é permitido em loopback (use https:// com TLS ou unix://)")
			return "", "", 2
		}
	case "https":
		if gu.Hostname() == "" {
			fmt.Fprintln(os.Stderr, cmd+": KH_GATEWAY https:// sem host")
			return "", "", 2
		}
		if !tlsClientConfigured() {
			fmt.Fprintln(os.Stderr, cmd+": KH_GATEWAY https:// requer KEYHYBRID_TLS_CA, KEYHYBRID_TLS_CERT/KEY ou KEYHYBRID_ALLOW_HTTPS=1")
			return "", "", 2
		}
	case "unix":
		if gu.Path == "" {
			fmt.Fprintln(os.Stderr, cmd+": KH_GATEWAY unix:// precisa do caminho do socket")
			return "", "", 2
		}
	default:
		fmt.Fprintln(os.Stderr, cmd+": KH_GATEWAY precisa ser http em loopback, https (com TLS configurado) ou unix://")
		return "", "", 2
	}

	if envTok := strings.TrimSpace(os.Getenv("KH_TOKEN")); envTok != "" {
		return strings.TrimRight(gw, "/"), envTok, 0
	}
	if envTok := strings.TrimSpace(os.Getenv("KEYHYBRID_TOKEN")); envTok != "" {
		return strings.TrimRight(gw, "/"), envTok, 0
	}
	tokBytes, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, cmd+": "+nome+" ausente em", path+". "+proximo)
		return "", "", 1
	}
	return strings.TrimRight(gw, "/"), strings.TrimSpace(string(tokBytes)), 0
}

func khClient() *http.Client {
	return khClientForGateway(os.Getenv("KH_GATEWAY"))
}

func khClientForGateway(gw string) *http.Client {
	tr := &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		MaxIdleConns:        10,
		IdleConnTimeout:     30 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
	}

	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(gw)), "unix://") {
		sockPath := strings.TrimPrefix(strings.TrimSpace(gw), "unix://")
		tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sockPath)
		}
	}

	caPath := strings.TrimSpace(os.Getenv("KEYHYBRID_TLS_CA"))
	certPath := strings.TrimSpace(os.Getenv("KEYHYBRID_TLS_CERT"))
	keyPath := strings.TrimSpace(os.Getenv("KEYHYBRID_TLS_KEY"))
	if caPath != "" || (certPath != "" && keyPath != "") {
		tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
		if caPath != "" {
			if pemData, err := os.ReadFile(caPath); err == nil {
				pool := x509.NewCertPool()
				if pool.AppendCertsFromPEM(pemData) {
					tlsCfg.RootCAs = pool
				}
			}
		}
		if certPath != "" && keyPath != "" {
			if cert, err := tls.LoadX509KeyPair(certPath, keyPath); err == nil {
				tlsCfg.Certificates = []tls.Certificate{cert}
			}
		}
		tr.TLSClientConfig = tlsCfg
	}

	return &http.Client{
		Transport:     tr,
		Timeout:       30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func khHTTPBaseURL(gw string) string {
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(gw)), "unix://") {
		return "http://localhost"
	}
	return strings.TrimRight(gw, "/")
}

const khSobeServico = "Suba o serviço: systemctl --user start keyhybrid.service (ou abra o app KeyHybrid). No serviço de sistema: sudo systemctl start keyhybrid.service; o token local só é lido por quem está no grupo keyhybrid-cli, depois de entrar de novo na sessão."

// O .reveal.token nasce no boot (#44): um gateway de versão anterior já no ar precisa reiniciar
const khReiniciaServico = "Reinicie o serviço: systemctl --user restart keyhybrid.service (ou reabra o app KeyHybrid). No serviço de sistema (sudo systemctl restart keyhybrid.service), o kh run não lê o token de revelação: veja docs/USAGE.md, seção Serviço de sistema."

// Chama o gateway; o token de revelação vai no cabeçalho e nunca é impresso. Erros saem em w com o próximo passo.
func revealSecrets(w io.Writer, gw, token string, aliases []string) (map[string]string, int) {
	return revealSecretsNamespace(w, gw, token, "", aliases)
}

func revealSecretsNamespace(w io.Writer, gw, token, namespace string, aliases []string) (map[string]string, int) {
	payload := map[string]any{"aliases": aliases}
	if namespace != "" {
		payload["namespace"] = namespace
	}
	body, _ := json.Marshal(payload)
	client := khClientForGateway(gw)
	baseURL := khHTTPBaseURL(gw)

	req, err := http.NewRequest(http.MethodPost, baseURL+"/api/keyhybrid/reveal", bytes.NewReader(body))
	if err != nil {
		fmt.Fprintln(w, "kh run: gateway inválido")
		return nil, 2
	}
	req.Header.Set("Content-Type", "application/json")
	if strings.HasPrefix(token, scopedTokenPrefix) {
		req.Header.Set("X-KeyHybrid-Token", token)
	} else {
		req.Header.Set("X-KeyHybrid-Reveal-Token", token)
	}
	resp, err := client.Do(req)
	if err != nil {
		fmt.Fprintf(w, "kh run: KeyHybrid não está respondendo em %s. %s\n", gw, khSobeServico)
		return nil, 1
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))

	switch resp.StatusCode {
	case http.StatusOK:
		var out struct {
			Secrets map[string]string `json:"secrets"`
		}
		if json.Unmarshal(raw, &out) != nil {
			fmt.Fprintln(w, "kh run: resposta inesperada do gateway; veja o log: journalctl --user -u keyhybrid.service -n 50")
			return nil, 1
		}
		return out.Secrets, 0
	case http.StatusNotFound:
		var out struct {
			Missing []string `json:"missing"`
		}
		_ = json.Unmarshal(raw, &out)
		fmt.Fprintln(w, "kh run: alias não cadastrado:", strings.Join(out.Missing, ", "))
		// nil = listagem falhou (não afirma nada); vazio = cofre sem alias
		if cad := listAliases(client, baseURL); len(cad) > 0 {
			fmt.Fprintln(w, "  cadastrados:", strings.Join(cad, ", "))
		} else if cad != nil {
			fmt.Fprintln(w, "  nenhum alias cadastrado")
		}
		fmt.Fprintln(w, "  cadastre no app KeyHybrid (Provedor → grupo Serviços) ou corrija o nome no -e")
		return nil, 1
	case http.StatusUnauthorized:
		fmt.Fprintln(w, "kh run: token recusado: o token local mudou (o gateway reiniciou?). Rode o comando de novo; se continuar: systemctl --user restart keyhybrid.service")
		return nil, 1
	default:
		fmt.Fprintf(w, "kh run: gateway respondeu HTTP %d; veja o log: journalctl --user -u keyhybrid.service -n 50\n", resp.StatusCode)
		return nil, 1
	}
}

// Só os nomes dos aliases, sem token: a listagem não precisa dele e nada além do alias é lido
func listAliases(client *http.Client, gw string) []string {
	resp, err := client.Get(gw + "/api/keyhybrid/keys")
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	var keys []struct {
		Alias string `json:"alias"`
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&keys) != nil {
		return nil
	}
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k.Alias)
	}
	return out
}

func isTerminal(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

// Máscara sempre ativa em stdout e stderr para evitar vazamento
func outWriter(f *os.File, secrets [][]byte) io.Writer {
	if len(secrets) == 0 {
		return f
	}
	return &maskWriter{dst: f, secrets: secrets}
}

func flushMask(w io.Writer) {
	if m, ok := w.(*maskWriter); ok {
		_ = m.Flush()
	}
}

var maskTok = []byte("****")

// Segura o sufixo que ainda pode ser começo de um segredo, para pegá-lo partido entre escritas
type maskWriter struct {
	dst     io.Writer
	secrets [][]byte
	pending []byte
}

func (m *maskWriter) Write(p []byte) (int, error) {
	m.pending = append(m.pending, p...)
	for _, s := range m.secrets {
		m.pending = bytes.ReplaceAll(m.pending, s, maskTok)
	}
	out := m.pending[:len(m.pending)-holdLen(m.pending, m.secrets)]
	if _, err := m.dst.Write(out); err != nil {
		return 0, err
	}
	m.pending = append([]byte(nil), m.pending[len(out):]...)
	return len(p), nil
}

func (m *maskWriter) Flush() error {
	if len(m.pending) == 0 {
		return nil
	}
	_, err := m.dst.Write(m.pending)
	m.pending = nil
	return err
}

// Maior prefixo do fim do buffer que ainda pode completar um segredo
func holdLen(buf []byte, secrets [][]byte) int {
	hold := 0
	for _, s := range secrets {
		for k := min(len(s)-1, len(buf)); k > hold; k-- {
			if bytes.HasSuffix(buf, s[:k]) {
				hold = k
				break
			}
		}
	}
	return hold
}
