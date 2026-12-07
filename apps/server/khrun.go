package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"
)

const khDefaultGateway = "http://127.0.0.1:8090"

// kh run [-n namespace] -e NOME=alias [-e ...] -- comando: entrega segredos no ambiente do filho, sem imprimi-los
func runCmd(args []string) int {
	var pairs []string
	var fdAliases []string
	var proxyPairs []string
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
		case a == "--proxy":
			if i+1 >= len(args) {
				return usoRun("falta valor para " + a)
			}
			i++
			proxyPairs = append(proxyPairs, args[i])
		case strings.HasPrefix(a, "--proxy="):
			proxyPairs = append(proxyPairs, strings.TrimPrefix(a, "--proxy="))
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

	proxyURLs := map[string]string{} // variável da URL → alias[/caminho]
	var proxyAliases []string
	for _, p := range proxyPairs {
		name, alvo, ok := strings.Cut(p, "=")
		alias, caminho, _ := strings.Cut(alvo, "/")
		if !ok || !envNameRe.MatchString(name) || !aliasRe.MatchString(alias) {
			return usoRun("use --proxy NOME_URL=alias[/caminho]")
		}
		// mesmo alfabeto do namespace: sem .., // nem caractere que mude o destino
		if norm, err := validateNamespace(caminho); err != nil || norm != caminho || strings.HasSuffix(alvo, "/") {
			return usoRun("caminho inválido no --proxy: " + alvo)
		}
		if _, repetida := envNames[name]; repetida || proxyURLs[name] != "" {
			return usoRun("variável repetida no --proxy: " + name)
		}
		// O gateway ignora a caixa: ANTH num -e, com anth no --proxy, seria revelado como a mesma chave
		if !seen[alias] || slices.ContainsFunc(aliases, func(a string) bool { return a != alias && strings.EqualFold(a, alias) }) {
			return usoRun("--proxy " + p + ": use -e NOME=" + alias + " (a variável da chave recebe o token do filho), com o alias escrito igual em todo -e e --fd")
		}
		proxyURLs[name] = alvo
		if !slices.Contains(proxyAliases, alias) {
			proxyAliases = append(proxyAliases, alias)
		}
	}

	// Sem token no ambiente o kh leria o arquivo do token de revelação e o mandaria no cabeçalho do token escopado
	if envBool("KH_TOKEN_SCOPED") && strings.TrimSpace(os.Getenv("KH_TOKEN")) == "" && strings.TrimSpace(os.Getenv("KEYHYBRID_TOKEN")) == "" {
		fmt.Fprintln(os.Stderr, "kh run: KH_TOKEN_SCOPED=1 vale para o token de KH_TOKEN ou KEYHYBRID_TOKEN, e nenhum dos dois está definido")
		return 2
	}

	// Confere o gateway do --proxy antes de revelar qualquer segredo
	var gwProxy, tokenLocal string
	if len(proxyAliases) > 0 {
		var code int
		if gwProxy, tokenLocal, code = gatewayDoProxy(namespace, proxyAliases); code != 0 {
			return code
		}
	}

	secrets := map[string]string{}
	revelar := slices.DeleteFunc(slices.Clone(aliases), func(a string) bool { return slices.Contains(proxyAliases, a) })
	if len(revelar) > 0 || len(proxyAliases) == 0 {
		// O /reveal só aceita o token de revelação (#44) ou scoped token (kh_st_*) com escopo reveal
		gw, token, code := gatewayComToken("kh run", revealTokenPath(), "token de revelação", khReiniciaServico)
		if code != 0 {
			return code
		}
		revelados, code := revealSecretsNamespace(os.Stderr, gw, token, namespace, revelar)
		if code != 0 {
			return code
		}
		maps.Copy(secrets, revelados)
		// Só com gateway http:// (o único que o --proxy aceita) e sem KH_TOKEN/KEYHYBRID_TOKEN, que podem apontar para outro gateway: o token local do arquivo não vai para ele
		if len(revelar) > 0 && strings.HasPrefix(strings.ToLower(gw), "http://") && strings.TrimSpace(os.Getenv("KH_TOKEN")) == "" && strings.TrimSpace(os.Getenv("KEYHYBRID_TOKEN")) == "" {
			if local, err := os.ReadFile(cliTokenPath()); err == nil {
				cli := khClientForGateway(gw)
				cli.Timeout = 3 * time.Second // o aviso é opcional: não segura o comando pelos 30 s do cliente
				avisarProxy(os.Stderr, listAliases(cli, khHTTPBaseURL(gw), strings.TrimSpace(string(local))), namespace, revelar)
			}
		}
	}

	env := os.Environ()
	var sinais chan os.Signal
	if len(proxyAliases) > 0 {
		// O kh precisa sobreviver ao filho para revogar o token; sinal já ignorado (nohup) continua ignorado
		sinais = make(chan os.Signal, 1)
		signal.Notify(sinais, slices.DeleteFunc([]os.Signal{os.Interrupt, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT}, signal.Ignored)...)
		defer signal.Stop(sinais)
		// Com "| head" a escrita do kh passa a falhar com EPIPE; sem isto o SIGPIPE o mata antes de revogar
		signal.Notify(make(chan os.Signal, 1), syscall.SIGPIPE)

		id, tok, code := emitirTokenDoFilho(gwProxy, tokenLocal, namespace, proxyAliases)
		if code != 0 {
			return code
		}
		defer revogarTokenDoFilho(id)
		for _, alias := range proxyAliases {
			secrets[alias] = tok
		}
		env = slices.DeleteFunc(env, func(kv string) bool {
			nome, _, _ := strings.Cut(kv, "=")
			return slices.ContainsFunc([]string{"KH_TOKEN", "KEYHYBRID_TOKEN", "KEYHYBRID_FORCE_TOKEN"}, func(n string) bool { return strings.EqualFold(nome, n) }) // no Windows o os.Getenv ignora a caixa
		})
		for name, alvo := range proxyURLs {
			env = append(env, name+"="+gwProxy+"/proxy/"+alvo)
		}
		// Sem isto o curl manda ao http_proxy, em claro, o token e o corpo da chamada ao gateway. "*" só é curinga sozinho (curl, Python): fica como está
		for _, v := range []string{"no_proxy", "NO_PROXY"} {
			if atual := cmp.Or(os.Getenv(v), os.Getenv("no_proxy"), os.Getenv("NO_PROXY")); atual != "*" {
				env = append(env, v+"="+strings.TrimPrefix(atual+",127.0.0.1,localhost,::1", ","))
			}
		}
	}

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
	if sinais != nil {
		cmd.WaitDelay = 2 * time.Second // neto segurando a saída não prende o kh: 2 s depois do filho a saída fecha e o token é revogado. simplificação: o que o neto escrever depois se perde; aumentar o prazo se alguém precisar dessa saída
		if len(sinais) > 0 {
			return 130 // Ctrl-C ou TERM durante a emissão: o filho nem chega a rodar, e o token é revogado
		}
	}
	runErr := cmd.Start()
	if runErr == nil {
		fim := make(chan error, 1)
		go func() { fim <- cmd.Wait() }()
		for esperando := true; esperando; {
			select {
			case runErr = <-fim:
				esperando = false
			case s := <-sinais:
				// INT e QUIT o terminal já entrega ao filho; o HUP da queda do terminal vai só ao líder da sessão, que pode ser o kh. simplificação: TERM ou HUP mandado ao grupo chega 2 vezes; adiar o repasse se atrapalhar
				if s == syscall.SIGTERM || s == syscall.SIGHUP {
					_ = cmd.Process.Signal(s)
				}
			}
		}
	}
	flushMask(cmd.Stdout)
	flushMask(cmd.Stderr)
	if runErr == nil || errors.Is(runErr, syscall.EPIPE) || errors.Is(runErr, exec.ErrWaitDelay) { // o filho saiu com 0 e quem lia a saída fechou antes, ou um neto ainda a segurava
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
	fmt.Fprintln(os.Stderr, "uso: kh run [-n namespace] [-e NOME=alias]... [--fd [NOME=]alias]... [--proxy NOME_URL=alias[/caminho]]... -- comando [args]")
	return 2
}

// gatewayDoProxy confere, antes de revelar ou emitir qualquer coisa, se o --proxy pode rodar
func gatewayDoProxy(namespace string, aliases []string) (gw, token string, code int) {
	if err := naoDespejavel(); err != nil {
		fmt.Fprintln(os.Stderr, "kh run: não foi possível proteger o processo do kh:", err)
		return "", "", 1
	}
	gw, token, code = gatewayAndToken("kh run")
	if code != 0 {
		return "", "", code
	}
	if !strings.HasPrefix(strings.ToLower(gw), "http://") {
		fmt.Fprintln(os.Stderr, "kh run: --proxy exige KH_GATEWAY http:// em loopback; o comando filho não fala unix:// nem mTLS")
		return "", "", 2
	}
	if tokenEscopado(token) {
		fmt.Fprintln(os.Stderr, "kh run: --proxy emite o token do filho com o token local, e KH_TOKEN/KEYHYBRID_TOKEN tem um kh_st_ (ou KH_TOKEN_SCOPED=1). Com um kh_st_ de escopo proxy, defina você mesmo a URL (<gateway>/proxy/<alias>) e a variável da chave")
		return "", "", 2
	}
	itens := listAliases(khClientForGateway(gw), gw, "")
	if itens == nil {
		fmt.Fprintln(os.Stderr, "kh run: não conferi o tipo das chaves do --proxy; o gateway confere em cada chamada")
		return gw, token, 0
	}
	for _, alias := range aliases {
		if !slices.ContainsFunc(itens, func(it khListItem) bool {
			return it.Kind == "service" && strings.EqualFold(it.Alias, alias) && strings.EqualFold(it.Namespace, namespace)
		}) {
			fmt.Fprintf(os.Stderr, "kh run: --proxy só atende chave de serviço, e %q não é uma no namespace %q; para IA use o /v1\n", alias, namespace)
			return "", "", 2
		}
	}
	return gw, token, 0
}

func emitirTokenDoFilho(gw, token, namespace string, aliases []string) (id, filho string, code int) {
	status, corpo, err := postarToken(gw, token, "", map[string]any{
		"name":       fmt.Sprintf("kh run --proxy (pid %d)", os.Getpid()),
		"scopes":     []string{"proxy"},
		"namespaces": []string{namespace},
		"aliases":    aliases,
		// simplificação: filho que passa de 24 h recebe 401 (token expirado); trocar por renovação se alguém pedir
		"expires_at": time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339),
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "kh run: KeyHybrid não está respondendo em %s. %s\n", gw, khSobeServico)
		return "", "", 1
	}
	var criado struct{ ID, Token string }
	if status != http.StatusCreated || json.Unmarshal(corpo, &criado) != nil || criado.ID == "" || !strings.HasPrefix(criado.Token, scopedTokenPrefix) {
		fmt.Fprintf(os.Stderr, "kh run: o gateway não emitiu o token do filho (HTTP %d)\n", status)
		return "", "", 1
	}
	return criado.ID, criado.Token, 0
}

// Relê a credencial: o token local muda quando o gateway reinicia com o filho no ar
func revogarTokenDoFilho(id string) {
	if gw, token, code := gatewayAndToken("kh run"); code == 0 {
		if status, _, err := revogarToken(gw, token, id); err == nil && status == http.StatusOK {
			return
		}
	}
	fmt.Fprintf(os.Stderr, "kh run: o token do filho não foi revogado e vale por até 24 h; revogue com: kh token revoke %s\n", id)
}

// tokenEscopado diz em qual cabeçalho o kh run manda o token: kh_st_ vai em X-KeyHybrid-Token, o de revelação no cabeçalho próprio.
// KH_TOKEN_SCOPED=1 força o primeiro quando KH_TOKEN/KEYHYBRID_TOKEN traz um marcador que o proxy HTTP do ambiente (VM
// remota de agente) troca pelo kh_st_ só no transporte: o kh não vê o prefixo, o gateway vê (#105).
func tokenEscopado(token string) bool {
	return strings.HasPrefix(token, scopedTokenPrefix) || envBool("KH_TOKEN_SCOPED")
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
	// http:// só passa em loopback e unix:// é local: nunca por proxy. O Go só pula o proxy para "localhost" em minúsculas, e http://LOCALHOST passa no hostAllowed
	if g := strings.ToLower(strings.TrimSpace(gw)); strings.HasPrefix(g, "http://") || strings.HasPrefix(g, "unix://") {
		tr.Proxy = nil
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
	if tokenEscopado(token) {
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
		if cad := listAliases(client, baseURL, ""); len(cad) > 0 {
			nomes := make([]string, 0, len(cad))
			for _, it := range cad {
				nomes = append(nomes, it.Alias)
			}
			fmt.Fprintln(w, "  cadastrados:", strings.Join(nomes, ", "))
		} else if cad != nil {
			fmt.Fprintln(w, "  nenhum alias cadastrado")
		}
		fmt.Fprintln(w, "  cadastre no app KeyHybrid (Provedor → grupo Serviços) ou corrija o nome no -e")
		return nil, 1
	case http.StatusUnauthorized:
		if tokenEscopado(token) {
			fmt.Fprintln(w, "kh run: token escopado recusado: inválido, revogado ou expirado. Confira com kh token list na máquina do gateway")
			return nil, 1
		}
		fmt.Fprintln(w, "kh run: token recusado: o token local mudou (o gateway reiniciou?). Rode o comando de novo; se continuar: systemctl --user restart keyhybrid.service")
		return nil, 1
	case http.StatusForbidden:
		if tokenEscopado(token) {
			fmt.Fprintln(w, "kh run: o gateway recusou (403): o token não tem escopo reveal para este alias, ou o gateway roda com --remote-minimal e o /reveal só atende na máquina dele. De outra máquina, use o /proxy")
			return nil, 1
		}
		fallthrough
	default:
		fmt.Fprintf(w, "kh run: gateway respondeu HTTP %d; veja o log: journalctl --user -u keyhybrid.service -n 50\n", resp.StatusCode)
		return nil, 1
	}
}

// Sem token, a listagem pública basta (alias, tipo e namespace); com o token local vem também o provedor. nil = a listagem falhou
func listAliases(client *http.Client, gw, token string) []khListItem {
	req, err := http.NewRequest(http.MethodGet, gw+"/api/keyhybrid/keys", nil)
	if err != nil {
		return nil
	}
	if token != "" {
		req.Header.Set("X-KeyHybrid-Token", token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	keys := []khListItem{}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&keys) != nil {
		return nil
	}
	return keys
}

// CLIs sem variável de URL base (docs/USAGE.md, seção kh run --proxy): para elas o aviso não ajuda
var provedoresSoKhRun = []string{"github", "vercel"}

// Avisa, sem mudar o resultado, cada chave de serviço revelada que poderia ir pelo --proxy. Provedor vazio = listagem sem o token local: não avisa
func avisarProxy(w io.Writer, itens []khListItem, namespace string, revelar []string) {
	for _, a := range revelar {
		if slices.ContainsFunc(itens, func(it khListItem) bool {
			return it.Kind == "service" && it.Provider != "" && !slices.Contains(provedoresSoKhRun, it.Provider) &&
				strings.EqualFold(it.Alias, a) && strings.EqualFold(it.Namespace, namespace)
		}) {
			fmt.Fprintf(w, "kh run: aviso: %s é chave de serviço e o segredo foi entregue ao comando; se a CLI aceita trocar a URL base, acrescente --proxy NOME_URL=%s e ela recebe um token de 24 h no lugar do segredo (docs/USAGE.md, seção kh run --proxy)\n", a, a)
		}
	}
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
