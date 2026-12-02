package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

var hopByHopHeaders = map[string]bool{
	"connection": true, "keep-alive": true, "proxy-authenticate": true, "proxy-authorization": true,
	"te": true, "trailer": true, "transfer-encoding": true, "upgrade": true,
}

// Cabeçalhos do cliente que nunca seguem para a API externa (além de todo prefixo x-keyhybrid-)
var stripRequestHeaders = map[string]bool{
	"authorization": true, "cookie": true, "host": true, "origin": true,
	"referer": true, "content-length": true,
}

var (
	errSSRFBlocked = errors.New("destino bloqueado por política anti-SSRF")
	cgnatCIDR      = mustParseCIDR("100.64.0.0/10")
	baseDialer     = &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
)

func mustParseCIDR(s string) *net.IPNet {
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		panic(err)
	}
	return n
}

func allowPrivateUpstreams() bool {
	return os.Getenv("KEYHYBRID_ALLOW_PRIVATE_UPSTREAMS") == "1"
}

func isBlockedSSRFIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil {
		ip = ip4
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	if cgnatCIDR.Contains(ip) {
		return true
	}
	return false
}

// DialContext anti-SSRF para /proxy: resolve DNS, valida todos os IPs e disca direto no IP validado (anti DNS-rebinding).
func ssrfSafeDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if allowPrivateUpstreams() {
		return baseDialer.DialContext(ctx, network, addr)
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	host = strings.Trim(host, "[]")
	if ip := net.ParseIP(host); ip != nil {
		if isBlockedSSRFIP(ip) {
			return nil, errSSRFBlocked
		}
		return baseDialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
	}
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(addrs) == 0 {
		return nil, errSSRFBlocked
	}
	for _, a := range addrs {
		if isBlockedSSRFIP(a.IP) {
			return nil, errSSRFBlocked
		}
	}
	// Conecta no primeiro IP já validado (evita re-resolução DNS TOCTOU).
	return baseDialer.DialContext(ctx, network, net.JoinHostPort(addrs[0].IP.String(), port))
}

var (
	proxyTransport = &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           ssrfSafeDialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   20,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	proxyHTTPClient = &http.Client{
		Transport:     proxyTransport,
		Timeout:       5 * time.Minute, // igual ao /v1: o Timeout conta a leitura do corpo e cortava streaming longo
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	v1Transport = &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           baseDialer.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   20,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	v1HTTPClient = &http.Client{
		Transport: v1Transport,
		Timeout:   5 * time.Minute,
	}
	v1ModelsClient = &http.Client{
		Transport: v1Transport,
		Timeout:   2 * time.Second,
	}
)

// Monta o destino; recusa caminho que saia do prefixo do base_url (o ServeMux já limpa "..", isto é a segunda trava)
func buildProxyTarget(base, rest, rawQuery string) (string, error) {
	bu, err := url.Parse(base)
	if err != nil || bu.Scheme != "https" || bu.Hostname() == "" || bu.User != nil || bu.RawQuery != "" || bu.Fragment != "" {
		return "", errors.New("base_url inválida")
	}
	low := strings.ToLower(rest)
	if strings.HasPrefix(rest, "/") || strings.Contains(rest, "//") || strings.ContainsAny(rest, "@\\") ||
		strings.Contains(low, "%2f") || strings.Contains(low, "%2e") || strings.Contains(low, "%5c") {
		return "", errors.New("caminho fora do destino")
	}
	for _, seg := range strings.Split(rest, "/") {
		if seg == "." || seg == ".." {
			return "", errors.New("caminho fora do destino")
		}
	}
	target := strings.TrimRight(base, "/") + "/" + rest
	if rawQuery != "" {
		target += "?" + rawQuery
	}
	tu, err := url.Parse(target)
	if err != nil || tu.Scheme != bu.Scheme || tu.Host != bu.Host || tu.Fragment != "" || !strings.HasPrefix(tu.EscapedPath(), bu.EscapedPath()) {
		return "", errors.New("caminho fora do destino")
	}
	return target, nil
}

// Com token escopado, um kh_st_ na query decodificada uma vez (query malformada também barra) ou num cabeçalho que seguiria
// ao provedor barra a chamada. O valor do cabeçalho é conferido cru: um kh_st_ codificado nele passa. Caminho, corpo e
// codificação dupla da query não são conferidos.
// Pula os mesmos cabeçalhos que o forwardToServiceWithHeaders descarta, inclusive o do alias e os extra_headers.
func tokenEscopadoVazaria(r *http.Request, authName string, extraHeaders map[string]string) bool {
	q, err := url.QueryUnescape(r.URL.RawQuery)
	if err != nil {
		return true // query malformada: não dá para provar que o token não segue junto
	}
	if strings.Contains(strings.ToLower(q), scopedTokenPrefix) {
		return true
	}
	for k, vs := range r.Header {
		lk := strings.ToLower(k)
		pular := stripRequestHeaders[lk] || hopByHopHeaders[lk] || strings.HasPrefix(lk, "proxy-") ||
			strings.HasPrefix(lk, "x-keyhybrid-") || strings.EqualFold(k, authName)
		for hk := range extraHeaders {
			pular = pular || strings.EqualFold(k, hk)
		}
		if pular {
			continue
		}
		for _, v := range vs {
			if strings.Contains(strings.ToLower(v), scopedTokenPrefix) {
				return true
			}
		}
	}
	return false
}

func forwardToService(w http.ResponseWriter, r *http.Request, target, authName, authValue string) int {
	return forwardToServiceWithHeaders(w, r, target, authName, authValue, nil)
}

// Repassa a requisição injetando o segredo e extra_headers; não segue redirect e bloqueia SSRF.
func forwardToServiceWithHeaders(w http.ResponseWriter, r *http.Request, target, authName, authValue string, extraHeaders map[string]string) int {
	if !isAllowedAuthHeader(authName) || !isSafeHeaderValue(authValue) {
		http.Error(w, "cabeçalho de autenticação proibido", http.StatusBadRequest)
		return http.StatusBadRequest
	}
	for hk, hv := range extraHeaders {
		if !isAllowedAuthHeader(hk) || !isSafeHeaderValue(hv) {
			http.Error(w, "cabeçalho extra proibido", http.StatusBadRequest)
			return http.StatusBadRequest
		}
	}

	req, err := http.NewRequestWithContext(r.Context(), r.Method, target, r.Body)
	if err != nil {
		http.Error(w, "destino inválido", http.StatusBadRequest)
		return http.StatusBadRequest
	}
	req.ContentLength = r.ContentLength
	for k, vs := range r.Header {
		lk := strings.ToLower(k)
		if stripRequestHeaders[lk] || hopByHopHeaders[lk] ||
			strings.HasPrefix(lk, "proxy-") ||
			strings.HasPrefix(lk, "x-keyhybrid-") ||
			strings.EqualFold(k, authName) {
			continue
		}
		protected := false
		for hk := range extraHeaders {
			if strings.EqualFold(k, hk) {
				protected = true
				break
			}
		}
		if protected {
			continue
		}
		req.Header[k] = vs
	}
	req.Header.Set(authName, authValue)
	for hk, hv := range extraHeaders {
		req.Header.Set(hk, hv)
	}

	resp, err := proxyHTTPClient.Do(req)
	if err != nil {
		if errors.Is(err, errSSRFBlocked) {
			http.Error(w, "destino bloqueado por política anti-SSRF", http.StatusForbidden)
			return http.StatusForbidden
		}
		http.Error(w, "falha ao falar com o serviço", http.StatusBadGateway)
		return http.StatusBadGateway
	}
	defer resp.Body.Close()
	for k, vs := range resp.Header {
		lk := strings.ToLower(k)
		if lk == "set-cookie" || hopByHopHeaders[lk] || strings.HasPrefix(lk, "access-control-") {
			continue
		}
		w.Header()[k] = vs
	}
	w.WriteHeader(resp.StatusCode)
	copyStream(w, resp.Body)
	return resp.StatusCode
}

// Corpo em streaming: cada leitura sai na hora (SSE, download grande)
func copyStream(w http.ResponseWriter, src io.Reader) {
	flusher, _ := w.(http.Flusher)
	buf := make([]byte, 32*1024)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
		if err != nil {
			return
		}
	}
}
