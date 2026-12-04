//go:build !linux

package proxy

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"time"
)

func StartTransparentProxy(address string, checker URLChecker) (*TransparentProxy, error) {
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return nil, err
	}
	ca, err := newEphemeralCertificateAuthority()
	if err != nil {
		_ = listener.Close()
		return nil, err
	}
	restore, err := configurePlatformProxy(address)
	if err != nil {
		_ = ca.close()
		_ = listener.Close()
		return nil, err
	}
	trustRestore, err := configureCertificateTrust(ca.certPath)
	if err != nil {
		_ = restore()
		_ = ca.close()
		_ = listener.Close()
		return nil, err
	}
	proxy := &TransparentProxy{listener: listener, done: make(chan struct{}), restore: restore, trustRestore: trustRestore, ca: ca}
	proxy.server = &http.Server{Handler: http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if targetsProxyItself(request, listener.Addr()) {
			http.Error(response, "NicetOS does not forward requests to itself", http.StatusLoopDetected)
			return
		}
		handleProxyRequest(response, request, checker, ca)
	})}
	go func() { _ = proxy.server.Serve(listener) }()
	return proxy, nil
}

func isLoopbackHost(hostport string) bool {
	host, _, err := net.SplitHostPort(hostport)
	if err != nil {
		host = hostport
	}
	host = strings.Trim(strings.TrimSuffix(strings.ToLower(host), "."), "[]")
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// targetsProxyItself 判斷請求是否指向 NicetOS 自己的監聽位址；
// 這種請求若照常轉送，會一直繞回代理本身，直到耗盡連線。
func targetsProxyItself(request *http.Request, listenAddress net.Addr) bool {
	host := request.Host
	if request.Method != http.MethodConnect && request.URL != nil && request.URL.Host != "" {
		host = request.URL.Host
	}
	if !isLoopbackHost(host) {
		return false
	}
	_, port, err := net.SplitHostPort(host)
	if err != nil {
		if request.Method == http.MethodConnect {
			return false
		}
		port = "80"
	}
	_, listenPort, err := net.SplitHostPort(listenAddress.String())
	return err == nil && port == listenPort
}

func (proxy *TransparentProxy) Serve() error {
	<-proxy.done
	return net.ErrClosed
}

// Close 可以安全地重複呼叫（Ctrl+C 和程式結束時都會呼叫一次）。
func (proxy *TransparentProxy) Close() error {
	proxy.closeOnce.Do(func() {
		proxy.closeErr = proxy.closeNow()
	})
	return proxy.closeErr
}

func (proxy *TransparentProxy) closeNow() error {
	log.Println("[PROXY] Closing proxy server")
	err := proxy.server.Close()
	if err != nil {
		log.Printf("[PROXY] Server close error: %v", err)
	}

	// 無論伺服器是否正常關閉，都要嘗試恢復系統設定
	restoreErr := proxy.restore()
	if restoreErr != nil {
		log.Printf("[PROXY] Settings restore error: %v", restoreErr)
		if err == nil {
			err = restoreErr
		}
	}
	if proxy.trustRestore != nil {
		if trustErr := proxy.trustRestore(); trustErr != nil {
			log.Printf("[PROXY] CA trust restore error: %v", trustErr)
			if err == nil {
				err = trustErr
			}
		}
	}
	if caErr := proxy.ca.close(); caErr != nil {
		log.Printf("[PROXY] CA cleanup error: %v", caErr)
		if err == nil {
			err = caErr
		}
	}

	close(proxy.done)
	return err
}

// handleBlockedConnect completes CONNECT first, then serves the block page over
// TLS. Chromium otherwise replaces an HTTP CONNECT denial with its own error.
func handleBlockedConnect(response http.ResponseWriter, request *http.Request, checker URLChecker, ca *certificateAuthority, reason string) {
	hijacker, ok := response.(http.Hijacker)
	if !ok {
		http.Error(response, "CONNECT is not supported", http.StatusInternalServerError)
		return
	}
	client, buffered, err := hijacker.Hijack()
	if err != nil {
		return
	}
	defer client.Close()
	if _, err := client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		return
	}
	config, err := ca.tlsConfig(request.Host)
	if err != nil {
		log.Printf("[PROXY] Cannot create blocked-page certificate for %s: %v", request.Host, err)
		return
	}
	tlsConnection := tls.Server(&readerConn{Conn: client, reader: buffered.Reader}, config)
	if err := tlsConnection.Handshake(); err != nil {
		log.Printf("[PROXY] TLS handshake for blocked %s failed: %v", request.Host, err)
		return
	}
	defer tlsConnection.Close()
	if _, err := http.ReadRequest(bufio.NewReader(tlsConnection)); err != nil {
		return
	}
	writeBlockedHTTPResponse(tlsConnection, checker, reason)
}

func serveBlockedPage(response http.ResponseWriter, checker URLChecker, reason string) {
	pagePath := checker.BlockedPagePath()
	body, err := readBlockedPageBody(checker, reason)
	if err != nil {
		log.Printf("[PROXY] Failed to read blocked page %s: %v", pagePath, err)
		http.Error(response, "access denied by NicetOS", http.StatusForbidden)
		return
	}
	response.Header().Set("Content-Type", "text/html; charset=utf-8")
	response.WriteHeader(http.StatusForbidden)
	_, _ = response.Write(body)
}

// upstreamTransport 轉送一般 HTTP 請求；不讀系統 Proxy（避免繞回 NicetOS 自己），
// 改用 NicetOS 啟動前使用者原本的 Proxy（若有）。
var upstreamTransport = &http.Transport{
	Proxy:                 UpstreamProxy,
	DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
	MaxIdleConns:          100,
	IdleConnTimeout:       90 * time.Second,
	TLSHandshakeTimeout:   10 * time.Second,
	ResponseHeaderTimeout: 60 * time.Second,
}

// 只在兩端之間有效、不應轉送的標頭。
var hopByHopHeaders = []string{
	"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate",
	"Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade",
}

func removeHopByHopHeaders(header http.Header) {
	for _, value := range header.Values("Connection") {
		for _, name := range strings.Split(value, ",") {
			header.Del(strings.TrimSpace(name))
		}
	}
	for _, name := range hopByHopHeaders {
		header.Del(name)
	}
}

func handleBasicHTTP(response http.ResponseWriter, request *http.Request) {
	outgoing := request.Clone(request.Context())
	outgoing.RequestURI = ""
	removeHopByHopHeaders(outgoing.Header)
	upstream, err := upstreamTransport.RoundTrip(outgoing)
	if err != nil {
		http.Error(response, "upstream request failed", http.StatusBadGateway)
		return
	}
	defer upstream.Body.Close()
	removeHopByHopHeaders(upstream.Header)
	for key, values := range upstream.Header {
		for _, value := range values {
			response.Header().Add(key, value)
		}
	}
	response.WriteHeader(upstream.StatusCode)
	_, _ = io.Copy(response, upstream.Body)
}

func handleProxyRequest(response http.ResponseWriter, request *http.Request, checker URLChecker, ca *certificateAuthority) {
	isConnect := request.Method == http.MethodConnect
	host := request.Host
	if !isConnect && request.URL.Host != "" {
		host = request.URL.Host
	}
	if isLoopbackHost(host) {
		if isConnect {
			tunnelConnect(response, request)
		} else {
			handleBasicHTTP(response, request)
		}
		return
	}
	if isConnect {
		handleInspectedConnect(response, request, checker, ca)
		return
	}
	handleInspectedHTTP(response, request, checker)
}

func handleInspectedHTTP(response http.ResponseWriter, request *http.Request, checker URLChecker) {
	target := request.URL.String()
	if request.Host != "" && !sameHostname(request.URL.Host, request.Host) {
		serveBlockedPage(response, checker, "HTTP request target 與 Host 不一致，依安全規則封鎖。")
		return
	}
	known, allowed, reason := knownDecision(checker, target)
	if known && !allowed {
		serveBlockedPage(response, checker, reason)
		return
	}
	if !known {
		if blocked, reason := precheckBeforeForwarding(checker, request, target); blocked {
			serveBlockedPage(response, checker, reason)
			return
		}
	}
	outgoing := request.Clone(request.Context())
	outgoing.RequestURI = ""
	outgoing.Header.Del("Accept-Encoding")
	applySafetyHeaders(outgoing, outgoing.URL.Host)
	removeHopByHopHeaders(outgoing.Header)
	upstream, err := upstreamTransport.RoundTrip(outgoing)
	if err != nil {
		log.Printf("[PROXY] upstream request failed for %s: %v; retrying AI check without page content", target, err)
		allowed, reason := checkURLWithoutPage(checker, target)
		if !allowed {
			serveBlockedPage(response, checker, reason)
			return
		}
		http.Error(response, "upstream request failed", http.StatusBadGateway)
		return
	}
	defer upstream.Body.Close()
	allowed, reason, err = inspectResponse(checker, target, upstream)
	if err != nil {
		// 與 HTTPS 一致：內容檢查失敗時顯示封鎖頁，而不是一般的錯誤訊息。
		log.Printf("[PROXY] failed to inspect %s: %v", target, err)
		serveBlockedPage(response, checker, "NicetOS 無法完成網頁內容檢查，依安全規則封鎖。")
		return
	}
	if !allowed {
		serveBlockedPage(response, checker, reason)
		return
	}
	removeHopByHopHeaders(upstream.Header)
	for key, values := range upstream.Header {
		for _, value := range values {
			response.Header().Add(key, value)
		}
	}
	response.WriteHeader(upstream.StatusCode)
	_, _ = io.Copy(response, upstream.Body)
}

func handleInspectedConnect(response http.ResponseWriter, request *http.Request, checker URLChecker, ca *certificateAuthority) {
	hijacker, ok := response.(http.Hijacker)
	if !ok {
		http.Error(response, "CONNECT is not supported", http.StatusInternalServerError)
		return
	}
	client, buffered, err := hijacker.Hijack()
	if err != nil {
		return
	}
	defer client.Close()
	if _, err := client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		return
	}
	if err := serveInspectedTLSConnection(client, buffered.Reader, request.Host, checker, ca, nil); err != nil {
		log.Printf("[PROXY] HTTPS inspection failed for %s: %v", request.Host, err)
	}
}

func handleBasicConnect(response http.ResponseWriter, request *http.Request, checker URLChecker) {
	target := "https://" + request.Host
	allowed, reason, err := checkWithReason(checker, target)
	if err != nil || !allowed {
		if err != nil && strings.TrimSpace(reason) == "" {
			reason = fmt.Sprintf("NicetOS 無法完成判斷（%v），依安全規則封鎖。", err)
		}
		serveBlockedPage(response, checker, reason)
		return
	}
	tunnelConnect(response, request)
}

// tunnelConnect 建立 HTTPS 通道，不再重複檢查網址。
func tunnelConnect(response http.ResponseWriter, request *http.Request) {
	upstream, err := net.DialTimeout("tcp", request.Host, 10*time.Second)
	if err != nil {
		http.Error(response, "upstream connection failed", http.StatusBadGateway)
		return
	}
	defer upstream.Close()
	hijacker, ok := response.(http.Hijacker)
	if !ok {
		http.Error(response, "CONNECT is not supported", http.StatusInternalServerError)
		return
	}
	client, buffered, err := hijacker.Hijack()
	if err != nil {
		return
	}
	defer client.Close()
	if _, err := client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		return
	}
	go func() {
		_, _ = io.Copy(upstream, buffered.Reader)
		if tcp, ok := upstream.(*net.TCPConn); ok {
			_ = tcp.CloseWrite()
		}
	}()
	_, _ = io.Copy(client, upstream)
}
