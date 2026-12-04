package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"html"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const maxPageInspectionBytes = 1 << 20

type pageContentChecker interface {
	CheckWithContent(string, string, []byte) (bool, string, error)
}

type knownURLChecker interface {
	CheckKnown(string) (bool, bool, string)
}

// subresourceChecker 回報某個網頁（Referer）最近是否已被放行。
type subresourceChecker interface {
	AllowsSubresourceFrom(referer string) bool
}

// isSubresourceRequest 依瀏覽器送出的 Sec-Fetch-Dest 判斷是否為網頁內的資源
// （圖片、CSS、JS、字型、fetch 等）。直接開啟的頁面、iframe 與沒有這個標頭的程式都不算。
func isSubresourceRequest(request *http.Request) bool {
	if request == nil {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(request.Header.Get("Sec-Fetch-Dest"))) {
	case "", "document", "iframe", "frame", "embed", "object":
		return false
	}
	return true
}

// allowedAsSubresource：網頁本身已被放行時，它載入的資源沿用同一個判斷。
// 一個網頁通常會從十幾個 CDN／統計網域載入資源，若每個網域都等 Gemma4 判斷，網頁會非常慢。
// 黑名單仍然優先生效（呼叫端會先檢查名單）。
func allowedAsSubresource(checker URLChecker, request *http.Request) bool {
	if !isSubresourceRequest(request) {
		return false
	}
	referer := strings.TrimSpace(request.Header.Get("Referer"))
	if referer == "" {
		return false
	}
	detailed, ok := checker.(subresourceChecker)
	return ok && detailed.AllowsSubresourceFrom(referer)
}

// certificateAuthority signs certificates for the local HTTPS filtering page.
type certificateAuthority struct {
	certificate tls.Certificate
	parsed      *x509.Certificate
	privateKey  *rsa.PrivateKey
	certPath    string
	removeCert  bool
	mu          sync.Mutex
	issued      map[string]tls.Certificate
}

// readerConn preserves bytes already buffered while allowing tls.Server to read
// the same TCP connection.
type readerConn struct {
	net.Conn
	reader *bufio.Reader
}

func (connection *readerConn) Read(buffer []byte) (int, error) { return connection.reader.Read(buffer) }

func newCertificateAuthority(checker URLChecker) (*certificateAuthority, error) {
	root := filepath.Dir(filepath.Dir(checker.BlockedPagePath()))
	directory := filepath.Join(root, "data")
	certPath := filepath.Join(directory, "nicetos-proxy-ca-cert.pem")
	keyPath := filepath.Join(directory, "nicetos-proxy-ca-key.pem")
	certPEM, certErr := os.ReadFile(certPath)
	keyPEM, keyErr := os.ReadFile(keyPath)
	if os.IsNotExist(certErr) && os.IsNotExist(keyErr) {
		if err := os.MkdirAll(directory, 0700); err != nil {
			return nil, err
		}
		var err error
		certPEM, keyPEM, err = createCertificateAuthority()
		if err != nil {
			return nil, err
		}
		if err = os.WriteFile(certPath, certPEM, 0644); err != nil {
			return nil, err
		}
		if err = os.WriteFile(keyPath, keyPEM, 0600); err != nil {
			_ = os.Remove(certPath)
			return nil, err
		}
	} else if certErr != nil || keyErr != nil {
		return nil, fmt.Errorf("both NicetOS CA certificate and key are required: certificate=%w, key=%v", certErr, keyErr)
	}
	return parseCertificateAuthority(certPEM, keyPEM, certPath, false)
}

func newEphemeralCertificateAuthority() (*certificateAuthority, error) {
	certPEM, keyPEM, err := createCertificateAuthority()
	if err != nil {
		return nil, err
	}
	certFile, err := os.CreateTemp("", "nicetos-proxy-ca-*.pem")
	if err != nil {
		return nil, fmt.Errorf("create temporary CA certificate file: %w", err)
	}
	certPath := certFile.Name()
	if err := certFile.Chmod(0600); err != nil {
		_ = certFile.Close()
		_ = os.Remove(certPath)
		return nil, fmt.Errorf("restrict temporary CA certificate permissions: %w", err)
	}
	if _, err := certFile.Write(certPEM); err != nil {
		_ = certFile.Close()
		_ = os.Remove(certPath)
		return nil, fmt.Errorf("write temporary CA certificate: %w", err)
	}
	if err := certFile.Close(); err != nil {
		_ = os.Remove(certPath)
		return nil, fmt.Errorf("close temporary CA certificate: %w", err)
	}
	return parseCertificateAuthority(certPEM, keyPEM, certPath, true)
}

func parseCertificateAuthority(certPEM []byte, keyPEM []byte, certPath string, removeCert bool) (*certificateAuthority, error) {
	defer func() {
		for i := range keyPEM {
			keyPEM[i] = 0
		}
	}()
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		if removeCert {
			_ = os.Remove(certPath)
		}
		return nil, err
	}
	parsed, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		if removeCert {
			_ = os.Remove(certPath)
		}
		return nil, err
	}
	key, ok := pair.PrivateKey.(*rsa.PrivateKey)
	if !ok {
		if removeCert {
			_ = os.Remove(certPath)
		}
		return nil, fmt.Errorf("NicetOS CA key is not RSA")
	}
	return &certificateAuthority{certificate: pair, parsed: parsed, privateKey: key, certPath: certPath, removeCert: removeCert, issued: make(map[string]tls.Certificate)}, nil
}

func (authority *certificateAuthority) close() error {
	if authority == nil || authority.certPath == "" || !authority.removeCert {
		return nil
	}
	if err := os.Remove(authority.certPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove temporary CA certificate: %w", err)
	}
	return nil
}

func createCertificateAuthority() ([]byte, []byte, error) {
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, err
	}
	now := time.Now()
	template := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "NicetOS Local HTTPS Filtering CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(5, 0, 0), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), nil
}

func (authority *certificateAuthority) tlsConfig(host string) (*tls.Config, error) {
	certificate, err := authority.certificateFor(host)
	if err != nil {
		return nil, err
	}
	return &tls.Config{Certificates: []tls.Certificate{certificate}, NextProtos: []string{"http/1.1"}, MinVersion: tls.VersionTLS12}, nil
}

func (authority *certificateAuthority) certificateFor(host string) (tls.Certificate, error) {
	host = certificateHost(host)
	if host == "" {
		return tls.Certificate{}, fmt.Errorf("empty HTTPS host")
	}
	authority.mu.Lock()
	defer authority.mu.Unlock()
	// 快取的憑證快到期就重新簽發（NicetOS 長時間執行時，舊憑證過期會讓網站無法開啟）。
	if certificate, ok := authority.issued[host]; ok && certificate.Leaf != nil && time.Now().Add(24*time.Hour).Before(certificate.Leaf.NotAfter) {
		return certificate, nil
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now()
	template := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: host}, NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(0, 7, 0), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	if ip := net.ParseIP(host); ip != nil {
		template.IPAddresses = []net.IP{ip}
	} else {
		template.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, authority.parsed, &key.PublicKey, authority.privateKey)
	if err != nil {
		return tls.Certificate{}, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, err
	}
	certificate := tls.Certificate{Certificate: [][]byte{der, authority.certificate.Certificate[0]}, PrivateKey: key, Leaf: leaf}
	authority.issued[host] = certificate
	return certificate, nil
}

func certificateHost(host string) string {
	if parsed, _, err := net.SplitHostPort(host); err == nil {
		host = parsed
	}
	return strings.Trim(strings.TrimSpace(host), "[]")
}

func readBlockedPageBody(checker URLChecker, reasons ...string) ([]byte, error) {
	body, err := os.ReadFile(checker.BlockedPagePath())
	if err != nil {
		return nil, err
	}
	reason := ""
	if len(reasons) > 0 {
		reason = reasons[0]
	}
	body = []byte(strings.ReplaceAll(string(body), "{{BLOCK_REASON}}", html.EscapeString(reason)))
	return body, nil
}

func knownDecision(checker URLChecker, target string) (bool, bool, string) {
	detailed, ok := checker.(knownURLChecker)
	if !ok {
		return false, false, ""
	}
	return detailed.CheckKnown(target)
}

func inspectAndWriteResponse(writer io.Writer, checker URLChecker, target string, response *http.Response) error {
	response.Close = true
	_, err := writeInspectedResponse(writer, checker, target, response, false)
	return err
}

// writeInspectedResponse 檢查回應並寫給瀏覽器；回傳這條連線之後是否還能繼續處理下一個請求。
func writeInspectedResponse(writer io.Writer, checker URLChecker, target string, response *http.Response, keepAlive bool) (bool, error) {
	upstreamBody := response.Body
	defer upstreamBody.Close()
	allowed, reason, err := inspectResponse(checker, target, response)
	if err != nil {
		log.Printf("[PROXY] content check failed for %s: %v", target, err)
		allowed = false
		reason = "NicetOS 無法完成網頁內容檢查，依安全規則封鎖。"
	}
	if !allowed {
		writeBlockedHTTPResponse(writer, checker, reason)
		return false, nil
	}
	if keepAlive && !response.Close {
		// 長度未知的回應改用 chunked 傳送，連線才能留著給下一個請求使用。
		if response.ContentLength < 0 && !isChunked(response.TransferEncoding) && responseHasBody(response) {
			response.TransferEncoding = []string{"chunked"}
		}
	} else {
		response.Close = true
	}
	if err := response.Write(writer); err != nil {
		return false, err
	}
	return !response.Close, nil
}

func responseHasBody(response *http.Response) bool {
	if response.Request != nil && response.Request.Method == http.MethodHead {
		return false
	}
	status := response.StatusCode
	return status >= 200 && status != http.StatusNoContent && status != http.StatusNotModified
}

func isChunked(encodings []string) bool {
	return len(encodings) > 0 && strings.EqualFold(encodings[0], "chunked")
}

func checkURLWithoutPage(checker URLChecker, target string) (bool, string) {
	allowed, reason, err := checkWithReason(checker, target)
	if err != nil {
		if strings.TrimSpace(reason) == "" {
			reason = fmt.Sprintf("NicetOS 無法完成網址判斷（%v），依安全規則封鎖。", err)
		}
		return false, reason
	}
	return allowed, reason
}

func writeUpstreamFailureResponse(writer io.Writer) {
	const body = "upstream request failed\n"
	_, _ = fmt.Fprintf(writer,
		"HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		http.StatusBadGateway, http.StatusText(http.StatusBadGateway), len(body), body)
}

func inspectResponse(checker URLChecker, target string, response *http.Response) (bool, string, error) {
	known, allowed, reason := knownDecision(checker, target)
	if !known {
		// YouTube 站內換影片不會重新載入網頁，所以每部影片開始播放時都要另外判斷。
		if handled, videoAllowed, videoReason, err := youtubeVideoDecision(checker, target, response); handled {
			return videoAllowed, videoReason, err
		}
	}
	if !known && allowedAsSubresource(checker, response.Request) {
		// 已放行網頁所載入的圖片、CSS、JS 等資源，沿用該網頁的判斷，不再逐一呼叫 Gemma4。
		return true, "", nil
	}
	if !known {
		pageContent, err := readPageContentForInspection(response)
		if err != nil {
			return false, "", fmt.Errorf("read upstream response for inspection: %w", err)
		}
		if detailed, ok := checker.(pageContentChecker); ok {
			allowed, reason, err = detailed.CheckWithContent(target, response.Header.Get("Content-Type"), pageContent)
		} else {
			allowed, reason, err = checkWithReason(checker, target)
		}
		if err != nil {
			return false, "", fmt.Errorf("check response content: %w", err)
		}
	}
	return allowed, reason, nil
}

func readPageContentForInspection(response *http.Response) ([]byte, error) {
	contentType := strings.ToLower(response.Header.Get("Content-Type"))
	if !strings.Contains(contentType, "text/html") && !strings.Contains(contentType, "application/xhtml+xml") {
		return nil, nil
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxPageInspectionBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxPageInspectionBytes {
		response.Body = io.NopCloser(io.MultiReader(bytes.NewReader(body), response.Body))
		return body[:maxPageInspectionBytes], nil
	}
	response.Body = io.NopCloser(bytes.NewReader(body))
	response.ContentLength = int64(len(body))
	return body, nil
}

func writeBlockedHTTPResponse(writer io.Writer, checker URLChecker, reason string) {
	body, err := readBlockedPageBody(checker, reason)
	if err != nil {
		_, _ = io.WriteString(writer, "HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 24\r\n\r\naccess denied by NicetOS")
		return
	}
	_, _ = fmt.Fprintf(writer, "HTTP/1.1 403 Forbidden\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
}

func normalizedHostname(host string) (string, error) {
	host = strings.TrimSpace(host)
	if parsed, _, err := net.SplitHostPort(host); err == nil {
		host = parsed
	} else if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = strings.Trim(host, "[]")
	} else if strings.Contains(host, ":") && net.ParseIP(host) == nil {
		return "", fmt.Errorf("invalid host %q", host)
	}
	host = strings.TrimSuffix(strings.Trim(strings.ToLower(host), "[]"), ".")
	if host == "" {
		return "", fmt.Errorf("empty host")
	}
	return host, nil
}

func sameHostname(first string, second string) bool {
	firstHost, firstErr := normalizedHostname(first)
	secondHost, secondErr := normalizedHostname(second)
	return firstErr == nil && secondErr == nil && firstHost == secondHost
}

func requestHostMatchesDestination(host string, original string) (bool, error) {
	host, err := normalizedHostname(host)
	if err != nil {
		return false, err
	}
	destinationHost, _, err := net.SplitHostPort(original)
	if err != nil {
		return false, fmt.Errorf("parse original destination %q: %w", original, err)
	}
	destinationIP := net.ParseIP(destinationHost)
	if destinationIP == nil {
		return false, fmt.Errorf("original destination %q is not an IP address", destinationHost)
	}
	if hostIP := net.ParseIP(host); hostIP != nil {
		return hostIP.Equal(destinationIP), nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	addresses, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return false, fmt.Errorf("resolve request host %q: %w", host, err)
	}
	for _, address := range addresses {
		if address.IP.Equal(destinationIP) {
			return true, nil
		}
	}
	return false, nil
}

// 閒置多久沒有新請求就關閉與瀏覽器之間的 HTTPS 連線。
const clientIdleTimeout = 2 * time.Minute

func serveInspectedTLSConnection(connection net.Conn, reader *bufio.Reader, host string, checker URLChecker, ca *certificateAuthority, dialContext func(context.Context, string, string) (net.Conn, error)) error {
	config, err := ca.tlsConfig(host)
	if err != nil {
		return err
	}
	tlsConnection := tls.Server(&readerConn{Conn: connection, reader: reader}, config)
	if err := tlsConnection.Handshake(); err != nil {
		return err
	}
	defer tlsConnection.Close()

	// 同一條瀏覽器連線上的請求共用上游連線（keep-alive），不必每個請求都重新做 TLS 交握。
	transport := &http.Transport{
		DialContext:           dialContext,
		ForceAttemptHTTP2:     false,
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
	}
	if dialContext == nil {
		transport.Proxy = UpstreamProxy
	}
	defer transport.CloseIdleConnections()

	clientReader := bufio.NewReader(tlsConnection)
	for served := 0; ; served++ {
		_ = tlsConnection.SetReadDeadline(time.Now().Add(clientIdleTimeout))
		request, err := http.ReadRequest(clientReader)
		if err != nil {
			if served > 0 {
				return nil // 瀏覽器關閉或閒置的 keep-alive 連線
			}
			return err
		}
		_ = tlsConnection.SetReadDeadline(time.Time{})
		keepOpen, err := serveInspectedTLSRequest(tlsConnection, clientReader, request, host, checker, transport)
		if err != nil || !keepOpen {
			return err
		}
	}
}

// serveInspectedTLSRequest 處理 HTTPS 連線上的一個請求；回傳連線是否還能繼續使用。
func serveInspectedTLSRequest(client net.Conn, clientReader *bufio.Reader, request *http.Request, host string, checker URLChecker, transport *http.Transport) (bool, error) {
	requestHost := request.Host
	if requestHost == "" {
		requestHost = host
	}
	if !sameHostname(host, requestHost) {
		writeBlockedHTTPResponse(client, checker, "TLS SNI 與 HTTP Host 不一致，依安全規則封鎖。")
		return false, nil
	}
	target := "https://" + requestHost + request.URL.RequestURI()
	known, allowed, reason := knownDecision(checker, target)
	if known && !allowed {
		writeBlockedHTTPResponse(client, checker, reason)
		return false, nil
	}
	if !known {
		if blocked, reason := precheckBeforeForwarding(checker, request, target); blocked {
			writeBlockedHTTPResponse(client, checker, reason)
			return false, nil
		}
	}

	upgrade := isUpgradeRequest(request)
	keepAlive := !request.Close && request.ProtoAtLeast(1, 1) && !upgrade
	request.RequestURI = ""
	request.URL.Scheme = "https"
	request.URL.Host = requestHost
	request.Header.Del("Accept-Encoding")
	applySafetyHeaders(request, requestHost)
	request.Close = !keepAlive && !upgrade
	response, err := transport.RoundTrip(request)
	if err != nil {
		log.Printf("[PROXY] HTTPS upstream request failed for %s: %v; retrying AI check without page content", target, err)
		allowed, reason := checkURLWithoutPage(checker, target)
		if !allowed {
			writeBlockedHTTPResponse(client, checker, reason)
			return false, nil
		}
		writeUpstreamFailureResponse(client)
		return false, nil
	}
	if response.StatusCode == http.StatusSwitchingProtocols {
		return false, relayUpgradedConnection(client, clientReader, response)
	}
	keepOpen, err := writeInspectedResponse(client, checker, target, response, keepAlive)
	if err != nil {
		return false, fmt.Errorf("inspect HTTPS response: %w", err)
	}
	return keepOpen, nil
}

func isUpgradeRequest(request *http.Request) bool {
	for _, value := range request.Header.Values("Connection") {
		for _, token := range strings.Split(value, ",") {
			if strings.EqualFold(strings.TrimSpace(token), "upgrade") {
				return true
			}
		}
	}
	return false
}

// relayUpgradedConnection 轉送 WebSocket 等升級後的連線（101 Switching Protocols）。
// 連線建立前已經做過網址檢查；升級後的資料不是網頁，不再逐筆檢查。
func relayUpgradedConnection(client net.Conn, clientReader *bufio.Reader, response *http.Response) error {
	upstream, ok := response.Body.(io.ReadWriteCloser)
	if !ok {
		_ = response.Body.Close()
		return fmt.Errorf("upgraded upstream connection is not writable")
	}
	defer upstream.Close()
	if _, err := fmt.Fprintf(client, "HTTP/1.1 %s\r\n", response.Status); err != nil {
		return err
	}
	if err := response.Header.Write(client); err != nil {
		return err
	}
	if _, err := io.WriteString(client, "\r\n"); err != nil {
		return err
	}
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(upstream, clientReader)
		_ = upstream.Close()
		close(done)
	}()
	_, _ = io.Copy(client, upstream)
	_ = client.Close()
	<-done
	return nil
}

// precheckBeforeForwarding 在把請求送到尚未判斷過的網站之前先檢查網址：
// 表單送出、上傳（POST／PUT／PATCH／DELETE）與 WebSocket 若等到回應才判斷，資料其實已經送出去了。
func precheckBeforeForwarding(checker URLChecker, request *http.Request, target string) (bool, string) {
	switch request.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		if !isUpgradeRequest(request) {
			return false, ""
		}
	}
	if allowedAsSubresource(checker, request) {
		return false, ""
	}
	if detailed, ok := checker.(subresourceChecker); ok && detailed.AllowsSubresourceFrom(target) {
		return false, "" // 這個網域的網頁剛被放行過
	}
	allowed, reason := checkURLWithoutPage(checker, target)
	if allowed {
		return false, ""
	}
	return true, reason
}
