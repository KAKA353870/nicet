package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

type allowAllChecker struct{ urlChecks atomic.Int32 }

func (checker *allowAllChecker) Check(string) (bool, error) {
	checker.urlChecks.Add(1)
	return true, nil
}
func (checker *allowAllChecker) BlockedPagePath() string { return "" }
func (checker *allowAllChecker) CheckWithContent(string, string, []byte) (bool, string, error) {
	return true, "", nil
}

func TestTLSConnectionServesSeveralRequests(t *testing.T) {
	var upstreamConnections atomic.Int32
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Content-Type", "text/html")
		flusher, _ := writer.(http.Flusher)
		_, _ = io.WriteString(writer, "<p>part one ")
		flusher.Flush() // 長度未知的回應（chunked）
		_, _ = io.WriteString(writer, "path="+request.URL.Path+"</p>")
	}))
	upstream.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			upstreamConnections.Add(1)
		}
	}
	upstream.StartTLS()
	defer upstream.Close()

	transport := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		DialContext: func(ctx context.Context, network string, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, upstream.Listener.Addr().String())
		},
	}
	defer transport.CloseIdleConnections()

	checker := &allowAllChecker{}
	clientSide, proxySide := net.Pipe()
	served := make(chan int, 1)
	go func() {
		count := 0
		reader := bufio.NewReader(proxySide)
		for {
			request, err := http.ReadRequest(reader)
			if err != nil {
				break
			}
			count++
			keep, err := serveInspectedTLSRequest(proxySide, reader, request, "example.com", checker, transport)
			if err != nil || !keep {
				break
			}
		}
		_ = proxySide.Close()
		served <- count
	}()

	clientReader := bufio.NewReader(clientSide)
	for _, path := range []string{"/first", "/second", "/third"} {
		if _, err := fmt.Fprintf(clientSide, "GET %s HTTP/1.1\r\nHost: example.com\r\n\r\n", path); err != nil {
			t.Fatalf("write request %s: %v", path, err)
		}
		response, err := http.ReadResponse(clientReader, nil)
		if err != nil {
			t.Fatalf("read response %s: %v", path, err)
		}
		body, err := io.ReadAll(response.Body)
		_ = response.Body.Close()
		if err != nil {
			t.Fatalf("read body %s: %v", path, err)
		}
		if !strings.Contains(string(body), "path="+path) || response.Close {
			t.Fatalf("response for %s: close=%v body=%q", path, response.Close, body)
		}
	}
	_ = clientSide.Close()
	if count := <-served; count != 3 {
		t.Fatalf("expected one browser connection to carry 3 requests, got %d", count)
	}
	if got := upstreamConnections.Load(); got != 1 {
		t.Fatalf("expected the upstream connection to be reused, got %d connections", got)
	}
}

func TestPrecheckOnlyForRequestsThatSendData(t *testing.T) {
	checker := &allowAllChecker{}
	get := httptest.NewRequest(http.MethodGet, "https://unknown.example/", nil)
	if blocked, _ := precheckBeforeForwarding(checker, get, "https://unknown.example/"); blocked || checker.urlChecks.Load() != 0 {
		t.Fatal("expected GET requests to be checked after the response, not before")
	}
	post := httptest.NewRequest(http.MethodPost, "https://unknown.example/upload", strings.NewReader("data"))
	if blocked, _ := precheckBeforeForwarding(checker, post, "https://unknown.example/upload"); blocked || checker.urlChecks.Load() != 1 {
		t.Fatalf("expected POST to be URL-checked before forwarding, checks=%d", checker.urlChecks.Load())
	}
	websocket := httptest.NewRequest(http.MethodGet, "https://unknown.example/socket", nil)
	websocket.Header.Set("Connection", "keep-alive, Upgrade")
	websocket.Header.Set("Upgrade", "websocket")
	if blocked, _ := precheckBeforeForwarding(checker, websocket, "https://unknown.example/socket"); blocked || checker.urlChecks.Load() != 2 {
		t.Fatalf("expected WebSocket upgrades to be URL-checked first, checks=%d", checker.urlChecks.Load())
	}
}

func TestUpstreamProxySettings(t *testing.T) {
	defer SetUpstreamProxy("", "")
	SetUpstreamProxy("http=proxy.school.example:3128;https=secure.school.example:3129", "<local>;*.intranet.example")
	cases := map[string]string{
		"https://www.example.com/":       "http://secure.school.example:3129",
		"https://printer/":               "",
		"https://wiki.intranet.example/": "",
		"http://127.0.0.1:11434/":        "",
	}
	for target, expected := range cases {
		request := httptest.NewRequest(http.MethodGet, target, nil)
		proxyURL, err := UpstreamProxy(request)
		if err != nil {
			t.Fatalf("UpstreamProxy(%s): %v", target, err)
		}
		got := ""
		if proxyURL != nil {
			got = proxyURL.String()
		}
		if got != expected {
			t.Errorf("UpstreamProxy(%s) = %q, want %q", target, got, expected)
		}
	}
	SetUpstreamProxy("", "")
	if proxyURL, _ := UpstreamProxy(httptest.NewRequest(http.MethodGet, "https://example.com/", nil)); proxyURL != nil {
		t.Fatal("expected no upstream proxy after clearing it")
	}
}
