//go:build !linux

package proxy

import (
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestTargetsProxyItself(t *testing.T) {
	listen := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 8080}
	cases := []struct {
		name     string
		request  *http.Request
		expected bool
	}{
		{"CONNECT to own port", httptest.NewRequest(http.MethodConnect, "127.0.0.1:8080", nil), true},
		{"HTTP to localhost own port", httptest.NewRequest(http.MethodGet, "http://localhost:8080/", nil), true},
		{"HTTP to other local port", httptest.NewRequest(http.MethodGet, "http://127.0.0.1:11434/api", nil), false},
		{"HTTP to local default port", httptest.NewRequest(http.MethodGet, "http://127.0.0.1/", nil), false},
		{"remote host same port", httptest.NewRequest(http.MethodGet, "http://example.com:8080/", nil), false},
	}
	for _, testCase := range cases {
		if testCase.request.Method == http.MethodConnect {
			testCase.request.Host = "127.0.0.1:8080"
		}
		if got := targetsProxyItself(testCase.request, listen); got != testCase.expected {
			t.Errorf("%s: expected %v, got %v", testCase.name, testCase.expected, got)
		}
	}
}
