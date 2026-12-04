//go:build windows

package proxy

import "testing"

func TestLeftoverDetectionOnlyMatchesNicetOSPort(t *testing.T) {
	cases := map[string]bool{
		"127.0.0.1:8080": true,
		"http=127.0.0.1:8080;https=127.0.0.1:8080": true,
		"localhost:8080":            true,
		"127.0.0.1:7890":            false, // 使用者自己的 Clash 等本機代理必須保留
		"proxy.school.example:8080": false,
		"":                          false,
	}
	for server, expected := range cases {
		if got := isLoopbackProxyOnPort(server, "8080"); got != expected {
			t.Errorf("isLoopbackProxyOnPort(%q, 8080) = %v, want %v", server, got, expected)
		}
	}
}
