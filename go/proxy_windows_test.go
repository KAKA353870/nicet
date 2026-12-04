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

func TestRegistryLineValueKeepsSpacing(t *testing.T) {
	line := "    ProxyOverride    REG_SZ    a.example;  b.example  \r"
	if got := registryLineValue(line, "REG_SZ"); got != "a.example;  b.example  " {
		t.Fatalf("got %q", got)
	}
	if got := registryLineValue("    ProxyOverride    REG_SZ    ", "REG_SZ"); got != "" {
		t.Fatalf("expected empty value, got %q", got)
	}
}

func TestProxySnapshotPointsTo(t *testing.T) {
	on := proxySnapshot{Enable: registryValue{Value: "1", Exists: true}, Server: registryValue{Value: "127.0.0.1:8080", Exists: true}}
	if !proxySnapshotPointsTo(on, "127.0.0.1:8080") {
		t.Fatal("expected NicetOS proxy to be detected")
	}
	off := on
	off.Enable = registryValue{Value: "0", Exists: true}
	if proxySnapshotPointsTo(off, "127.0.0.1:8080") {
		t.Fatal("expected a disabled proxy to need re-applying")
	}
	other := on
	other.Server = registryValue{Value: "127.0.0.1:7890", Exists: true}
	if proxySnapshotPointsTo(other, "127.0.0.1:8080") {
		t.Fatal("expected a different proxy address to need re-applying")
	}
}
