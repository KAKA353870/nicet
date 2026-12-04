package proxy

import (
	"net"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync/atomic"
)

// upstreamProxySettings 是使用者在啟動 NicetOS 之前就在使用的 Proxy（例如公司、學校或 Clash）。
// NicetOS 檢查完的請求要繼續經過它，否則在必須透過 Proxy 才能上網的環境會完全斷網。
type upstreamProxySettings struct {
	proxy  *url.URL
	bypass []string
}

var upstreamProxyState atomic.Pointer[upstreamProxySettings]

// SetUpstreamProxy 設定上游 Proxy。server 可以是 "host:port"，或 Windows 的
// "http=host:port;https=host:port" 格式；bypass 是 Windows ProxyOverride（以 ; 分隔）。
// server 為空時清除設定、改為直接連線。
func SetUpstreamProxy(server string, bypass string) {
	address := chooseProxyServer(server)
	if address == "" {
		upstreamProxyState.Store(nil)
		return
	}
	if !strings.Contains(address, "://") {
		address = "http://" + address
	}
	parsed, err := url.Parse(address)
	if err != nil || parsed.Host == "" {
		upstreamProxyState.Store(nil)
		return
	}
	var entries []string
	for _, entry := range strings.Split(bypass, ";") {
		entry = strings.ToLower(strings.TrimSpace(entry))
		if entry != "" {
			entries = append(entries, entry)
		}
	}
	upstreamProxyState.Store(&upstreamProxySettings{proxy: parsed, bypass: entries})
}

func chooseProxyServer(server string) string {
	server = strings.TrimSpace(server)
	if server == "" {
		return ""
	}
	if !strings.Contains(server, "=") {
		return server
	}
	byScheme := map[string]string{}
	for _, part := range strings.Split(server, ";") {
		scheme, address, found := strings.Cut(part, "=")
		if found {
			byScheme[strings.ToLower(strings.TrimSpace(scheme))] = strings.TrimSpace(address)
		}
	}
	for _, scheme := range []string{"https", "http"} {
		if address := byScheme[scheme]; address != "" {
			return address
		}
	}
	return ""
}

// UpstreamProxyURL 回傳目前的上游 Proxy 網址（沒有時為空字串），供 Python 名單更新程式使用。
func UpstreamProxyURL() string {
	if settings := upstreamProxyState.Load(); settings != nil {
		return settings.proxy.String()
	}
	return ""
}

// UpstreamProxy 可直接當作 http.Transport.Proxy 使用。
func UpstreamProxy(request *http.Request) (*url.URL, error) {
	settings := upstreamProxyState.Load()
	if settings == nil || request == nil || request.URL == nil {
		return nil, nil
	}
	if bypassUpstreamProxy(request.URL.Hostname(), settings.bypass) {
		return nil, nil
	}
	return settings.proxy, nil
}

func bypassUpstreamProxy(host string, bypass []string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "" || host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return true
	}
	for _, entry := range bypass {
		if entry == "<local>" {
			if !strings.Contains(host, ".") {
				return true
			}
			continue
		}
		if matched, err := path.Match(entry, host); err == nil && matched {
			return true
		}
	}
	return false
}
