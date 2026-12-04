package main

import (
	"errors"
	"net/url"
	"strings"
)

// normalizeDomain 把網址或名單項目轉成比對用的網域：
// 去掉協定、路徑、連接埠與開頭的 www.，轉小寫，中文等國際化網域轉成 punycode（xn--）。
// 瀏覽器送出的 Host 一定是 punycode，所以名單也必須用同一種形式才比對得到。
func normalizeDomain(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	if !strings.Contains(value, "://") {
		value = "http://" + value
	}
	parsed, err := url.Parse(value)
	if err != nil {
		return ""
	}
	host := strings.ToLower(strings.TrimSuffix(parsed.Hostname(), "."))
	host = strings.TrimPrefix(host, "www.")
	if host == "" {
		return ""
	}
	ascii, err := toASCIIHostname(host)
	if err != nil {
		return ""
	}
	return ascii
}

// domainCandidates 回傳網域本身與所有上層網域（不含只有頂級網域的部分），
// 例如 m.threads.com → m.threads.com、threads.com。
func domainCandidates(domain string) []string {
	candidates := []string{domain}
	for {
		index := strings.IndexByte(domain, '.')
		if index < 0 {
			break
		}
		domain = domain[index+1:]
		if !strings.Contains(domain, ".") {
			break
		}
		candidates = append(candidates, domain)
	}
	return candidates
}

func toASCIIHostname(host string) (string, error) {
	labels := strings.Split(host, ".")
	for i, label := range labels {
		if isASCII(label) {
			continue
		}
		encoded, err := punycodeEncode(label)
		if err != nil {
			return "", err
		}
		labels[i] = "xn--" + encoded
	}
	return strings.Join(labels, "."), nil
}

func isASCII(value string) bool {
	for i := 0; i < len(value); i++ {
		if value[i] >= 0x80 {
			return false
		}
	}
	return true
}

// punycodeEncode 依 RFC 3492 編碼單一網域標籤（不含 xn-- 前綴）。
func punycodeEncode(label string) (string, error) {
	const (
		base        = 36
		tMin        = 1
		tMax        = 26
		initialBias = 72
		initialN    = 128
	)
	runes := []rune(label)
	if len(runes) == 0 || len(runes) > 63 {
		return "", errors.New("invalid domain label length")
	}
	output := make([]byte, 0, len(runes)*2)
	for _, r := range runes {
		if r < 0x80 {
			output = append(output, byte(r))
		}
	}
	basic := len(output)
	handled := basic
	if basic > 0 {
		output = append(output, '-')
	}
	n := rune(initialN)
	delta := 0
	bias := initialBias
	for handled < len(runes) {
		m := rune(0x10FFFF + 1)
		for _, r := range runes {
			if r >= n && r < m {
				m = r
			}
		}
		delta += int(m-n) * (handled + 1)
		n = m
		for _, r := range runes {
			if r < n {
				delta++
			}
			if r != n {
				continue
			}
			q := delta
			for k := base; ; k += base {
				t := k - bias
				if t < tMin {
					t = tMin
				} else if t > tMax {
					t = tMax
				}
				if q < t {
					break
				}
				output = append(output, punycodeDigit(t+(q-t)%(base-t)))
				q = (q - t) / (base - t)
			}
			output = append(output, punycodeDigit(q))
			bias = punycodeAdapt(delta, handled+1, handled == basic)
			delta = 0
			handled++
		}
		delta++
		n++
	}
	return string(output), nil
}

func punycodeAdapt(delta int, numPoints int, first bool) int {
	const (
		base = 36
		tMin = 1
		tMax = 26
		skew = 38
		damp = 700
	)
	if first {
		delta /= damp
	} else {
		delta /= 2
	}
	delta += delta / numPoints
	k := 0
	for delta > ((base-tMin)*tMax)/2 {
		delta /= base - tMin
		k += base
	}
	return k + (base-tMin+1)*delta/(delta+skew)
}

func punycodeDigit(digit int) byte {
	if digit < 26 {
		return byte('a' + digit)
	}
	return byte('0' + digit - 26)
}
