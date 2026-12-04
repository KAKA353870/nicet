package proxy

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

type fakeSubresourceChecker struct {
	allowedReferer string
}

func (checker fakeSubresourceChecker) Check(string) (bool, error) { return false, nil }
func (checker fakeSubresourceChecker) BlockedPagePath() string    { return "" }
func (checker fakeSubresourceChecker) AllowsSubresourceFrom(referer string) bool {
	return referer == checker.allowedReferer
}

func TestAllowedAsSubresource(t *testing.T) {
	checker := fakeSubresourceChecker{allowedReferer: "https://school.example/"}
	newRequest := func(dest string, referer string) *http.Request {
		request := httptest.NewRequest(http.MethodGet, "https://cdn.example/app.js", nil)
		if dest != "" {
			request.Header.Set("Sec-Fetch-Dest", dest)
		}
		if referer != "" {
			request.Header.Set("Referer", referer)
		}
		return request
	}
	cases := []struct {
		name     string
		request  *http.Request
		expected bool
	}{
		{"script from allowed page", newRequest("script", "https://school.example/"), true},
		{"image from allowed page", newRequest("image", "https://school.example/"), true},
		{"top-level navigation", newRequest("document", "https://school.example/"), false},
		{"iframe", newRequest("iframe", "https://school.example/"), false},
		{"no Sec-Fetch-Dest", newRequest("", "https://school.example/"), false},
		{"no referer", newRequest("script", ""), false},
		{"referer not allowed", newRequest("script", "https://unknown.example/"), false},
		{"nil request", nil, false},
	}
	for _, testCase := range cases {
		if got := allowedAsSubresource(checker, testCase.request); got != testCase.expected {
			t.Errorf("%s: expected %v, got %v", testCase.name, testCase.expected, got)
		}
	}
}
