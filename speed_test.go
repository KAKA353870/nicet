package main

import (
	"os"
	"path/filepath"
	"testing"
)

func writeDecisionScript(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	script := `def check_url_with_details(url, page_html=None):
    decision = "ALLOW" if page_html and b"safe" in page_html else "BLOCK"
    return {"decision": decision, "category": "test", "confidence": 1.0, "reason": "test", "source": "test"}`
	if err := os.WriteFile(filepath.Join(root, "main.py"), []byte(script+"\n"), 0644); err != nil {
		t.Fatalf("write test script: %v", err)
	}
	return root
}

func TestSameURLReusesPageDecisionEvenWhenContentChanges(t *testing.T) {
	checker := newSiteChecker(writeDecisionScript(t))
	allowed, _, err := checker.CheckWithContent("https://example.com/feed", "text/html", []byte("<p>safe 1</p>"))
	if err != nil || !allowed {
		t.Fatalf("expected first load to be allowed, got allowed=%v err=%v", allowed, err)
	}
	// 動態網頁重新載入時內容不同；應直接用快取，不再呼叫 Gemma4（腳本對這個內容會回 BLOCK）。
	allowed, _, err = checker.CheckWithContent("https://example.com/feed", "text/html", []byte("<p>changed</p>"))
	if err != nil || !allowed {
		t.Fatalf("expected cached decision for the same URL, got allowed=%v err=%v", allowed, err)
	}
}

func TestSubresourcesFollowAllowedPage(t *testing.T) {
	checker := newSiteChecker(writeDecisionScript(t))
	if checker.AllowsSubresourceFrom("https://example.com/") {
		t.Fatal("expected no subresource allowance before the page was checked")
	}
	if allowed, _, _ := checker.CheckWithContent("https://example.com/article", "text/html", []byte("<p>safe</p>")); !allowed {
		t.Fatal("expected the page to be allowed")
	}
	if !checker.AllowsSubresourceFrom("https://example.com/") {
		t.Fatal("expected resources loaded by an allowed page to be allowed")
	}
	if checker.AllowsSubresourceFrom("https://other.example/") {
		t.Fatal("expected unrelated referers to stay unchecked")
	}

	if allowed, _, _ := checker.CheckWithContent("https://example.com/bad", "text/html", []byte("<p>bad</p>")); allowed {
		t.Fatal("expected the second page to be blocked")
	}
	if checker.AllowsSubresourceFrom("https://example.com/") {
		t.Fatal("expected a blocked page to withdraw the domain's subresource allowance")
	}
}

func TestBlockedVideoDoesNotWithdrawSiteAllowance(t *testing.T) {
	checker := newSiteChecker(writeDecisionScript(t))
	if allowed, _, _ := checker.CheckWithContent("https://www.youtube.com/", "text/html", []byte("<p>safe</p>")); !allowed {
		t.Fatal("expected the YouTube home page to be allowed")
	}
	if allowed, _, _ := checker.CheckVideo("https://www.youtube.com/watch?v=gta6", []byte("<p>violent</p>")); allowed {
		t.Fatal("expected the video to be blocked")
	}
	if !checker.AllowsSubresourceFrom("https://www.youtube.com/") {
		t.Fatal("a blocked video must not break the rest of the site")
	}
	// 同一部影片再次播放直接用快取（腳本對這個內容會回 ALLOW，若重新判斷就會放行）。
	if allowed, _, _ := checker.CheckVideo("https://www.youtube.com/watch?v=gta6", []byte("<p>safe now</p>")); allowed {
		t.Fatal("expected the cached BLOCK for the same video")
	}
}
