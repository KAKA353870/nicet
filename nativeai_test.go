package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	proxy "nicetos/go"
)

func TestSummarizePageCollectsUsefulText(t *testing.T) {
	page := []byte(`<html><head><title> Fraction  practice </title>
<meta name="description" content="Learn fractions">
<script>var hidden = "do not include";</script></head>
<body><h1>Math</h1><p>First paragraph.</p><img alt="pie chart"><p>Second</p></body></html>`)
	summary, ok := summarizePage(page)
	if !ok {
		t.Fatal("expected a summary")
	}
	if summary.Title != "Fraction practice" {
		t.Errorf("title = %q", summary.Title)
	}
	for _, expected := range []string{"Learn fractions", "Math", "First paragraph.", "Second", "pie chart"} {
		if !strings.Contains(summary.Content, expected) {
			t.Errorf("content %q is missing %q", summary.Content, expected)
		}
	}
	if strings.Contains(summary.Content, "do not include") {
		t.Error("script contents must not be sent to the model")
	}
}

func TestSummarizePageFallsBackToVisibleText(t *testing.T) {
	summary, ok := summarizePage([]byte(`<html><body><div id="app"><span>Video player</span><span>Watch now</span></div></body></html>`))
	if !ok || !strings.Contains(summary.Content, "Video player") {
		t.Fatalf("expected visible text fallback, got ok=%v %#v", ok, summary)
	}
}

func fakeOllama(t *testing.T, rejectFastOptions bool, reply string) (*httptest.Server, *atomic.Int32, *atomic.Value) {
	t.Helper()
	var calls atomic.Int32
	var lastPayload atomic.Value
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		calls.Add(1)
		var payload map[string]any
		if err := json.NewDecoder(request.Body).Decode(&payload); err != nil {
			http.Error(writer, err.Error(), http.StatusBadRequest)
			return
		}
		lastPayload.Store(payload)
		if _, hasThink := payload["think"]; hasThink && rejectFastOptions {
			http.Error(writer, `{"error":"think not supported"}`, http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(writer).Encode(map[string]any{"message": map[string]string{"content": reply}})
	}))
	t.Cleanup(server.Close)
	return server, &calls, &lastPayload
}

func TestNativeCheckSendsFastOptions(t *testing.T) {
	server, calls, lastPayload := fakeOllama(t, false, `{"decision":"block","category":"成人","confidence":0.97,"reason":"成人內容"}`)
	details, err := nativeCheckURLWithContent(server.URL, "https://example.com/", []byte("<title>x</title><p>y</p>"))
	if err != nil {
		t.Fatalf("native check: %v", err)
	}
	if details.Decision != "BLOCK" || details.Category != "成人" || details.Confidence != 0.97 {
		t.Fatalf("unexpected details %#v", details)
	}
	payload := lastPayload.Load().(map[string]any)
	if payload["think"] != false || payload["format"] == nil || payload["keep_alive"] != float64(-1) {
		t.Fatalf("fast options missing: %#v", payload)
	}
	if options := payload["options"].(map[string]any); options["num_predict"] != float64(aiMaxOutputTokens) {
		t.Fatalf("num_predict missing: %#v", options)
	}
	if calls.Load() != 1 {
		t.Fatalf("expected one Ollama call, got %d", calls.Load())
	}
}

func TestNativeCheckRetriesWithoutFastOptions(t *testing.T) {
	server, calls, lastPayload := fakeOllama(t, true, "```json\n{\"decision\":\"ALLOW\",\"category\":\"教育\",\"confidence\":\"0.8\",\"reason\":\"ok\"}\n```")
	details, err := nativeCheckURLWithContent(server.URL, "https://example.com/", nil)
	if err != nil || details.Decision != "ALLOW" || details.Confidence != 0.8 {
		t.Fatalf("expected fallback ALLOW, got %#v err=%v", details, err)
	}
	if calls.Load() != 2 {
		t.Fatalf("expected a retry, got %d calls", calls.Load())
	}
	if _, hasThink := lastPayload.Load().(map[string]any)["think"]; hasThink {
		t.Fatal("retry must drop the think option")
	}
}

func TestNativeCheckUnknownDecisionFailsClosed(t *testing.T) {
	server, _, _ := fakeOllama(t, false, `{"decision":"MAYBE"}`)
	if _, err := nativeCheckURLWithContent(server.URL, "https://example.com/", nil); !errors.Is(err, proxy.ErrUnknownDecision) {
		t.Fatalf("expected unknown decision error, got %v", err)
	}
	if _, err := nativeCheckURLWithContent("http://example.com:1", "https://example.com/", nil); !errors.Is(err, proxy.ErrUnknownDecision) {
		t.Fatalf("expected non-local Ollama URLs to be refused, got %v", err)
	}
}

func TestCheckerUsesNativeAIWhenEnabled(t *testing.T) {
	server, calls, _ := fakeOllama(t, false, `{"decision":"ALLOW","category":"教育","confidence":0.9,"reason":"ok"}`)
	checker := newSiteChecker(t.TempDir()) // 沒有 main.py：若誤用 Python 路徑會失敗並封鎖
	checker.ollamaAPI = server.URL
	checker.nativeAI = true
	allowed, _, err := checker.CheckWithContent("https://school.example/", "text/html", []byte("<p>safe</p>"))
	if err != nil || !allowed {
		t.Fatalf("expected native AI to allow, got allowed=%v err=%v", allowed, err)
	}
	if calls.Load() != 1 {
		t.Fatalf("expected one Ollama call, got %d", calls.Load())
	}
}
