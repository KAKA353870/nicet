package proxy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type recordingVideoChecker struct {
	allowAll     bool
	videoTargets []string
	videoPages   []string
	allowReferer string
}

func (checker *recordingVideoChecker) Check(string) (bool, error) { return checker.allowAll, nil }
func (checker *recordingVideoChecker) BlockedPagePath() string    { return "" }
func (checker *recordingVideoChecker) CheckWithContent(string, string, []byte) (bool, string, error) {
	return true, "", nil
}
func (checker *recordingVideoChecker) AllowsSubresourceFrom(referer string) bool {
	return referer == checker.allowReferer
}
func (checker *recordingVideoChecker) CheckVideo(target string, page []byte) (bool, string, error) {
	checker.videoTargets = append(checker.videoTargets, target)
	checker.videoPages = append(checker.videoPages, string(page))
	if strings.Contains(string(page), "GTA") {
		return false, "暴力遊戲", nil
	}
	return true, "", nil
}

func playerResponse(t *testing.T, target string, body string, fetchFromPage bool) *http.Response {
	t.Helper()
	request := httptest.NewRequest(http.MethodPost, target, nil)
	if fetchFromPage {
		request.Header.Set("Sec-Fetch-Dest", "empty")
		request.Header.Set("Referer", "https://www.youtube.com/")
	}
	return &http.Response{
		StatusCode:    http.StatusOK,
		Header:        http.Header{"Content-Type": []string{"application/json"}},
		Body:          io.NopCloser(strings.NewReader(body)),
		ContentLength: int64(len(body)),
		Request:       request,
	}
}

func TestYouTubePlayerIsCheckedEvenFromAnAllowedPage(t *testing.T) {
	checker := &recordingVideoChecker{allowReferer: "https://www.youtube.com/"}
	body := `{"videoDetails":{"videoId":"abc123","title":"GTA 6 Trailer","shortDescription":"gameplay","keywords":["gta","game"],"author":"Rockstar"},` +
		`"microformat":{"playerMicroformatRenderer":{"isFamilySafe":true,"category":"Gaming"}}}`
	response := playerResponse(t, "https://www.youtube.com/youtubei/v1/player?prettyPrint=false", body, true)

	allowed, reason, err := inspectResponse(checker, "https://www.youtube.com/youtubei/v1/player?prettyPrint=false", response)
	if err != nil {
		t.Fatalf("inspect: %v", err)
	}
	if allowed || reason != "暴力遊戲" {
		t.Fatalf("expected the video to be blocked, got allowed=%v reason=%q", allowed, reason)
	}
	if len(checker.videoTargets) != 1 || checker.videoTargets[0] != "https://www.youtube.com/watch?v=abc123" {
		t.Fatalf("expected one check keyed by the video URL, got %#v", checker.videoTargets)
	}
	for _, expected := range []string{"GTA 6 Trailer", "gameplay", "gta, game", "Rockstar", "Gaming"} {
		if !strings.Contains(checker.videoPages[0], expected) {
			t.Errorf("video page %q is missing %q", checker.videoPages[0], expected)
		}
	}
	forwarded, _ := io.ReadAll(response.Body)
	if string(forwarded) != body {
		t.Fatal("the player response must still be forwardable after inspection")
	}
}

func TestYouTubeFamilyUnsafeVideoIsBlockedWithoutAI(t *testing.T) {
	checker := &recordingVideoChecker{}
	body := `{"playerResponse":{"videoDetails":{"videoId":"short1","title":"clip"},"microformat":{"playerMicroformatRenderer":{"isFamilySafe":false}}}}`
	response := playerResponse(t, "https://www.youtube.com/youtubei/v1/reel/reel_item_watch", body, false)
	handled, allowed, _, err := youtubeVideoDecision(checker, "https://www.youtube.com/youtubei/v1/reel/reel_item_watch", response)
	if err != nil || !handled || allowed {
		t.Fatalf("expected Shorts video to be blocked, got handled=%v allowed=%v err=%v", handled, allowed, err)
	}
	if len(checker.videoTargets) != 0 {
		t.Fatal("expected YouTube's own family-safe flag to decide without calling the AI")
	}
}

func TestNonPlayerResponsesAreNotTreatedAsVideos(t *testing.T) {
	checker := &recordingVideoChecker{}
	response := playerResponse(t, "https://www.youtube.com/youtubei/v1/browse", `{"contents":{}}`, false)
	if handled, _, _, _ := youtubeVideoDecision(checker, "https://www.youtube.com/youtubei/v1/browse", response); handled {
		t.Fatal("expected browse responses to use the normal flow")
	}
}

func TestApplySafetyHeaders(t *testing.T) {
	youtube := httptest.NewRequest(http.MethodGet, "https://www.youtube.com/watch?v=x", nil)
	applySafetyHeaders(youtube, "www.youtube.com:443")
	if youtube.Header.Get("YouTube-Restrict") != "Strict" {
		t.Fatal("expected YouTube Restricted Mode to be forced")
	}
	search := httptest.NewRequest(http.MethodGet, "https://www.google.com/search?q=test&safe=off", nil)
	applySafetyHeaders(search, "www.google.com")
	if search.URL.Query().Get("safe") != "active" || search.URL.Query().Get("q") != "test" {
		t.Fatalf("expected SafeSearch to be forced, got %s", search.URL.RawQuery)
	}
	other := httptest.NewRequest(http.MethodGet, "https://example.com/search?q=x", nil)
	applySafetyHeaders(other, "example.com")
	if other.Header.Get("YouTube-Restrict") != "" || other.URL.Query().Get("safe") != "" {
		t.Fatal("expected other sites to be left unchanged")
	}
}
