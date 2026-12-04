package proxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// YouTube 是單頁應用程式：在站內點下一部影片時不會重新載入網頁，只會在背景呼叫播放 API。
// 若只檢查第一次打開的網頁，之後換看任何影片都不會再判斷。這裡做兩件事：
//  1. 對 YouTube 送出 YouTube-Restrict: Strict 標頭，強制開啟官方「嚴格篩選模式」；
//     Google 搜尋則加上 safe=active，強制開啟安全搜尋。
//  2. 攔截播放 API（/youtubei/v1/player）的回應，讀出影片標題、說明與關鍵字，逐部影片判斷。

// YouTube 官方支援以此標頭在網路層強制嚴格篩選模式的網域。
var youtubeRestrictHosts = map[string]bool{
	"www.youtube.com":          true,
	"m.youtube.com":            true,
	"youtube.com":              true,
	"music.youtube.com":        true,
	"youtubei.googleapis.com":  true,
	"youtube.googleapis.com":   true,
	"www.youtube-nocookie.com": true,
}

const maxYouTubePlayerBytes = 8 << 20

// videoChecker 判斷單一影片；與一般網頁不同，影片被擋不會影響同網站其他資源的放行判斷。
type videoChecker interface {
	CheckVideo(target string, page []byte) (bool, string, error)
}

// applySafetyHeaders 在請求送出前加上強制安全模式的設定。
func applySafetyHeaders(request *http.Request, host string) {
	host = strings.ToLower(strings.TrimSuffix(certificateHost(host), "."))
	if youtubeRestrictHosts[host] {
		request.Header.Set("YouTube-Restrict", "Strict")
	}
	if isGoogleSearch(host, request.URL) {
		query := request.URL.Query()
		query.Set("safe", "active")
		request.URL.RawQuery = query.Encode()
	}
}

func isGoogleSearch(host string, target *url.URL) bool {
	if target == nil || (target.Path != "/search" && target.Path != "/complete/search") {
		return false
	}
	host = strings.TrimPrefix(host, "www.")
	return strings.HasPrefix(host, "google.")
}

func isYouTubePlayerAPI(target string) bool {
	parsed, err := url.Parse(target)
	if err != nil {
		return false
	}
	host := strings.ToLower(parsed.Hostname())
	if !youtubeRestrictHosts[host] {
		return false
	}
	// 一般影片用 player；Shorts 用 reel_item_watch（影片資料放在 playerResponse 裡）。
	return strings.HasSuffix(parsed.Path, "/youtubei/v1/player") || strings.HasSuffix(parsed.Path, "/youtubei/v1/reel/reel_item_watch")
}

type youtubePlayerResponse struct {
	VideoDetails struct {
		VideoID          string   `json:"videoId"`
		Title            string   `json:"title"`
		ShortDescription string   `json:"shortDescription"`
		Keywords         []string `json:"keywords"`
		Author           string   `json:"author"`
	} `json:"videoDetails"`
	Microformat struct {
		Renderer struct {
			IsFamilySafe *bool  `json:"isFamilySafe"`
			Category     string `json:"category"`
		} `json:"playerMicroformatRenderer"`
	} `json:"microformat"`
	PlayerResponse *youtubePlayerResponse `json:"playerResponse"`
}

// youtubeVideoDecision 檢查 YouTube 播放 API 的回應。handled 為 false 表示不是可辨識的影片資料，交回一般流程。
func youtubeVideoDecision(checker URLChecker, target string, response *http.Response) (handled bool, allowed bool, reason string, err error) {
	if !isYouTubePlayerAPI(target) {
		return false, false, "", nil
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxYouTubePlayerBytes+1))
	if err != nil {
		return true, false, "", fmt.Errorf("read YouTube player response: %w", err)
	}
	if len(body) > maxYouTubePlayerBytes {
		response.Body = io.NopCloser(io.MultiReader(bytes.NewReader(body), response.Body))
	} else {
		response.Body = io.NopCloser(bytes.NewReader(body))
		response.ContentLength = int64(len(body))
	}
	var player youtubePlayerResponse
	if json.Unmarshal(body, &player) != nil {
		return false, false, "", nil
	}
	if player.VideoDetails.VideoID == "" && player.PlayerResponse != nil {
		player = *player.PlayerResponse
	}
	if player.VideoDetails.VideoID == "" {
		return false, false, "", nil
	}
	details := player.VideoDetails
	if safe := player.Microformat.Renderer.IsFamilySafe; safe != nil && !*safe {
		return true, false, fmt.Sprintf("分類：YouTube 標示為不適合闔家觀看\n判斷依據：影片「%s」未通過 YouTube 的闔家觀看標記。", details.Title), nil
	}
	videoTarget := "https://www.youtube.com/watch?v=" + url.QueryEscape(details.VideoID)
	description := details.ShortDescription
	if runes := []rune(description); len(runes) > 400 {
		description = string(runes[:400])
	}
	page := fmt.Sprintf(
		"<html><head><title>%s</title><meta name=\"description\" content=\"%s\"><meta name=\"keywords\" content=\"%s\"></head>"+
			"<body><p>頻道：%s</p><p>YouTube 分類：%s</p><p>%s</p></body></html>",
		html.EscapeString(details.Title),
		html.EscapeString(description),
		html.EscapeString(strings.Join(details.Keywords, ", ")),
		html.EscapeString(details.Author),
		html.EscapeString(player.Microformat.Renderer.Category),
		html.EscapeString(description),
	)
	if video, ok := checker.(videoChecker); ok {
		allowed, reason, err = video.CheckVideo(videoTarget, []byte(page))
	} else if detailed, ok := checker.(pageContentChecker); ok {
		allowed, reason, err = detailed.CheckWithContent(videoTarget, "text/html", []byte(page))
	} else {
		allowed, reason, err = checkWithReason(checker, videoTarget)
	}
	if err != nil {
		return true, false, "", fmt.Errorf("check YouTube video: %w", err)
	}
	return true, allowed, reason, nil
}
