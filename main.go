package main

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	proxy "nicetos/go"
)

var (
	listenAddress = flag.String("listen", "127.0.0.1:8080", "proxy listen address")
)

const hashCapacity = 142867
const pythonDecisionTimeout = 6 * time.Minute

var listURLs = map[string]string{
	"blacklist": "https://raw.githubusercontent.com/KAKA353870/nicet/main/data/blacklist.json",
	"whitelist": "https://raw.githubusercontent.com/KAKA353870/nicet/main/data/whitelist.json",
}

type domainLists struct {
	blacklist map[string][]string
	whitelist map[string][]string
}

type decisionDetails struct {
	Decision   string  `json:"decision"`
	Category   string  `json:"category"`
	Confidence float64 `json:"confidence"`
	Reason     string  `json:"reason"`
	Source     string  `json:"source"`
}

var ErrUnknownDecision = errors.New("unknown URL decision")

type siteChecker struct {
	root      string
	urls      map[string]string
	ollamaAPI string
	client    *http.Client
	lists     atomic.Pointer[domainLists]
	updateMu  sync.Mutex

	// Gemma4 判斷結果的快取：瀏覽器開一個網頁會對同一個網域開很多條連線，
	// 沒有快取的話每條連線都會重新呼叫一次 Python 和 Gemma4。
	aiMu       sync.Mutex
	aiCache    map[string]aiDecision
	aiInflight map[string]*aiCall

	// 最近有網頁內容被 Gemma4 放行的網域與到期時間；這些網頁載入的圖片、CSS、JS 不再逐一判斷。
	allowedPages map[string]time.Time

	// nativeAI 為 true 時由 Go 直接呼叫 Ollama；false 時沿用 main.py（測試與沒有本機 Ollama 時）。
	nativeAI bool
}

type aiDecision struct {
	allowed bool
	reason  string
	expires time.Time
}

// aiCall 讓同一個網域同時進來的多個檢查只呼叫一次 Gemma4，其他的等結果。
type aiCall struct {
	done    chan struct{}
	allowed bool
	reason  string
}

// 同時最多執行幾個 Python／Gemma4 判斷；本機模型一次也只能有效處理少量請求。
const maxConcurrentAIChecks = 2

var aiCheckSlots = make(chan struct{}, maxConcurrentAIChecks)

const (
	aiDecisionTTL = 10 * time.Minute // Gemma4 有明確結果時保留 10 分鐘
	aiFailureTTL  = 30 * time.Second // 判斷失敗只保留 30 秒，Ollama 恢復後很快會重試
)

func (checker *siteChecker) BlockedPagePath() string {
	return filepath.Join(checker.root, "assets", "index.html")
}

func newSiteChecker(root string) *siteChecker {
	checker := &siteChecker{
		root:   root,
		urls:   listURLs,
		client: &http.Client{Timeout: 10 * time.Second},

		aiCache:    map[string]aiDecision{},
		aiInflight: map[string]*aiCall{},
	}
	checker.lists.Store(&domainLists{blacklist: map[string][]string{}, whitelist: map[string][]string{}})
	return checker
}

func choosePythonInvocation(pythonCmd string, target string) (string, []string) {
	if pythonCmd == "" {
		pythonCmd = "python"
	}
	scriptCode := fmt.Sprintf("import sys; sys.path.insert(0, %q); import main; print(main.check_url(sys.argv[1]))", ".")
	if strings.EqualFold(pythonCmd, "py") {
		return pythonCmd, []string{"-3", "-c", scriptCode, target}
	}
	return pythonCmd, []string{"-c", scriptCode, target}
}

func choosePythonScriptInvocation(pythonCmd string, scriptPath string, target string) (string, []string) {
	if pythonCmd == "" {
		pythonCmd = "python"
	}
	if strings.EqualFold(pythonCmd, "py") {
		return pythonCmd, []string{"-3", scriptPath, target}
	}
	return pythonCmd, []string{scriptPath, target}
}

func replaceEnvironment(environment []string, names ...string) []string {
	result := make([]string, 0, len(environment))
	for _, entry := range environment {
		name, _, found := strings.Cut(entry, "=")
		if !found {
			result = append(result, entry)
			continue
		}
		replaced := false
		for _, target := range names {
			if strings.EqualFold(name, target) {
				replaced = true
				break
			}
		}
		if !replaced {
			result = append(result, entry)
		}
	}
	return result
}

func pythonExecutable(root string) (string, []string) {
	bundled := filepath.Join(root, "python_runtime", "python.exe")
	if info, err := os.Stat(bundled); err == nil && !info.IsDir() {
		return bundled, nil
	}
	for _, candidate := range []string{"py", "python", "python3"} {
		if command, err := exec.LookPath(candidate); err == nil {
			if strings.EqualFold(candidate, "py") {
				return command, []string{"-3"}
			}
			return command, nil
		}
	}
	return "", nil
}

func pythonCheckURL(root string, target string, ollamaAPI string) (bool, error) {
	scriptPath := filepath.Join(root, "main.py")
	if _, err := os.Stat(scriptPath); err != nil {
		return false, nil
	}

	python, prefixArgs := pythonExecutable(root)
	if python == "" {
		return false, errors.New("python interpreter not found")
	}
	args := append(prefixArgs, scriptPath, target)
	ctx, cancel := context.WithTimeout(context.Background(), pythonDecisionTimeout)
	defer cancel()
	execCmd := exec.CommandContext(ctx, python, args...)
	execCmd.Env = append(replaceEnvironment(os.Environ(), "PYTHONPATH", "NICETOS_OLLAMA_API"),
		"PYTHONPATH="+root, "NICETOS_OLLAMA_API="+ollamaAPI)
	output, err := execCmd.Output()
	if err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			return false, proxy.ErrUnknownDecision
		}
		// Python 執行失敗時不能放行，依安全規則視為封鎖。
		return false, err
	}
	result := strings.TrimSpace(string(output))
	switch result {
	case "True":
		return true, nil
	case "False":
		return false, nil
	case "0":
		return false, proxy.ErrUnknownDecision
	default:
		return false, proxy.ErrUnknownDecision
	}
}

func pythonCheckURLWithDetails(root string, target string, ollamaAPI string) (decisionDetails, error) {
	return pythonCheckURLWithContent(root, target, ollamaAPI, nil)
}

func pythonCheckURLWithContent(root string, target string, ollamaAPI string, pageHTML []byte) (decisionDetails, error) {
	scriptPath := filepath.Join(root, "main.py")
	if _, err := os.Stat(scriptPath); err != nil {
		return decisionDetails{}, err
	}
	python, prefixArgs := pythonExecutable(root)
	if python == "" {
		return decisionDetails{}, errors.New("python interpreter not found")
	}
	script := "import json,sys; sys.path.insert(0,sys.argv[1]); import main; page_html=sys.stdin.buffer.read(); result=main.check_url_with_details(sys.argv[2], page_html) if page_html else main.check_url_with_details(sys.argv[2]); print(json.dumps(result, ensure_ascii=False))"
	args := append(prefixArgs, "-c", script, root, target)
	ctx, cancel := context.WithTimeout(context.Background(), pythonDecisionTimeout)
	defer cancel()
	command := exec.CommandContext(ctx, python, args...)
	if len(pageHTML) > 0 {
		command.Stdin = bytes.NewReader(pageHTML)
	}
	command.Env = append(replaceEnvironment(os.Environ(), "PYTHONPATH", "NICETOS_OLLAMA_API", "PYTHONIOENCODING"),
		"PYTHONPATH="+root, "NICETOS_OLLAMA_API="+ollamaAPI, "PYTHONIOENCODING=utf-8")
	var stderr bytes.Buffer
	command.Stderr = &stderr
	output, err := command.Output()
	if diagnostic := strings.TrimSpace(stderr.String()); diagnostic != "" {
		log.Printf("[AI] Python: %s", diagnostic)
	}
	if err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			return decisionDetails{}, fmt.Errorf("%w: Python/Gemma4 判斷逾時（%s）", proxy.ErrUnknownDecision, pythonDecisionTimeout)
		}
		return decisionDetails{}, err
	}
	var details decisionDetails
	if err := json.Unmarshal(output, &details); err != nil {
		return decisionDetails{}, fmt.Errorf("decode Python decision: %w", err)
	}
	if details.Decision != "ALLOW" && details.Decision != "BLOCK" {
		return details, fmt.Errorf("%w：Python 回傳 decision=%q", proxy.ErrUnknownDecision, details.Decision)
	}
	return details, nil
}

func pythonScriptArgs(prefixArgs []string, scriptPath string) []string {
	args := append([]string(nil), prefixArgs...)
	return append(args, scriptPath)
}

func runPythonListUpdater(root string) error {
	scriptPath := filepath.Join(root, "python", "get.py")
	if _, err := os.Stat(scriptPath); err != nil {
		return fmt.Errorf("python getter script not found: %w", err)
	}
	python, prefixArgs := pythonExecutable(root)
	if python == "" {
		return errors.New("python interpreter not found")
	}
	execCmd := exec.CommandContext(context.Background(), python, pythonScriptArgs(prefixArgs, scriptPath)...)
	execCmd.Env = append(replaceEnvironment(os.Environ(), "NICETOS_DATA_DIR", "NICETOS_UPSTREAM_PROXY"),
		"NICETOS_DATA_DIR="+filepath.Join(root, "data"),
		"NICETOS_UPSTREAM_PROXY="+proxy.UpstreamProxyURL())
	execCmd.Dir = root
	output, err := execCmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("python script failed: %v: %s", err, strings.TrimSpace(string(output)))
	}
	if output != nil && len(strings.TrimSpace(string(output))) > 0 {
		log.Printf("[LISTS] python/get.py output: %s", strings.TrimSpace(string(output)))
	}
	return nil
}

func (checker *siteChecker) Check(target string) (bool, error) {
	allowed, _, err := checker.CheckWithReason(target)
	return allowed, err
}

func (checker *siteChecker) CheckWithReason(target string) (bool, string, error) {
	return checker.checkWithContent(target, nil)
}

func (checker *siteChecker) CheckWithContent(target string, contentType string, pageContent []byte) (bool, string, error) {
	if !strings.Contains(strings.ToLower(contentType), "text/html") &&
		!strings.Contains(strings.ToLower(contentType), "application/xhtml+xml") {
		pageContent = nil
	}
	return checker.checkWithContent(target, pageContent)
}

func (checker *siteChecker) CheckKnown(target string) (bool, bool, string) {
	domain := extractDomain(target)
	if domain == "" {
		log.Printf("[CHECK] could not determine the requested domain; blocking")
		return true, false, "NicetOS 無法解析此網址，依安全規則封鎖。"
	}
	lists := checker.lists.Load()
	if lists == nil {
		log.Printf("[CHECK] domain lists are unavailable for %s; blocking", domain)
		return true, false, "安全名單尚未載入，依安全規則封鎖。"
	}
	// 黑名單也套用到子網域（擋 threads.com 也要擋 m.threads.com）；白名單只放行完全相同的網域。
	for _, candidate := range domainCandidates(domain) {
		for _, blocked := range lists.blacklist[domainHashKey(candidate)] {
			if blocked == candidate {
				log.Printf("[網址判斷] %s 命中本機黑名單（%s）；未呼叫 Gemma4", domain, candidate)
				return true, false, fmt.Sprintf("分類：黑名單\n判斷依據：%s 命中 NicetOS 黑名單。", domain)
			}
		}
	}
	key := domainHashKey(domain)
	for _, allowed := range lists.whitelist[key] {
		if allowed == domain {
			log.Printf("[網址判斷] %s 命中本機白名單；未呼叫 Gemma4", domain)
			return true, true, ""
		}
	}
	return false, false, ""
}

func (checker *siteChecker) checkWithContent(target string, pageContent []byte) (bool, string, error) {
	if known, allowed, reason := checker.CheckKnown(target); known {
		return allowed, reason, nil
	}
	domain := extractDomain(target)
	if domain == "" {
		return false, "NicetOS 無法解析此網址，依安全規則封鎖。", nil
	}
	allowed, reason := checker.aiCheck(domain, target, pageContent, true)
	return allowed, reason, nil
}

// CheckVideo 判斷單一影片（例如 YouTube 站內切換的影片）。
// 結果依影片網址快取；影片被擋不會影響同網站圖片、腳本等資源的放行判斷。
func (checker *siteChecker) CheckVideo(target string, page []byte) (bool, string, error) {
	if known, allowed, reason := checker.CheckKnown(target); known && !allowed {
		return false, reason, nil
	}
	domain := extractDomain(target)
	if domain == "" {
		return false, "NicetOS 無法解析此網址，依安全規則封鎖。", nil
	}
	allowed, reason := checker.aiCheck(domain, target, page, false)
	return allowed, reason, nil
}

// aiCheck 呼叫 Gemma4 並快取結果；trackPage 為 true 時，網頁的判斷也決定它載入的資源是否沿用放行。
func (checker *siteChecker) aiCheck(domain string, target string, pageContent []byte, trackPage bool) (bool, string) {
	cacheKey := domain
	if len(pageContent) > 0 {
		// 依完整網址（含查詢參數）快取，不再把頁面內容算進去：
		// 動態網頁每次載入內容都不同，若用內容雜湊當鍵幾乎不會命中，每次都得重新等 Gemma4。
		cacheKey = "page:" + target
	}
	checker.aiMu.Lock()
	if checker.aiCache == nil {
		checker.aiCache = map[string]aiDecision{}
		checker.aiInflight = map[string]*aiCall{}
	}
	if cached, ok := checker.aiCache[cacheKey]; ok && time.Now().Before(cached.expires) {
		checker.aiMu.Unlock()
		return cached.allowed, cached.reason
	}
	if call, ok := checker.aiInflight[cacheKey]; ok {
		checker.aiMu.Unlock()
		<-call.done
		return call.allowed, call.reason
	}
	call := &aiCall{done: make(chan struct{})}
	checker.aiInflight[cacheKey] = call
	checker.aiMu.Unlock()

	allowed, reason, definite := checker.askGemma(domain, target, pageContent)
	ttl := aiFailureTTL
	if definite {
		ttl = aiDecisionTTL
	}

	checker.aiMu.Lock()
	// 順手清掉過期的快取，避免一直長大。
	now := time.Now()
	for key, value := range checker.aiCache {
		if now.After(value.expires) {
			delete(checker.aiCache, key)
		}
	}
	checker.aiCache[cacheKey] = aiDecision{allowed: allowed, reason: reason, expires: now.Add(ttl)}
	delete(checker.aiInflight, cacheKey)
	if checker.allowedPages == nil {
		checker.allowedPages = map[string]time.Time{}
	}
	for key, expires := range checker.allowedPages {
		if now.After(expires) {
			delete(checker.allowedPages, key)
		}
	}
	if !trackPage || len(pageContent) == 0 {
		// 影片判斷與只看網址的判斷不影響資源放行。
	} else if allowed && definite {
		checker.allowedPages[domain] = now.Add(aiDecisionTTL)
	} else if !allowed {
		// 同網域有網頁被擋時，不再讓它的資源沿用先前的放行判斷。
		delete(checker.allowedPages, domain)
	}
	checker.aiMu.Unlock()

	call.allowed, call.reason = allowed, reason
	close(call.done)
	return allowed, reason
}

// AllowsSubresourceFrom 回報 referer 指向的網頁是否已被放行（白名單，或最近 Gemma4 依網頁內容放行）。
func (checker *siteChecker) AllowsSubresourceFrom(referer string) bool {
	if known, allowed, _ := checker.CheckKnown(referer); known {
		return allowed
	}
	domain := extractDomain(referer)
	if domain == "" {
		return false
	}
	checker.aiMu.Lock()
	defer checker.aiMu.Unlock()
	expires, ok := checker.allowedPages[domain]
	return ok && time.Now().Before(expires)
}

func (checker *siteChecker) askGemma(domain string, target string, pageContent []byte) (allowed bool, reason string, definite bool) {
	log.Printf("[網址判斷] %s 未命中本機名單；正在呼叫 Gemma4", domain)
	// 限制同時執行的 Python／Gemma4 判斷數量，避免開很多分頁時一次啟動大量 Python 行程拖垮電腦。
	aiCheckSlots <- struct{}{}
	defer func() { <-aiCheckSlots }()
	var (
		details decisionDetails
		err     error
	)
	if checker.nativeAI {
		details, err = nativeCheckURLWithContent(checker.ollamaAPI, target, pageContent)
	} else {
		details, err = pythonCheckURLWithContent(checker.root, target, checker.ollamaAPI, pageContent)
	}
	if err != nil {
		if errors.Is(err, proxy.ErrUnknownDecision) {
			reason = strings.TrimSpace(details.Reason)
			if reason == "" {
				reason = err.Error()
			}
			log.Printf("[網址判斷] %s 未取得 Gemma4 明確結果；原因=%q；依安全規則封鎖", domain, reason)
			return false, "Gemma4 無法提供明確判斷。原因：" + reason + " 依安全規則封鎖非白名單網址。", false
		}
		log.Printf("[網址判斷] %s 呼叫 Gemma4 失敗：%v；依安全規則封鎖", domain, err)
		return false, fmt.Sprintf("Gemma4 判斷失敗（%v），依安全規則封鎖非白名單網址。", err), false
	}
	log.Printf("[Gemma4 判斷結果] 網域=%s 決策=%s 分類=%q 信心度=%.0f%% 理由=%q",
		domain,
		details.Decision,
		strings.ReplaceAll(details.Category, "\n", " "),
		details.Confidence*100,
		strings.ReplaceAll(details.Reason, "\n", " "),
	)
	reason = fmt.Sprintf("判斷來源：%s\n分類：%s\n信心度：%.0f%%\n判斷原因：%s",
		details.Source, details.Category, details.Confidence*100, details.Reason)
	if details.Decision == "BLOCK" {
		return false, reason, true
	}
	return true, reason, true
}

func extractDomain(target string) string {
	return normalizeDomain(target)
}

func domainHashKey(domain string) string {
	digest := md5.Sum([]byte(domain))
	value := new(big.Int).SetBytes(digest[:])
	return new(big.Int).Mod(value, big.NewInt(hashCapacity)).String()
}

func (checker *siteChecker) loadListsFromDisk() error {
	blacklist, err := loadHashMap(filepath.Join(checker.root, "data", "blacklist.json"))
	if err != nil {
		return fmt.Errorf("load blacklist: %w", err)
	}
	whitelist, err := loadHashMap(filepath.Join(checker.root, "data", "whitelist.json"))
	if err != nil {
		return fmt.Errorf("load whitelist: %w", err)
	}
	checker.lists.Store(&domainLists{blacklist: blacklist, whitelist: whitelist})
	return nil
}

func loadHashMap(path string) (map[string][]string, error) {
	contents, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(contents, &raw); err != nil {
		return nil, err
	}
	result := make(map[string][]string, len(raw))
	for key, value := range raw {
		var entries []string
		if err := json.Unmarshal(value, &entries); err != nil {
			var entry string
			if err := json.Unmarshal(value, &entry); err != nil {
				return nil, fmt.Errorf("invalid entry for hash %s", key)
			}
			entries = []string{entry}
		}
		result[key] = entries
	}
	return normalizeHashMap(result), nil
}

// normalizeHashMap 把名單項目統一成比對用的網域形式並重新計算雜湊索引。
// 名單檔裡可能寫成完整網址（https://x.com/）、大寫或中文網域，
// 若不正規化，雜湊索引和字串都對不上，該項目就永遠不會生效。
func normalizeHashMap(entries map[string][]string) map[string][]string {
	result := make(map[string][]string, len(entries))
	for _, values := range entries {
		for _, value := range values {
			domain := normalizeDomain(value)
			if domain == "" {
				log.Printf("[LISTS] 略過無法解析的名單項目 %q", value)
				continue
			}
			key := domainHashKey(domain)
			duplicate := false
			for _, existing := range result[key] {
				if existing == domain {
					duplicate = true
					break
				}
			}
			if !duplicate {
				result[key] = append(result[key], domain)
			}
		}
	}
	return result
}

func (checker *siteChecker) startListRefresh(stop <-chan struct{}) {
	go func() {
		checker.refreshLists(context.Background())
		ticker := time.NewTicker(time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				checker.refreshLists(context.Background())
			}
		}
	}()
}

func (checker *siteChecker) refreshLists(ctx context.Context) {
	checker.updateMu.Lock()
	defer checker.updateMu.Unlock()

	if err := checker.runPythonListUpdater(); err != nil {
		log.Printf("[LISTS] Python updater failed: %v; keeping current lists", err)
		return
	}
	if err := checker.loadListsFromDisk(); err != nil {
		log.Printf("[LISTS] failed to reload lists from disk: %v", err)
		return
	}
	log.Printf("[LISTS] blacklist and whitelist updated via python/get.py")
}

func (checker *siteChecker) runPythonListUpdater() error {
	return runPythonListUpdater(checker.root)
}

func (checker *siteChecker) fetchHashMap(ctx context.Context, sourceURL string) (map[string][]string, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, sourceURL, nil)
	if err != nil {
		return nil, err
	}
	response, err := checker.client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected HTTP status %s", response.Status)
	}
	contents, err := io.ReadAll(io.LimitReader(response.Body, 32<<20))
	if err != nil {
		return nil, err
	}
	return parseHashMap(contents)
}

func parseHashMap(contents []byte) (map[string][]string, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(contents, &raw); err != nil {
		return nil, err
	}
	result := make(map[string][]string, len(raw))
	for key, value := range raw {
		var entries []string
		if err := json.Unmarshal(value, &entries); err != nil {
			var entry string
			if err := json.Unmarshal(value, &entry); err != nil {
				return nil, fmt.Errorf("invalid entry for hash %s", key)
			}
			entries = []string{entry}
		}
		result[key] = entries
	}
	return normalizeHashMap(result), nil
}

func writeHashMap(path string, entries map[string][]string) error {
	contents, err := json.MarshalIndent(entries, "", "    ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	temporary := path + ".new"
	if err := os.WriteFile(temporary, contents, 0644); err != nil {
		return err
	}
	return os.Rename(temporary, path)
}

func proxyRoot() (string, error) {
	executable, err := os.Executable()
	if err != nil {
		return "", err
	}
	workingDirectory, _ := os.Getwd()
	return proxyRootFrom(executable, workingDirectory), nil
}

func proxyRootFrom(executable string, workingDirectory string) string {
	// go run 的執行檔位於暫存目錄，需額外從啟動工作目錄尋找專案資產。
	exeDir := filepath.Dir(filepath.Clean(executable))
	candidates := []string{exeDir, filepath.Dir(exeDir), workingDirectory}
	for _, candidate := range candidates {
		if candidate == "" {
			continue
		}
		if _, err := os.Stat(filepath.Join(candidate, "main.py")); err == nil {
			return candidate
		}
	}
	return exeDir
}

func main() {
	flag.Parse()
	installed, err := installApplication()
	if err != nil {
		log.Printf("[INSTALL] installation failed: %v", err)
		return
	}
	if installed {
		return
	}
	log.Printf("Starting NicetOS proxy on %s", *listenAddress)

	root, err := proxyRoot()
	if err != nil {
		log.Fatalf("Failed to determine proxy root: %v", err)
	}
	log.Printf("Proxy root directory: %s", root)
	checker := newSiteChecker(root)
	if err := checker.loadListsFromDisk(); err != nil {
		log.Fatalf("Failed to load domain lists: %v", err)
	}
	// 先用程式內附的套件檔案修復（不需網路）；還是不能用，再用 pip 重新安裝。
	if err := ensureBundledPythonAssets(root); err != nil {
		log.Printf("[PYTHON] 內嵌套件修復失敗：%v；改用 pip 嘗試", err)
	}
	if err := ensurePythonPackages(root); err != nil {
		log.Fatalf("[PYTHON] Python 套件無法使用，無法啟動 AI 網址判斷：%v", err)
	}

	ollama, err := startBundledOllama(root)
	if err != nil {
		log.Fatalf("[OLLAMA] 支援測試失敗，無法啟動 AI 網址判斷：%v", err)
	}
	defer func() {
		if closeErr := ollama.Close(); closeErr != nil {
			log.Printf("[OLLAMA] failed to stop local server: %v", closeErr)
		}
	}()
	checker.ollamaAPI = ollama.apiURL
	checker.nativeAI = true
	log.Printf("[OLLAMA] project-local model is ready at %s", ollama.apiURL)

	listRefreshStop := make(chan struct{})
	checker.startListRefresh(listRefreshStop)
	defer close(listRefreshStop)

	server, err := proxy.StartTransparentProxy(*listenAddress, checker)
	if err != nil {
		log.Printf("Failed to start proxy: %v", err)
		return
	}
	log.Println("Proxy started successfully")

	// 立即註冊清理，即使程序崩潰也能恢復系統設定
	defer func() {
		log.Println("cleaning up proxy settings")
		if closeErr := server.Close(); closeErr != nil {
			log.Printf("error closing server: %v", closeErr)
		}
	}()

	shutdown := make(chan os.Signal, 1)
	signal.Notify(shutdown, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-shutdown
		log.Println("stopping NicetOS proxy")
		_ = server.Close()
	}()

	log.Printf("NicetOS transparent proxy listening on %s; press Ctrl+C to stop", *listenAddress)
	if err := server.Serve(); err != nil && !errors.Is(err, net.ErrClosed) {
		log.Printf("Proxy serve error: %v", err)
	}
}
