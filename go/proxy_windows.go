//go:build windows

package proxy

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const internetSettingsKey = `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`

// 本機位址一律不經過 NicetOS 代理，避免 NicetOS 自己呼叫 Ollama 或本機服務時繞回自己。
const nicetosProxyOverride = "<local>;localhost;127.*;[::1]"

// registryValue 記錄一個登錄值原本的狀態。
type registryValue struct {
	Value  string `json:"value"`
	Exists bool   `json:"exists"`
}

// proxySnapshot 是 NicetOS 修改前的系統 Proxy 設定，會存成檔案；
// 即使程式當掉，下次啟動也能用它還原成使用者原本的設定。
type proxySnapshot struct {
	Enable   registryValue `json:"enable"`
	Server   registryValue `json:"server"`
	Override registryValue `json:"override"`
}

func configurePlatformProxy(address string) (func() error, error) {
	_, port, err := splitProxyAddress(address)
	if err != nil {
		return nil, err
	}
	currentAddress := "127.0.0.1:" + port

	backupPath, err := proxyBackupPath()
	if err != nil {
		return nil, err
	}

	original, found, err := loadProxySnapshot(backupPath)
	if err != nil {
		log.Printf("[PROXY-WIN] 備份檔無法讀取（%v），改讀目前設定", err)
		found = false
	}
	if found {
		log.Println("[PROXY-WIN] 偵測到上次沒有正常關閉，會在結束時還原成更早之前的原始設定")
	} else {
		original, err = readProxySnapshot()
		if err != nil {
			return nil, err
		}
		// 目前設定已經指向 NicetOS 自己的位址（例如上次當掉又沒有備份檔），
		// 那就不是使用者原本的設定，結束時改成關閉 Proxy。
		// 只比對 NicetOS 自己的連接埠：使用者原本若在用 Clash、v2ray 等其他本機代理，必須原樣還原。
		if registryEnabled(original.Enable) && original.Server.Exists && isLoopbackProxyOnPort(original.Server.Value, port) {
			log.Printf("[PROXY-WIN] 偵測到遺留的本機代理設定 %s，結束時會關閉系統 Proxy", original.Server.Value)
			original = proxySnapshot{
				Enable:   registryValue{Value: "0", Exists: true},
				Override: original.Override,
			}
		}
		if err := saveProxySnapshot(backupPath, original); err != nil {
			return nil, fmt.Errorf("無法保存原本的 Proxy 設定：%w", err)
		}
	}

	log.Printf("[PROXY-WIN] Setting proxy to %s", currentAddress)
	override := nicetosProxyOverride
	if original.Override.Exists && strings.TrimSpace(original.Override.Value) != "" {
		override = mergeProxyOverride(original.Override.Value, nicetosProxyOverride)
	}
	apply := func() error {
		if err := registryCommand("add", internetSettingsKey, "/v", "ProxyServer", "/t", "REG_SZ", "/d", currentAddress, "/f"); err != nil {
			return fmt.Errorf("failed to set ProxyServer: %w", err)
		}
		if err := registryCommand("add", internetSettingsKey, "/v", "ProxyOverride", "/t", "REG_SZ", "/d", override, "/f"); err != nil {
			return fmt.Errorf("failed to set ProxyOverride: %w", err)
		}
		if err := registryCommand("add", internetSettingsKey, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "1", "/f"); err != nil {
			return fmt.Errorf("failed to set ProxyEnable: %w", err)
		}
		return nil
	}
	if err := apply(); err != nil {
		_ = restoreProxySnapshot(original)
		_ = os.Remove(backupPath)
		notifyProxyChanged()
		return nil, err
	}
	notifyProxyChanged()
	log.Println("[PROXY-WIN] Proxy settings applied")

	// 使用者原本若有設定 Proxy（公司、學校、Clash 等），檢查後的流量繼續交給它。
	if registryEnabled(original.Enable) && original.Server.Exists && !isLoopbackProxyOnPort(original.Server.Value, port) {
		SetUpstreamProxy(original.Server.Value, original.Override.Value)
		log.Printf("[PROXY-WIN] 檢查後的流量會經過原本的 Proxy：%s", original.Server.Value)
	} else {
		SetUpstreamProxy("", "")
	}

	stopWatch := make(chan struct{})
	watchDone := make(chan struct{})
	go watchProxySettings(currentAddress, apply, stopWatch, watchDone)

	return func() error {
		close(stopWatch)
		<-watchDone
		SetUpstreamProxy("", "")
		log.Println("[PROXY-WIN] Restoring proxy settings...")
		err := restoreProxySnapshot(original)
		notifyProxyChanged()
		if err != nil {
			// 保留備份檔，下次啟動還能再還原一次。
			return err
		}
		_ = os.Remove(backupPath)
		log.Println("[PROXY-WIN] Proxy settings restored")
		return nil
	}, nil
}

// proxyWatchInterval 是檢查系統 Proxy 是否被改掉的間隔。
const proxyWatchInterval = 5 * time.Second

// watchProxySettings 在 NicetOS 執行期間定期確認系統 Proxy 仍指向 NicetOS；
// 若被關閉或改成其他位址（例如在「設定」裡關掉 Proxy），立刻改回來，避免過濾被輕易繞過。
func watchProxySettings(currentAddress string, apply func() error, stop <-chan struct{}, done chan<- struct{}) {
	defer close(done)
	ticker := time.NewTicker(proxyWatchInterval)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
		}
		snapshot, err := readProxySnapshot()
		if err != nil {
			continue
		}
		if proxySnapshotPointsTo(snapshot, currentAddress) {
			continue
		}
		log.Printf("[PROXY-WIN] 系統 Proxy 被修改（啟用=%q 位址=%q），重新套用 NicetOS 設定", snapshot.Enable.Value, snapshot.Server.Value)
		if err := apply(); err != nil {
			log.Printf("[PROXY-WIN] 重新套用 Proxy 失敗：%v", err)
			continue
		}
		notifyProxyChanged()
	}
}

func proxySnapshotPointsTo(snapshot proxySnapshot, currentAddress string) bool {
	return registryEnabled(snapshot.Enable) && snapshot.Server.Exists &&
		strings.EqualFold(strings.TrimSpace(snapshot.Server.Value), currentAddress)
}

func proxyBackupPath() (string, error) {
	directory, err := os.UserCacheDir() // %LOCALAPPDATA%
	if err != nil || directory == "" {
		directory = os.TempDir()
	}
	directory = filepath.Join(directory, "NicetOS")
	if err := os.MkdirAll(directory, 0700); err != nil {
		return "", fmt.Errorf("無法建立 Proxy 備份資料夾：%w", err)
	}
	return filepath.Join(directory, "proxy-settings-backup.json"), nil
}

func loadProxySnapshot(path string) (proxySnapshot, bool, error) {
	contents, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return proxySnapshot{}, false, nil
	}
	if err != nil {
		return proxySnapshot{}, false, err
	}
	var snapshot proxySnapshot
	if err := json.Unmarshal(contents, &snapshot); err != nil {
		return proxySnapshot{}, false, err
	}
	return snapshot, true, nil
}

func saveProxySnapshot(path string, snapshot proxySnapshot) error {
	contents, err := json.MarshalIndent(snapshot, "", "  ")
	if err != nil {
		return err
	}
	temporary := path + ".new"
	if err := os.WriteFile(temporary, contents, 0600); err != nil {
		return err
	}
	return os.Rename(temporary, path)
}

func readProxySnapshot() (proxySnapshot, error) {
	var snapshot proxySnapshot
	var err error
	if snapshot.Enable, err = readRegistryValue("ProxyEnable"); err != nil {
		return snapshot, err
	}
	if snapshot.Server, err = readRegistryValue("ProxyServer"); err != nil {
		return snapshot, err
	}
	if snapshot.Override, err = readRegistryValue("ProxyOverride"); err != nil {
		return snapshot, err
	}
	return snapshot, nil
}

func restoreProxySnapshot(snapshot proxySnapshot) error {
	var firstErr error
	keep := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	keep(restoreRegistryValue("ProxyEnable", snapshot.Enable, "REG_DWORD"))
	keep(restoreRegistryValue("ProxyServer", snapshot.Server, "REG_SZ"))
	keep(restoreRegistryValue("ProxyOverride", snapshot.Override, "REG_SZ"))
	return firstErr
}

func registryEnabled(value registryValue) bool {
	if !value.Exists {
		return false
	}
	number, err := strconv.ParseInt(strings.TrimSpace(value.Value), 0, 64)
	return err == nil && number != 0
}

// isLoopbackProxyOnPort 判斷 ProxyServer 設定是否指向本機的指定連接埠（也就是 NicetOS 自己）。
func isLoopbackProxyOnPort(server string, port string) bool {
	for _, part := range strings.Split(server, ";") {
		if _, after, found := strings.Cut(part, "="); found {
			part = after
		}
		part = strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(part), "http://"), "https://")
		host, partPort, err := net.SplitHostPort(part)
		if err != nil || partPort != port {
			continue
		}
		if strings.EqualFold(host, "localhost") {
			return true
		}
		if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil && ip.IsLoopback() {
			return true
		}
	}
	return false
}

func mergeProxyOverride(existing string, extra string) string {
	seen := map[string]bool{}
	var result []string
	for _, entry := range append(strings.Split(existing, ";"), strings.Split(extra, ";")...) {
		entry = strings.TrimSpace(entry)
		if entry == "" || seen[strings.ToLower(entry)] {
			continue
		}
		seen[strings.ToLower(entry)] = true
		result = append(result, entry)
	}
	return strings.Join(result, ";")
}

// notifyProxyChanged 通知 Windows 與瀏覽器重新讀取 Proxy 設定，不必重開瀏覽器。
func notifyProxyChanged() {
	const (
		internetOptionRefresh         = 37
		internetOptionSettingsChanged = 39
	)
	wininet := syscall.NewLazyDLL("wininet.dll")
	setOption := wininet.NewProc("InternetSetOptionW")
	if setOption.Find() != nil {
		return
	}
	_, _, _ = setOption.Call(0, internetOptionSettingsChanged, 0, 0)
	_, _, _ = setOption.Call(0, internetOptionRefresh, 0, 0)
}

func splitProxyAddress(address string) (string, string, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil || port == "" {
		return "", "", fmt.Errorf("invalid proxy address %q", address)
	}
	return host, port, nil
}

func registryCommand(arguments ...string) error {
	command := exec.Command("reg.exe", arguments...)
	if output, err := command.CombinedOutput(); err != nil {
		return fmt.Errorf("registry command failed: %w (%s)", err, strings.TrimSpace(string(output)))
	}
	return nil
}

func readRegistryValue(name string) (registryValue, error) {
	command := exec.Command("reg.exe", "query", internetSettingsKey, "/v", name)
	output, err := command.CombinedOutput()
	if err != nil {
		// reg.exe returns exit code 1 when the requested value is absent.
		var exitError *exec.ExitError
		if errors.As(err, &exitError) && exitError.ExitCode() == 1 {
			return registryValue{}, nil
		}
		return registryValue{}, fmt.Errorf("cannot read registry value %s: %w (%s)", name, err, strings.TrimSpace(string(output)))
	}
	for _, line := range strings.Split(string(output), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && strings.EqualFold(fields[0], name) && strings.HasPrefix(fields[1], "REG_") {
			value := registryLineValue(line, fields[1])
			if fields[1] == "REG_DWORD" {
				// reg.exe 會顯示成 0x1 這種十六進位格式，轉成十進位方便比對與還原。
				if number, parseErr := strconv.ParseInt(value, 0, 64); parseErr == nil {
					value = strconv.FormatInt(number, 10)
				}
			}
			return registryValue{Value: value, Exists: true}, nil
		}
	}
	return registryValue{}, nil
}

// registryLineValue 取出 reg.exe query 輸出中類型欄位之後的原始值。
// 不能用 strings.Fields 再接回去，否則值裡連續的空白會被壓成一個，還原時就和原本不同。
func registryLineValue(line string, valueType string) string {
	line = strings.TrimRight(line, "\r")
	index := strings.Index(line, valueType)
	if index < 0 {
		return ""
	}
	rest := line[index+len(valueType):]
	// reg.exe 用 4 個空白分隔欄位。
	return strings.TrimPrefix(rest, "    ")
}

func restoreRegistryValue(name string, value registryValue, valueType string) error {
	if value.Exists {
		return registryCommand("add", internetSettingsKey, "/v", name, "/t", valueType, "/d", value.Value, "/f")
	}
	// 值原本不存在，刪除 NicetOS 新增的值；本來就不存在也沒關係。
	if current, err := readRegistryValue(name); err == nil && !current.Exists {
		return nil
	}
	return registryCommand("delete", internetSettingsKey, "/v", name, "/f")
}
