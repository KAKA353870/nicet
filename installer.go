package main

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	ollamaBundleTag              = "nicetos-ollama-v0.40.13"
	ollamaBundleVersion          = "ollama-v0.40.13"
	ollamaBundleManifest         = "ollama-bundle-manifest.json"
	// 套件來源（原作者的公開 Release）。清單檔和分卷都放在同一個 Release，
	// 能換掉檔案的人也能一起換掉清單裡的雜湊值，所以完整封裝檔的大小與 SHA-256 固定寫在程式裡。
	ollamaBundleBaseURL      = "https://github.com/ElvisTang0823/NicetOS/releases/download"
	pinnedOllamaArchiveSize  = int64(6878172953)
	pinnedOllamaArchiveSHA   = "64d868942d8f22e39cb6211160dd238f5ee9a308db1940a86632f54f09ac4ffb"
	maxBundleBytes               = int64(16 << 30)
	maxConcurrentBundleDownloads = 4
)

var installerBuild = "false"

type ollamaBundlePart struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

type ollamaBundleMetadata struct {
	Version      string             `json:"version"`
	ReleaseTag   string             `json:"release_tag"`
	ArchiveName  string             `json:"archive_name"`
	ArchiveSize  int64              `json:"archive_size"`
	ArchiveSHA   string             `json:"archive_sha256"`
	ExpandedSize int64              `json:"expanded_size"`
	Parts        []ollamaBundlePart `json:"parts"`
}

func installApplication() (bool, error) {
	if installerBuild != "true" {
		return false, nil
	}
	executable, err := os.Executable()
	if err != nil {
		return false, err
	}
	localAppData := os.Getenv("LOCALAPPDATA")
	if localAppData == "" {
		return false, errors.New("LOCALAPPDATA is not set")
	}
	installDir := filepath.Join(localAppData, "Programs", "NicetOS")
	installedExecutable := filepath.Join(installDir, "NicetOS.exe")
	if samePath(executable, installedExecutable) {
		return false, nil
	}

	log.Printf("[INSTALL] Installing NicetOS for the current user to %s", installDir)
	if err := os.MkdirAll(installDir, 0755); err != nil {
		return false, fmt.Errorf("create AppData install directory: %w", err)
	}
	if err := writeBundledAssets(installDir); err != nil {
		return false, fmt.Errorf("extract embedded application files: %w", err)
	}
	if err := ensureBundledPythonAssets(installDir); err != nil {
		log.Printf("[INSTALL] Embedded Python package repair failed (%v); pip will repair them", err)
	}
	if err := ensurePythonPackages(installDir); err != nil {
		return false, fmt.Errorf("install Python packages with pip: %w", err)
	}
	if err := copyExecutable(executable, installedExecutable); err != nil {
		return false, fmt.Errorf("install NicetOS executable: %w", err)
	}
	if err := installOllamaBundle(installDir); err != nil {
		return false, fmt.Errorf("install Ollama runtime from GitHub Releases: %w", err)
	}
	if err := createStartMenuShortcut(installedExecutable); err != nil {
		return false, fmt.Errorf("create Start menu shortcut: %w", err)
	}
	log.Printf("[INSTALL] Installation completed. Start NicetOS from the Start menu; this installer did not change proxy settings.")
	return true, nil
}

func samePath(first string, second string) bool {
	firstAbs, firstErr := filepath.Abs(first)
	secondAbs, secondErr := filepath.Abs(second)
	return firstErr == nil && secondErr == nil && strings.EqualFold(filepath.Clean(firstAbs), filepath.Clean(secondAbs))
}

func copyExecutable(source string, destination string) error {
	if err := os.MkdirAll(filepath.Dir(destination), 0755); err != nil {
		return err
	}
	input, err := os.Open(source)
	if err != nil {
		return err
	}
	defer input.Close()
	temporary := destination + ".new"
	output, err := os.Create(temporary)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(output, input)
	closeErr := output.Close()
	if copyErr != nil {
		_ = os.Remove(temporary)
		return copyErr
	}
	if closeErr != nil {
		_ = os.Remove(temporary)
		return closeErr
	}
	backup := destination + ".backup"
	hadPrevious := false
	if _, err := os.Stat(destination); err == nil {
		// 上次安裝中斷留下的備份檔會讓之後永遠無法重新安裝，先把它清掉。
		if err := os.Remove(backup); err != nil && !os.IsNotExist(err) {
			_ = os.Remove(temporary)
			return fmt.Errorf("remove stale install backup %s: %w", backup, err)
		}
		if err := os.Rename(destination, backup); err != nil {
			_ = os.Remove(temporary)
			return fmt.Errorf("preserve existing executable: %w", err)
		}
		hadPrevious = true
	} else if !os.IsNotExist(err) {
		_ = os.Remove(temporary)
		return err
	}
	if err := os.Rename(temporary, destination); err != nil {
		_ = os.Remove(temporary)
		if hadPrevious {
			_ = os.Rename(backup, destination)
		}
		return err
	}
	if hadPrevious {
		_ = os.Remove(backup)
	}
	return nil
}

func createStartMenuShortcut(executable string) error {
	appData := os.Getenv("APPDATA")
	if appData == "" {
		return errors.New("APPDATA is not set")
	}
	shortcut := filepath.Join(appData, "Microsoft", "Windows", "Start Menu", "Programs", "NicetOS.cmd")
	if err := os.MkdirAll(filepath.Dir(shortcut), 0755); err != nil {
		return err
	}
	content := "@echo off\r\nstart \"NicetOS\" \"%LOCALAPPDATA%\\Programs\\NicetOS\\NicetOS.exe\"\r\n"
	return os.WriteFile(shortcut, []byte(content), 0644)
}

func installOllamaBundle(installDir string) error {
	ollamaDir := filepath.Join(installDir, "ollama")
	markerPath := filepath.Join(ollamaDir, ".bundle-version")
	if marker, err := os.ReadFile(markerPath); err == nil {
		if strings.TrimSpace(string(marker)) == ollamaBundleVersion && verifyOllamaBundle(ollamaDir) == nil {
			return nil
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("read installed Ollama version: %w", err)
	}

	manifestURL := fmt.Sprintf("%s/%s/%s", ollamaBundleBaseURL, ollamaBundleTag, ollamaBundleManifest)
	log.Printf("[INSTALL] Downloading Ollama runtime and model from GitHub Release %s. This is several gigabytes.", ollamaBundleTag)
	metadata, err := downloadBundleMetadata(manifestURL)
	if err != nil {
		return err
	}
	if metadata.Version != ollamaBundleVersion || metadata.ReleaseTag != ollamaBundleTag {
		return fmt.Errorf("unexpected bundle version/tag %q/%q", metadata.Version, metadata.ReleaseTag)
	}
	if err := validateBundleMetadata(metadata); err != nil {
		return err
	}
	if err := checkPinnedBundle(metadata); err != nil {
		return err
	}

	downloadDir := filepath.Join(installDir, ".ollama-download-"+ollamaBundleVersion)
	if err := os.MkdirAll(downloadDir, 0755); err != nil {
		return fmt.Errorf("create persistent Ollama download directory: %w", err)
	}
	archivePath := filepath.Join(downloadDir, metadata.ArchiveName)
	if err := downloadBundleArchive(manifestURL, metadata, archivePath); err != nil {
		return err
	}
	temporary, err := os.MkdirTemp(installDir, ".ollama-install-*")
	if err != nil {
		return fmt.Errorf("create temporary installation directory: %w", err)
	}
	defer os.RemoveAll(temporary)

	extractDir := filepath.Join(temporary, "extracted")
	if err := os.MkdirAll(extractDir, 0755); err != nil {
		return err
	}
	if err := extractOllamaArchive(archivePath, extractDir, metadata.ExpandedSize); err != nil {
		return err
	}
	if err := verifyOllamaBundle(filepath.Join(extractDir, "ollama")); err != nil {
		return err
	}
	if err := replaceOllamaDirectories(filepath.Join(extractDir, "ollama"), ollamaDir, temporary); err != nil {
		return err
	}
	if err := os.WriteFile(markerPath, []byte(ollamaBundleVersion+"\n"), 0644); err != nil {
		return err
	}
	if err := os.RemoveAll(downloadDir); err != nil {
		log.Printf("[INSTALL] Installation succeeded, but could not remove download cache %s: %v", downloadDir, err)
	}
	return nil
}

func downloadBundleMetadata(manifestURL string) (ollamaBundleMetadata, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, manifestURL, nil)
	if err != nil {
		return ollamaBundleMetadata{}, err
	}
	response, err := (&http.Client{Timeout: 30 * time.Second}).Do(request)
	if err != nil {
		return ollamaBundleMetadata{}, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return ollamaBundleMetadata{}, fmt.Errorf("download release manifest: HTTP %s", response.Status)
	}
	var metadata ollamaBundleMetadata
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&metadata); err != nil {
		return ollamaBundleMetadata{}, fmt.Errorf("decode release manifest: %w", err)
	}
	return metadata, nil
}

// checkPinnedBundle 確認 Release 清單描述的就是這版程式驗證過的 Ollama 套件。
// 下載完成後會再用清單裡的 SHA-256 核對整個封裝檔，因此清單一致就代表檔案一致。
func checkPinnedBundle(metadata ollamaBundleMetadata) error {
	if metadata.ArchiveSize != pinnedOllamaArchiveSize || !strings.EqualFold(metadata.ArchiveSHA, pinnedOllamaArchiveSHA) {
		return fmt.Errorf("Ollama 套件與此版 NicetOS 驗證過的版本不同（SHA-256 %s），為安全起見停止安裝", metadata.ArchiveSHA)
	}
	return nil
}

func validateBundleMetadata(metadata ollamaBundleMetadata) error {
	if metadata.ArchiveName != "ollama-bundle.tar.gz" {
		return fmt.Errorf("invalid bundle archive name %q", metadata.ArchiveName)
	}
	if metadata.ArchiveSize <= 0 || metadata.ArchiveSize > maxBundleBytes ||
		metadata.ExpandedSize <= 0 || metadata.ExpandedSize > maxBundleBytes {
		return errors.New("bundle size is invalid or exceeds the supported limit")
	}
	if len(metadata.Parts) == 0 || len(metadata.Parts) > 16 {
		return errors.New("release manifest must list between 1 and 16 archive parts")
	}
	var total int64
	seen := make(map[string]struct{}, len(metadata.Parts))
	for index, part := range metadata.Parts {
		if filepath.Base(part.Name) != part.Name || part.Name == "." || part.Name == ".." ||
			strings.ContainsAny(part.Name, `/\?#`) || !strings.HasPrefix(part.Name, "ollama-bundle.tar.gz.part") {
			return fmt.Errorf("invalid release asset name %q", part.Name)
		}
		expectedName := fmt.Sprintf("ollama-bundle.tar.gz.part%03d", index+1)
		if part.Name != expectedName {
			return fmt.Errorf("unexpected release asset name %q; expected %q", part.Name, expectedName)
		}
		if _, exists := seen[part.Name]; exists {
			return fmt.Errorf("duplicate release asset name %q", part.Name)
		}
		seen[part.Name] = struct{}{}
		if part.Size <= 0 || part.Size >= 2<<30 {
			return fmt.Errorf("release asset %q must be between 1 byte and 2 GiB", part.Name)
		}
		if _, err := hex.DecodeString(part.SHA256); err != nil || len(part.SHA256) != sha256.Size*2 {
			return fmt.Errorf("invalid SHA-256 for release asset %q", part.Name)
		}
		total += part.Size
	}
	if total != metadata.ArchiveSize {
		return fmt.Errorf("archive parts total %d bytes, expected %d", total, metadata.ArchiveSize)
	}
	if _, err := hex.DecodeString(metadata.ArchiveSHA); err != nil || len(metadata.ArchiveSHA) != sha256.Size*2 {
		return errors.New("invalid archive SHA-256")
	}
	return nil
}

type bundleDownloadProgress struct {
	mu             sync.Mutex
	totalBytes     int64
	downloaded     int64
	lastReportedAt time.Time
}

func (progress *bundleDownloadProgress) Write(data []byte) (int, error) {
	progress.add(int64(len(data)))
	return len(data), nil
}

func (progress *bundleDownloadProgress) add(size int64) {
	progress.mu.Lock()
	defer progress.mu.Unlock()
	progress.downloaded += size
	if progress.downloaded < 0 {
		progress.downloaded = 0
	}
	if progress.downloaded > progress.totalBytes {
		progress.downloaded = progress.totalBytes
	}
	if time.Since(progress.lastReportedAt) >= 2*time.Second {
		progress.reportLocked()
	}
}

func (progress *bundleDownloadProgress) report() {
	progress.mu.Lock()
	defer progress.mu.Unlock()
	progress.reportLocked()
}

func (progress *bundleDownloadProgress) reportLocked() {
	percentage := float64(progress.downloaded) * 100 / float64(progress.totalBytes)
	if percentage > 100 {
		percentage = 100
	}
	log.Printf("[INSTALL] Download progress: %.1f%% (%s / %s)",
		percentage, formatBundleBytes(progress.downloaded),
		formatBundleBytes(progress.totalBytes),
	)
	progress.lastReportedAt = time.Now()
}

func formatBundleBytes(size int64) string {
	const unit = 1024
	if size < unit {
		return fmt.Sprintf("%d B", size)
	}
	value := float64(size)
	units := []string{"KiB", "MiB", "GiB", "TiB"}
	for _, unitName := range units {
		value /= unit
		if value < unit || unitName == units[len(units)-1] {
			return fmt.Sprintf("%.1f %s", value, unitName)
		}
	}
	return fmt.Sprintf("%d B", size)
}

func downloadBundleArchive(manifestURL string, metadata ollamaBundleMetadata, archivePath string) error {
	baseURL := strings.TrimSuffix(manifestURL, ollamaBundleManifest)
	if valid, err := verifyBundleFile(archivePath, metadata.ArchiveSize, metadata.ArchiveSHA); err != nil {
		return fmt.Errorf("verify existing Ollama archive: %w", err)
	} else if valid {
		log.Printf("[INSTALL] Reusing verified Ollama archive at %s", archivePath)
		return nil
	}
	if err := os.Remove(archivePath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove invalid cached Ollama archive: %w", err)
	}

	client := &http.Client{Timeout: time.Hour}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	progress := &bundleDownloadProgress{totalBytes: metadata.ArchiveSize}
	progress.report()
	var downloads sync.WaitGroup
	semaphore := make(chan struct{}, maxConcurrentBundleDownloads)
	var firstDownloadError error
	var errorOnce sync.Once
	for index, part := range metadata.Parts {
		semaphore <- struct{}{}
		downloads.Add(1)
		go func(index int, part ollamaBundlePart) {
			defer downloads.Done()
			defer func() { <-semaphore }()
			partPath := filepath.Join(filepath.Dir(archivePath), part.Name)
			if err := downloadBundlePart(ctx, client, baseURL+part.Name, part, partPath, progress); err != nil {
				errorOnce.Do(func() {
					firstDownloadError = fmt.Errorf("download release part %d/%d (%s): %w", index+1, len(metadata.Parts), part.Name, err)
				})
				cancel()
				return
			}
			progress.report()
		}(index, part)
	}
	downloads.Wait()
	if firstDownloadError != nil {
		return firstDownloadError
	}

	assemblingPath := archivePath + ".assembling"
	if err := os.Remove(assemblingPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove incomplete archive assembly: %w", err)
	}
	archive, err := os.Create(assemblingPath)
	if err != nil {
		return err
	}
	archiveHash := sha256.New()
	var total int64
	for index, part := range metadata.Parts {
		partPath := filepath.Join(filepath.Dir(archivePath), part.Name)
		input, err := os.Open(partPath)
		if err != nil {
			_ = archive.Close()
			return fmt.Errorf("open downloaded release part %s: %w", part.Name, err)
		}
		written, copyErr := io.Copy(io.MultiWriter(archive, archiveHash), input)
		inputCloseErr := input.Close()
		if copyErr != nil {
			_ = archive.Close()
			return fmt.Errorf("assemble release part %s: %w", part.Name, copyErr)
		}
		if inputCloseErr != nil {
			_ = archive.Close()
			return fmt.Errorf("close downloaded release part %s: %w", part.Name, inputCloseErr)
		}
		if written != part.Size {
			_ = archive.Close()
			return fmt.Errorf("release part %s has size %d during assembly, expected %d", part.Name, written, part.Size)
		}
		total += written
		log.Printf("[INSTALL] Verified and assembled release part %d/%d", index+1, len(metadata.Parts))
	}
	closeErr := archive.Close()
	if closeErr != nil {
		return errors.Join(closeErr, os.Remove(assemblingPath))
	}
	if total != metadata.ArchiveSize || !strings.EqualFold(hex.EncodeToString(archiveHash.Sum(nil)), metadata.ArchiveSHA) {
		_ = os.Remove(assemblingPath)
		return errors.New("downloaded Ollama archive failed size or SHA-256 verification")
	}
	if err := os.Rename(assemblingPath, archivePath); err != nil {
		return fmt.Errorf("finalize downloaded Ollama archive: %w", err)
	}
	for _, part := range metadata.Parts {
		if err := os.Remove(filepath.Join(filepath.Dir(archivePath), part.Name)); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove completed download part %s: %w", part.Name, err)
		}
	}
	return nil
}

func verifyBundleFile(path string, expectedSize int64, expectedSHA string) (bool, error) {
	file, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return false, err
	}
	if info.Size() != expectedSize {
		return false, nil
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return false, err
	}
	return strings.EqualFold(hex.EncodeToString(hash.Sum(nil)), expectedSHA), nil
}

func downloadBundlePart(parent context.Context, client *http.Client, url string, part ollamaBundlePart, path string, progress *bundleDownloadProgress) error {
	if valid, err := verifyBundleFile(path, part.Size, part.SHA256); err != nil {
		return fmt.Errorf("verify cached part: %w", err)
	} else if valid {
		progress.add(part.Size)
		log.Printf("[INSTALL] Reusing verified download part %s", part.Name)
		return nil
	}

	offset := int64(0)
	if info, err := os.Stat(path); err == nil {
		offset = info.Size()
		if offset < 0 || offset >= part.Size {
			if err := os.Remove(path); err != nil {
				return fmt.Errorf("remove invalid partial download: %w", err)
			}
			offset = 0
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("inspect partial download: %w", err)
	}
	progress.add(offset)

	ctx, cancel := context.WithTimeout(parent, time.Hour)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		progress.add(-offset)
		return err
	}
	if offset > 0 {
		request.Header.Set("Range", fmt.Sprintf("bytes=%d-", offset))
	}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	if response.StatusCode != http.StatusOK && response.StatusCode != http.StatusPartialContent {
		status := response.Status
		if err := response.Body.Close(); err != nil {
			return errors.Join(fmt.Errorf("HTTP %s", status), err)
		}
		return fmt.Errorf("HTTP %s", status)
	}
	if response.StatusCode == http.StatusPartialContent {
		start, end, size, err := parseBundleContentRange(response.Header.Get("Content-Range"))
		if err != nil || start != offset || end != part.Size-1 || size != part.Size {
			_ = response.Body.Close()
			if err != nil {
				return fmt.Errorf("invalid Content-Range: %w", err)
			}
			return fmt.Errorf("unexpected Content-Range %q for offset %d and size %d", response.Header.Get("Content-Range"), offset, part.Size)
		}
	} else if offset > 0 {
		log.Printf("[INSTALL] Server does not support resuming %s; restarting this part", part.Name)
		progress.add(-offset)
		offset = 0
	}

	flags := os.O_CREATE | os.O_WRONLY
	if offset == 0 {
		flags |= os.O_TRUNC
	} else {
		flags |= os.O_APPEND
	}
	output, err := os.OpenFile(path, flags, 0644)
	if err != nil {
		_ = response.Body.Close()
		progress.add(-offset)
		return err
	}
	written, copyErr := io.Copy(io.MultiWriter(output, progress), io.LimitReader(response.Body, part.Size-offset+1))
	bodyCloseErr := response.Body.Close()
	outputCloseErr := output.Close()
	if copyErr != nil {
		return errors.Join(copyErr, bodyCloseErr, outputCloseErr)
	}
	if bodyCloseErr != nil || outputCloseErr != nil {
		return errors.Join(bodyCloseErr, outputCloseErr)
	}
	totalWritten := offset + written
	if totalWritten > part.Size {
		progress.add(-totalWritten)
		_ = os.Remove(path)
		return fmt.Errorf("download exceeded expected size %d bytes", part.Size)
	}
	if totalWritten < part.Size {
		return fmt.Errorf("download paused at %s of %s; rerun the installer to resume",
			formatBundleBytes(totalWritten), formatBundleBytes(part.Size))
	}
	if valid, err := verifyBundleFile(path, part.Size, part.SHA256); err != nil {
		return fmt.Errorf("verify downloaded part: %w", err)
	} else if !valid {
		progress.add(-totalWritten)
		_ = os.Remove(path)
		return errors.New("SHA-256 verification failed; the incomplete part was discarded")
	}
	log.Printf("[INSTALL] Downloaded and verified %s (%s)", part.Name, formatBundleBytes(part.Size))
	return nil
}

func parseBundleContentRange(value string) (int64, int64, int64, error) {
	var start, end, size int64
	if _, err := fmt.Sscanf(value, "bytes %d-%d/%d", &start, &end, &size); err != nil {
		return 0, 0, 0, fmt.Errorf("parse %q: %w", value, err)
	}
	if start < 0 || end < start || size <= end {
		return 0, 0, 0, fmt.Errorf("invalid range values in %q", value)
	}
	return start, end, size, nil
}

func extractOllamaArchive(archivePath string, destination string, expectedSize int64) error {
	file, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer file.Close()
	compressed, err := gzip.NewReader(file)
	if err != nil {
		return fmt.Errorf("open Ollama archive: %w", err)
	}
	defer compressed.Close()

	reader := tar.NewReader(compressed)
	var extracted int64
	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("read Ollama archive: %w", err)
		}
		name := filepath.Clean(filepath.FromSlash(header.Name))
		if filepath.IsAbs(name) || name == "." || name == ".." ||
			strings.HasPrefix(name, ".."+string(filepath.Separator)) ||
			(name != "ollama" && !strings.HasPrefix(name, "ollama"+string(filepath.Separator))) {
			return fmt.Errorf("invalid path in Ollama archive: %q", header.Name)
		}
		target := filepath.Join(destination, name)
		switch header.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0755); err != nil {
				return err
			}
		case tar.TypeReg, tar.TypeRegA:
			extracted += header.Size
			if header.Size < 0 || extracted > expectedSize || extracted > maxBundleBytes {
				return errors.New("Ollama archive exceeds the expected expanded size")
			}
			if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
				return err
			}
			output, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0644)
			if err != nil {
				return err
			}
			_, copyErr := io.CopyN(output, reader, header.Size)
			closeErr := output.Close()
			if copyErr != nil {
				return copyErr
			}
			if closeErr != nil {
				return closeErr
			}
		default:
			return fmt.Errorf("unsupported file type in Ollama archive: %q", header.Name)
		}
	}
	if extracted != expectedSize {
		return fmt.Errorf("expanded Ollama archive size is %d bytes, expected %d", extracted, expectedSize)
	}
	return nil
}

func verifyOllamaBundle(root string) error {
	for _, path := range []string{
		filepath.Join(root, "bin", "ollama.exe"),
		filepath.Join(root, "models", "Modelfile"),
		filepath.Join(root, "models", "gemma4_child_safety_q4.gguf"),
	} {
		info, err := os.Stat(path)
		if err != nil {
			return fmt.Errorf("bundle is missing required file %s: %w", path, err)
		}
		if info.IsDir() {
			return fmt.Errorf("bundle path is a directory: %s", path)
		}
	}
	return nil
}

func replaceOllamaDirectories(source string, destination string, temporary string) error {
	if err := os.MkdirAll(destination, 0755); err != nil {
		return err
	}
	type replacement struct {
		destination string
		backup      string
		hadPrevious bool
		installed   bool
	}
	var replacements []replacement
	rollback := func() {
		for i := len(replacements) - 1; i >= 0; i-- {
			item := replacements[i]
			if item.installed {
				_ = os.RemoveAll(item.destination)
			}
			if item.hadPrevious {
				_ = os.Rename(item.backup, item.destination)
			}
		}
	}
	for _, name := range []string{"bin", "models"} {
		sourcePath := filepath.Join(source, name)
		destinationPath := filepath.Join(destination, name)
		backupPath := filepath.Join(temporary, "previous-"+name)
		item := replacement{destination: destinationPath, backup: backupPath}
		if _, err := os.Stat(destinationPath); err == nil {
			if err := os.Rename(destinationPath, backupPath); err != nil {
				rollback()
				return fmt.Errorf("preserve existing Ollama %s: %w", name, err)
			}
			item.hadPrevious = true
		} else if !os.IsNotExist(err) {
			rollback()
			return err
		}
		replacements = append(replacements, item)
		if err := os.Rename(sourcePath, destinationPath); err != nil {
			rollback()
			return fmt.Errorf("install Ollama %s: %w", name, err)
		}
		replacements[len(replacements)-1].installed = true
	}
	return nil
}
