package cftunnel

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const (
	// DefaultDownloadBaseURL is the official Cloudflare GitHub Releases download base URL.
	DefaultDownloadBaseURL = "https://github.com/cloudflare/cloudflared/releases/latest/download"

	maxDownloadBytes       = 128 << 20 // 128 MiB
	defaultDownloadTimeout = 2 * time.Minute
)

// AssetName maps a Go GOOS/GOARCH pair to the official cloudflared GitHub
// Release asset filename and reports whether the asset is a .tgz archive.
func AssetName(goos, goarch string) (name string, isTgz bool, err error) {
	switch goos {
	case "linux":
		switch goarch {
		case "amd64":
			return "cloudflared-linux-amd64", false, nil
		case "arm64":
			return "cloudflared-linux-arm64", false, nil
		case "arm":
			return "cloudflared-linux-arm", false, nil
		case "386":
			return "cloudflared-linux-386", false, nil
		}
	case "windows":
		switch goarch {
		case "amd64":
			return "cloudflared-windows-amd64.exe", false, nil
		case "386":
			return "cloudflared-windows-386.exe", false, nil
		case "arm64":
			// Cloudflare does not ship a dedicated windows-arm64 asset; Windows on
			// ARM64 executes x64 binaries via built-in emulation.
			return "cloudflared-windows-amd64.exe", false, nil
		}
	case "darwin":
		switch goarch {
		case "amd64":
			return "cloudflared-darwin-amd64.tgz", true, nil
		case "arm64":
			return "cloudflared-darwin-arm64.tgz", true, nil
		}
	}
	return "", false, fmt.Errorf("cftunnel: unsupported platform %s/%s for cloudflared auto-download", goos, goarch)
}

func binaryFileName(goos string) string {
	if goos == "windows" {
		return "cloudflared.exe"
	}
	return "cloudflared"
}

// EnsureBinary locates an existing cloudflared binary or, when cfg.AutoDownload
// is true, downloads the official release binary into cfg.DownloadDir.
func EnsureBinary(ctx context.Context, cfg Config) (string, error) {
	return ensureBinaryFor(ctx, cfg, runtime.GOOS, runtime.GOARCH)
}

func ensureBinaryFor(ctx context.Context, cfg Config, goos, goarch string) (string, error) {
	// 1. Explicit Binary path configured.
	if bin := strings.TrimSpace(cfg.Binary); bin != "" {
		if info, err := os.Stat(bin); err == nil {
			if info.IsDir() {
				return "", fmt.Errorf("cftunnel: configured binary path %q is a directory", bin)
			}
			return bin, nil
		}
		if found, err := exec.LookPath(bin); err == nil {
			return found, nil
		}
		return "", fmt.Errorf("cftunnel: configured cloudflared binary %q not found", bin)
	}

	// 2. Search system PATH.
	if found, err := exec.LookPath("cloudflared"); err == nil {
		return found, nil
	}

	// 3. Check cached binary in DownloadDir.
	downloadDir := strings.TrimSpace(cfg.DownloadDir)
	var cachedPath string
	if downloadDir != "" {
		cachedPath = filepath.Join(downloadDir, binaryFileName(goos))
		if info, err := os.Stat(cachedPath); err == nil && !info.IsDir() && info.Size() > 0 {
			return cachedPath, nil
		}
	}

	// 4. If auto-download is disabled, return an actionable error.
	if !cfg.AutoDownload {
		if downloadDir != "" {
			return "", fmt.Errorf("cftunnel: cloudflared not found in PATH or %q; install cloudflared from https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/ or enable -cf-auto-download", downloadDir)
		}
		return "", errors.New("cftunnel: cloudflared not found in PATH; install cloudflared from https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/ or enable -cf-auto-download")
	}

	if downloadDir == "" {
		return "", errors.New("cftunnel: DownloadDir must be configured when AutoDownload is enabled")
	}

	// 5. Download official release binary for goos/goarch.
	asset, isTgz, err := AssetName(goos, goarch)
	if err != nil {
		return "", err
	}

	if err := os.MkdirAll(downloadDir, 0o755); err != nil {
		return "", fmt.Errorf("cftunnel: create download directory %q: %w", downloadDir, err)
	}

	baseURL := strings.TrimSpace(cfg.DownloadBaseURL)
	if baseURL == "" {
		baseURL = DefaultDownloadBaseURL
	}
	downloadURL := strings.TrimRight(baseURL, "/") + "/" + asset

	logf := cfg.logger()
	logf("cftunnel: downloading cloudflared from %s", downloadURL)

	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: defaultDownloadTimeout}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, downloadURL, nil)
	if err != nil {
		return "", fmt.Errorf("cftunnel: create download request: %w", err)
	}
	req.Header.Set("User-Agent", "acktier-cftunnel")

	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("cftunnel: download %s: %w", asset, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("cftunnel: download %s failed with HTTP %d", asset, resp.StatusCode)
	}
	if resp.ContentLength > maxDownloadBytes {
		return "", fmt.Errorf("cftunnel: download %s exceeds maximum allowed size (%d bytes)", asset, maxDownloadBytes)
	}

	tmpFile, err := os.CreateTemp(downloadDir, "cloudflared-*.tmp")
	if err != nil {
		return "", fmt.Errorf("cftunnel: create temporary file in %q: %w", downloadDir, err)
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	limitedBody := io.LimitReader(resp.Body, maxDownloadBytes+1)
	if isTgz {
		err = extractCloudflaredFromTgz(limitedBody, tmpFile)
	} else {
		err = copyWithLimit(tmpFile, limitedBody, maxDownloadBytes)
	}
	closeErr := tmpFile.Close()
	if err != nil {
		return "", fmt.Errorf("cftunnel: save %s: %w", asset, err)
	}
	if closeErr != nil {
		return "", fmt.Errorf("cftunnel: close temporary file: %w", closeErr)
	}

	if err := os.Chmod(tmpPath, 0o755); err != nil {
		return "", fmt.Errorf("cftunnel: chmod downloaded binary: %w", err)
	}

	if err := os.Rename(tmpPath, cachedPath); err != nil {
		return "", fmt.Errorf("cftunnel: install downloaded binary to %q: %w", cachedPath, err)
	}
	cleanupTmp = false

	logf("cftunnel: installed cloudflared to %s", cachedPath)
	return cachedPath, nil
}

func extractCloudflaredFromTgz(r io.Reader, dst io.Writer) error {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return fmt.Errorf("open gzip stream: %w", err)
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("read tar archive: %w", err)
		}

		// Only extract a regular file named "cloudflared"; ignore directories,
		// symlinks, or unrelated entries. Destination path is always our temp file.
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			continue
		}
		cleanName := path.Clean(strings.ReplaceAll(hdr.Name, "\\", "/"))
		if strings.HasPrefix(cleanName, "/") || strings.HasPrefix(cleanName, "..") {
			continue
		}
		if path.Base(cleanName) != "cloudflared" {
			continue
		}

		if err := copyWithLimit(dst, tr, maxDownloadBytes); err != nil {
			return fmt.Errorf("extract cloudflared from archive: %w", err)
		}
		return nil
	}

	return errors.New("cloudflared binary not found in tgz archive")
}

func copyWithLimit(dst io.Writer, src io.Reader, limit int64) error {
	n, err := io.Copy(dst, io.LimitReader(src, limit+1))
	if err != nil {
		return err
	}
	if n == 0 {
		return errors.New("downloaded binary is empty")
	}
	if n > limit {
		return fmt.Errorf("binary exceeds maximum allowed size (%d bytes)", limit)
	}
	return nil
}
