package tlsutil

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// FileReloader serves a TLS certificate from PEM files and reloads it
// atomically on disk updates or explicit Reload calls without dropping active
// connections.
type FileReloader struct {
	certPath string
	keyPath  string

	mu          sync.Mutex
	certModTime time.Time
	certSize    int64
	keyModTime  time.Time
	keySize     int64

	current atomic.Pointer[tls.Certificate]
	nowFn   func() time.Time
}

// NewFileReloader loads the initial certificate pair from certPath and keyPath.
func NewFileReloader(certPath, keyPath string) (*FileReloader, error) {
	if certPath == "" || keyPath == "" {
		return nil, fmt.Errorf("tlsutil: both cert and key paths are required")
	}
	r := &FileReloader{
		certPath: certPath,
		keyPath:  keyPath,
		nowFn:    time.Now,
	}
	if err := r.Reload(); err != nil {
		return nil, err
	}
	return r, nil
}

// Reload parses certPath and keyPath and atomically swaps the active
// certificate. If loading fails, the previously loaded certificate stays live.
func (r *FileReloader) Reload() error {
	r.mu.Lock()
	defer r.mu.Unlock()

	certInfo, err := os.Stat(r.certPath)
	if err != nil {
		return fmt.Errorf("stat TLS cert %s: %w", r.certPath, err)
	}
	keyInfo, err := os.Stat(r.keyPath)
	if err != nil {
		return fmt.Errorf("stat TLS key %s: %w", r.keyPath, err)
	}

	cert, err := tls.LoadX509KeyPair(r.certPath, r.keyPath)
	if err != nil {
		return fmt.Errorf("load TLS key pair: %w", err)
	}
	if len(cert.Certificate) == 0 {
		return fmt.Errorf("load TLS key pair: empty certificate chain")
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return fmt.Errorf("parse leaf TLS certificate: %w", err)
	}
	now := time.Now()
	if r.nowFn != nil {
		now = r.nowFn()
	}
	if now.Before(leaf.NotBefore) {
		return fmt.Errorf("TLS certificate is not valid before %s", leaf.NotBefore.UTC().Format(time.RFC3339))
	}
	if !now.Before(leaf.NotAfter) {
		return fmt.Errorf("TLS certificate expired at %s", leaf.NotAfter.UTC().Format(time.RFC3339))
	}
	cert.Leaf = leaf

	r.current.Store(&cert)
	r.certModTime = certInfo.ModTime()
	r.certSize = certInfo.Size()
	r.keyModTime = keyInfo.ModTime()
	r.keySize = keyInfo.Size()
	return nil
}

// ReloadIfChanged checks file metadata and reloads only when either file changed.
func (r *FileReloader) ReloadIfChanged() (bool, error) {
	certInfo, err := os.Stat(r.certPath)
	if err != nil {
		return false, err
	}
	keyInfo, err := os.Stat(r.keyPath)
	if err != nil {
		return false, err
	}

	r.mu.Lock()
	unchanged := certInfo.ModTime().Equal(r.certModTime) &&
		certInfo.Size() == r.certSize &&
		keyInfo.ModTime().Equal(r.keyModTime) &&
		keyInfo.Size() == r.keySize
	r.mu.Unlock()
	if unchanged {
		return false, nil
	}
	if err := r.Reload(); err != nil {
		return false, err
	}
	return true, nil
}

// GetCertificate implements tls.Config.GetCertificate.
func (r *FileReloader) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	cert := r.current.Load()
	if cert == nil {
		return nil, fmt.Errorf("tlsutil: no certificate loaded")
	}
	return cert, nil
}

// TLSConfig returns a hardened TLS 1.2+ config backed by this reloader.
func (r *FileReloader) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion:     tls.VersionTLS12,
		GetCertificate: r.GetCertificate,
	}
}

// Watch polls certPath and keyPath until ctx is canceled, hot-reloading on change.
func (r *FileReloader) Watch(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 15 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			reloaded, err := r.ReloadIfChanged()
			if err != nil {
				log.Printf("[tls] hot-reload failed (keeping current cert): %v", err)
			} else if reloaded {
				log.Printf("[tls] hot-reloaded certificate from %s", r.certPath)
			}
		}
	}
}
