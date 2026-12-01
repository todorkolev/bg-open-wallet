package main

import (
	"context"
	"crypto/tls"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/spiffe/go-spiffe/v2/bundle/x509bundle"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/svid/x509svid"
)

type fakeSource struct {
	closed atomic.Int32
}

func (f *fakeSource) GetX509SVID() (*x509svid.SVID, error) {
	return nil, nil
}

func (f *fakeSource) GetX509BundleForTrustDomain(spiffeid.TrustDomain) (*x509bundle.Bundle, error) {
	return nil, nil
}

func (f *fakeSource) Close() error {
	f.closed.Add(1)
	return nil
}

func TestNormalMTLSConfigPinsTLS13(t *testing.T) {
	cfg := normalMTLSConfig(&fakeSource{})
	if cfg.MinVersion != tls.VersionTLS13 {
		t.Fatalf("expected TLS 1.3 MinVersion (%#x), got %#x", tls.VersionTLS13, cfg.MinVersion)
	}
}

func TestGetSourceDoesNotHoldLockAcrossDialAndClosesRedundantSources(t *testing.T) {
	entered := make(chan struct{}, 2)
	release := make(chan struct{})
	var created []*fakeSource
	var mu sync.Mutex

	p := &plugin{
		dialSource: func(_ context.Context, _ string) (x509Source, error) {
			entered <- struct{}{}
			<-release
			src := &fakeSource{}
			mu.Lock()
			created = append(created, src)
			mu.Unlock()
			return src, nil
		},
	}

	var wg sync.WaitGroup
	results := make([]x509Source, 2)
	errs := make([]error, 2)
	for i := range 2 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			results[idx], errs[idx] = p.getSource(context.Background())
		}(i)
	}

	// Both goroutines must enter dialSource concurrently, proving p.mu is not held across the dial.
	<-entered
	<-entered
	close(release)
	wg.Wait()

	if errs[0] != nil || errs[1] != nil {
		t.Fatalf("unexpected errors: %v", errs)
	}
	if results[0] != results[1] {
		t.Fatal("concurrent callers did not converge on the single retained source")
	}
	if len(created) != 2 {
		t.Fatalf("expected 2 dialed sources, got %d", len(created))
	}
	closedCount := created[0].closed.Load() + created[1].closed.Load()
	if closedCount != 1 {
		t.Fatalf("expected exactly 1 redundant source to be closed, got %d", closedCount)
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	if created[0].closed.Load()+created[1].closed.Load() != 2 {
		t.Fatal("plugin.Close did not close retained source")
	}
	if _, err := p.getSource(context.Background()); err == nil {
		t.Fatal("getSource succeeded after plugin.Close")
	}
}

func TestConnectUsesLstatForRetiredAndCredentialMarkers(t *testing.T) {
	dir := t.TempDir()
	realFile := filepath.Join(dir, "real")
	if err := os.WriteFile(realFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	retiredLink := filepath.Join(dir, "retired-link")
	if err := os.Symlink(realFile, retiredLink); err != nil {
		t.Fatal(err)
	}
	credFile := filepath.Join(dir, "cred")

	t.Setenv("BGOW_BOOTSTRAP_RETIRED_MARKER", retiredLink)
	t.Setenv("BGOW_BOOTSTRAP_CREDENTIAL_FILE", credFile)
	p := &plugin{}
	if _, _, err := p.connect(context.Background()); err == nil || err.Error() != "bootstrap retired marker is not a regular file" {
		t.Fatalf("expected symlink retired marker to be rejected, got %v", err)
	}

	// Regular retired marker + dangling symlink credential file must be rejected by os.Lstat.
	retiredRegular := filepath.Join(dir, "retired-regular")
	if err := os.WriteFile(retiredRegular, []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}
	danglingCred := filepath.Join(dir, "dangling-cred")
	if err := os.Symlink(filepath.Join(dir, "nonexistent"), danglingCred); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BGOW_BOOTSTRAP_RETIRED_MARKER", retiredRegular)
	t.Setenv("BGOW_BOOTSTRAP_CREDENTIAL_FILE", danglingCred)
	if _, _, err := p.connect(context.Background()); err == nil || err.Error() != "retired bootstrap credential still present" {
		t.Fatalf("expected dangling symlink credential to be detected by Lstat, got %v", err)
	}
}
