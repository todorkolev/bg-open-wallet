package transparency

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func generateTestPKI(t *testing.T, clientSPIFFE string) (caFile, serverCertFile, serverKeyFile, clientCertFile, clientKeyFile string) {
	t.Helper()
	dir := t.TempDir()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caFile = filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600); err != nil {
		t.Fatal(err)
	}

	writeLeaf := func(name string, tmpl *x509.Certificate) (string, string) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		keyDER, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		certPath := filepath.Join(dir, name+".pem")
		keyPath := filepath.Join(dir, name+".key")
		if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
			t.Fatal(err)
		}
		return certPath, keyPath
	}

	serverCertFile, serverKeyFile = writeLeaf("server", &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})

	clientURI, err := url.Parse(clientSPIFFE)
	if err != nil {
		t.Fatal(err)
	}
	clientCertFile, clientKeyFile = writeLeaf("client", &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "transparency-client"},
		URIs:         []*url.URL{clientURI},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	return caFile, serverCertFile, serverKeyFile, clientCertFile, clientKeyFile
}

func TestTLS13MTLSHandshakeAndFailClosedConfig(t *testing.T) {
	allowedSPIFFE := "spiffe://bg-open-wallet.test/transparency-service"
	caFile, srvCert, srvKey, cliCert, cliKey := generateTestPKI(t, allowedSPIFFE)

	// Fail-closed server TLS config checks.
	if _, err := BuildServerTLSConfig(":8080", ServerTLSConfig{}); err == nil {
		t.Fatal("non-loopback listener without TLS or insecure opt-in was allowed")
	}
	if _, err := BuildServerTLSConfig("127.0.0.1:8080", ServerTLSConfig{CertFile: srvCert}); err == nil {
		t.Fatal("partial server TLS (cert only) was allowed")
	}
	if _, err := BuildServerTLSConfig("127.0.0.1:8080", ServerTLSConfig{CertFile: srvCert, KeyFile: srvKey}); err == nil {
		t.Fatal("partial server TLS (missing client CA) was allowed")
	}
	if cfg, err := BuildServerTLSConfig("127.0.0.1:8080", ServerTLSConfig{}); err != nil || cfg != nil {
		t.Fatalf("loopback listener without TLS should succeed: cfg=%v err=%v", cfg, err)
	}

	// Fail-closed witness client config checks.
	if _, err := NewWitnessHTTPClient("http://witness:8080", time.Second, WitnessTLSConfig{}); err == nil {
		t.Fatal("non-loopback http:// witness endpoint without insecure opt-in was allowed")
	}
	if _, err := NewWitnessHTTPClient("https://witness:8443", time.Second, WitnessTLSConfig{ClientCertFile: cliCert}); err == nil {
		t.Fatal("partial witness client mTLS (cert without key) was allowed")
	}
	if _, err := NewWitnessHTTPClient("http://127.0.0.1:8080", time.Second, WitnessTLSConfig{CAFile: caFile}); err == nil {
		t.Fatal("witness TLS CA combined with http:// was allowed")
	}
	if _, err := NewWitnessClient("http://witness:8080", http.DefaultClient); err == nil {
		t.Fatal("NewWitnessClient allowed non-loopback http:// without BGOW_ALLOW_INSECURE_HTTP=true")
	}

	// Live TLS 1.3 mTLS handshake test.
	srvTLS, err := BuildServerTLSConfig("127.0.0.1:0", ServerTLSConfig{
		CertFile:          srvCert,
		KeyFile:           srvKey,
		ClientCAFile:      caFile,
		AllowedClientSANs: []string{allowedSPIFFE},
	})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 {
			t.Errorf("expected TLS 1.3 connection, got %v", r.TLS)
		}
		w.WriteHeader(http.StatusOK)
	}))
	server.TLS = srvTLS
	server.StartTLS()
	defer server.Close()

	// Authorized mTLS client succeeds.
	cli, err := NewWitnessHTTPClient(server.URL, 5*time.Second, WitnessTLSConfig{
		CAFile:         caFile,
		ClientCertFile: cliCert,
		ClientKeyFile:  cliKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := cli.Get(server.URL)
	if err != nil {
		t.Fatalf("authorized TLS 1.3 mTLS handshake failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("unexpected status %d", resp.StatusCode)
	}

	// Client without client cert fails mTLS handshake.
	noCertCli, err := NewWitnessHTTPClient(server.URL, 5*time.Second, WitnessTLSConfig{CAFile: caFile})
	if err != nil {
		t.Fatal(err)
	}
	if resp, err := noCertCli.Get(server.URL); err == nil {
		resp.Body.Close()
		t.Fatal("server accepted client without client certificate")
	}

	// Server rejecting unauthorized client SAN.
	restrictedTLS, err := BuildServerTLSConfig("127.0.0.1:0", ServerTLSConfig{
		CertFile:          srvCert,
		KeyFile:           srvKey,
		ClientCAFile:      caFile,
		AllowedClientSANs: []string{"spiffe://bg-open-wallet.test/other-service"},
	})
	if err != nil {
		t.Fatal(err)
	}
	restrictedServer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	restrictedServer.TLS = restrictedTLS
	restrictedServer.StartTLS()
	defer restrictedServer.Close()

	if resp, err := cli.Get(restrictedServer.URL); err == nil {
		resp.Body.Close()
		t.Fatal("server accepted client certificate with unauthorized SPIFFE SAN")
	}
}

func TestNonLoopbackTLSRequiresAllowedClientSANs(t *testing.T) {
	allowedSPIFFE := "spiffe://bg-open-wallet.test/transparency-service"
	caFile, srvCert, srvKey, _, _ := generateTestPKI(t, allowedSPIFFE)
	base := ServerTLSConfig{CertFile: srvCert, KeyFile: srvKey, ClientCAFile: caFile}

	for _, addr := range []string{":8443", "0.0.0.0:8443", "[::]:8443", "10.0.0.5:8443", "transparency:8443"} {
		cfg, err := BuildServerTLSConfig(addr, base)
		if err == nil || cfg != nil {
			t.Fatalf("non-loopback TLS listener %q without BGOW_TLS_ALLOWED_CLIENT_SANS was allowed", addr)
		}
		if !strings.Contains(err.Error(), "BGOW_TLS_ALLOWED_CLIENT_SANS") {
			t.Fatalf("unexpected error for %q: %v", addr, err)
		}
		withSANs := base
		withSANs.AllowedClientSANs = []string{allowedSPIFFE}
		if cfg, err := BuildServerTLSConfig(addr, withSANs); err != nil || cfg == nil {
			t.Fatalf("non-loopback TLS listener %q with pinned SANs should succeed: cfg=%v err=%v", addr, cfg, err)
		}
	}
	for _, addr := range []string{"127.0.0.1:8443", "[::1]:8443", "localhost:8443"} {
		if cfg, err := BuildServerTLSConfig(addr, base); err != nil || cfg == nil {
			t.Fatalf("loopback TLS listener %q without SAN pinning should remain allowed: cfg=%v err=%v", addr, cfg, err)
		}
	}
}

type mismatchOnceVerifier struct {
	mismatchFirst bool
	calls         int
}

func (v *mismatchOnceVerifier) Verify(_ context.Context, manifest, _, _ []byte, _ string, _ map[string][]byte, _ []string, _ time.Time) (VerifiedBundle, error) {
	v.calls++
	if v.mismatchFirst && v.calls == 1 {
		return VerifiedBundle{
			ManifestDigest: digest([]byte("wrong-manifest-digest")),
			PreviousDigest: zeroDigest,
			Sequence:       0,
		}, nil
	}
	return VerifiedBundle{
		ManifestDigest: digest(manifest),
		PreviousDigest: zeroDigest,
		Sequence:       0,
	}, nil
}

func TestVerifierDigestMismatchClearsPendingAndDoesNotWedgePublisher(t *testing.T) {
	verifier := &mismatchOnceVerifier{mismatchFirst: true}
	publisher := openTestPublisher(t, verifier)

	first := []byte("manifest-mismatched")
	second := []byte("manifest-clean")

	_, err := publisher.Publish(PublishRequest{
		Manifest: first,
		Bundle:   bundleFor(t, digest(first)),
		Capsule:  []byte("capsule"),
	})
	if !errors.Is(err, ErrWitnessUnavailable) {
		t.Fatalf("expected ErrWitnessUnavailable on digest mismatch, got %v", err)
	}
	if _, statErr := os.Stat(publisher.pendingPath()); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("pending.json remained on disk after verifier identity mismatch: %v", statErr)
	}

	head, err := publisher.Publish(PublishRequest{
		Manifest: second,
		Bundle:   bundleFor(t, digest(second)),
		Capsule:  []byte("capsule"),
	})
	if err != nil || head.ManifestDigest != digest(second) {
		t.Fatalf("subsequent publish wedged after verifier identity mismatch: head=%+v err=%v", head, err)
	}
}

func TestRuntimeHandlerRejectsCaseMismatchedJSONKeys(t *testing.T) {
	manifest := []byte("case-test-manifest")
	manifestDigest := digest(manifest)
	publisher := openTestPublisher(t, verifierStub{sequences: map[string]uint64{manifestDigest: 0}})
	handler := NewRuntimeHandler(publisher)

	valid := map[string]any{
		"manifest_base64url":             base64.RawURLEncoding.EncodeToString(manifest),
		"bundle_base64url":               base64.RawURLEncoding.EncodeToString(bundleFor(t, manifestDigest)),
		"capsule_base64url":              base64.RawURLEncoding.EncodeToString([]byte("capsule")),
		"expected_bootstrap_spki_sha256": digest([]byte("pin")),
	}
	wrongCase := map[string]any{
		"MANIFEST_BASE64URL":             valid["manifest_base64url"],
		"bundle_base64url":               valid["bundle_base64url"],
		"capsule_base64url":              valid["capsule_base64url"],
		"expected_bootstrap_spki_sha256": valid["expected_bootstrap_spki_sha256"],
	}
	mixedDuplicate := map[string]any{
		"manifest_base64url":             valid["manifest_base64url"],
		"MANIFEST_BASE64URL":             base64.RawURLEncoding.EncodeToString([]byte("override")),
		"bundle_base64url":               valid["bundle_base64url"],
		"capsule_base64url":              valid["capsule_base64url"],
		"expected_bootstrap_spki_sha256": valid["expected_bootstrap_spki_sha256"],
	}

	for name, payload := range map[string]map[string]any{
		"wrong_case":      wrongCase,
		"mixed_duplicate": mixedDuplicate,
	} {
		t.Run(name, func(t *testing.T) {
			body, err := json.Marshal(payload)
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest(http.MethodPost, "/release", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			res := httptest.NewRecorder()
			handler.ServeHTTP(res, req)
			if res.Code != http.StatusBadRequest {
				t.Fatalf("case-mismatched key %s was accepted: HTTP %d %s", name, res.Code, res.Body.String())
			}
		})
	}
}
