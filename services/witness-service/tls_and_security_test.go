package witness

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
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

func generateWitnessTestPKI(t *testing.T, clientSPIFFE string) (caFile, serverCertFile, serverKeyFile, clientCertFile, clientKeyFile string) {
	t.Helper()
	dir := t.TempDir()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "witness-test-ca"},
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
		Subject:      pkix.Name{CommonName: "witness-client"},
		URIs:         []*url.URL{clientURI},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	return caFile, serverCertFile, serverKeyFile, clientCertFile, clientKeyFile
}

func TestWitnessTLS13MTLSHandshakeAndFailClosedConfig(t *testing.T) {
	allowedSPIFFE := "spiffe://bg-open-wallet.test/transparency-service"
	caFile, srvCert, srvKey, cliCert, cliKey := generateWitnessTestPKI(t, allowedSPIFFE)

	if _, err := BuildServerTLSConfig(":8080", ServerTLSConfig{}); err == nil {
		t.Fatal("non-loopback witness listener without TLS or insecure opt-in was allowed")
	}
	if _, err := BuildServerTLSConfig("127.0.0.1:8080", ServerTLSConfig{CertFile: srvCert}); err == nil {
		t.Fatal("partial witness server TLS was allowed")
	}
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
			t.Errorf("expected TLS 1.3, got %v", r.TLS)
		}
		w.WriteHeader(http.StatusOK)
	}))
	server.TLS = srvTLS
	server.StartTLS()
	defer server.Close()

	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	clientPair, err := tls.LoadX509KeyPair(cliCert, cliKey)
	if err != nil {
		t.Fatal(err)
	}
	mtlsClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:   tls.VersionTLS13,
				RootCAs:      pool,
				Certificates: []tls.Certificate{clientPair},
			},
		},
	}
	resp, err := mtlsClient.Get(server.URL)
	if err != nil {
		t.Fatalf("witness mTLS handshake failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("unexpected status %d", resp.StatusCode)
	}

	noCertClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS13,
				RootCAs:    pool,
			},
		},
	}
	if resp, err := noCertClient.Get(server.URL); err == nil {
		resp.Body.Close()
		t.Fatal("witness accepted TLS connection without client certificate")
	}
}

func TestWitnessNonLoopbackTLSRequiresAllowedClientSANs(t *testing.T) {
	allowedSPIFFE := "spiffe://bg-open-wallet.test/transparency-service"
	caFile, srvCert, srvKey, _, _ := generateWitnessTestPKI(t, allowedSPIFFE)
	base := ServerTLSConfig{CertFile: srvCert, KeyFile: srvKey, ClientCAFile: caFile}

	for _, addr := range []string{":8443", "0.0.0.0:8443", "[::]:8443", "10.0.0.5:8443", "witness:8443", "127.0.0.1", "localhost"} {
		cfg, err := BuildServerTLSConfig(addr, base)
		if err == nil || cfg != nil {
			t.Fatalf("non-loopback witness TLS listener %q without BGOW_TLS_ALLOWED_CLIENT_SANS was allowed", addr)
		}
		if !strings.Contains(err.Error(), "BGOW_TLS_ALLOWED_CLIENT_SANS") {
			t.Fatalf("unexpected error for %q: %v", addr, err)
		}
		withSANs := base
		withSANs.AllowedClientSANs = []string{allowedSPIFFE}
		if cfg, err := BuildServerTLSConfig(addr, withSANs); err != nil || cfg == nil {
			t.Fatalf("non-loopback witness TLS listener %q with pinned SANs should succeed: cfg=%v err=%v", addr, cfg, err)
		}
	}
	for _, addr := range []string{"127.0.0.1:8443", "127.0.0.2:8443", "[::1]:8443", "localhost:8443", "LOCALHOST:8443"} {
		if cfg, err := BuildServerTLSConfig(addr, base); err != nil || cfg == nil {
			t.Fatalf("loopback witness TLS listener %q without SAN pinning should remain allowed: cfg=%v err=%v", addr, cfg, err)
		}
	}
	for addr, want := range map[string]bool{
		"127.0.0.1:8443": true, "[::1]:8443": true, "localhost:8443": true, "LocalHost:0": true,
		":8443": false, "0.0.0.0:8443": false, "[::]:8443": false, "10.0.0.5:8443": false,
		"witness:8443": false, "127.0.0.1": false, "localhost": false, "": false,
	} {
		if got := isLoopbackListenAddr(addr); got != want {
			t.Fatalf("isLoopbackListenAddr(%q)=%v want %v", addr, got, want)
		}
	}
}

func TestWitnessRuntimeHandlerRejectsCaseMismatchedJSONKeys(t *testing.T) {
	fixture := newVerificationFixture(t, fixtureOptions{witnessOffset: 2 * time.Minute, durableOffset: 3 * time.Minute})
	archive, err := OpenArchive(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = archive.Close() })
	now := func() time.Time { return fixture.input.DurableAt }
	handler := NewRuntimeHandler(NewRuntimeVerifier(archive, now, testTrustPins(t, fixture.input)))

	reqWire := publicationWire(fixture.input)
	base := map[string]any{
		"manifest_base64url":             reqWire.ManifestBase64URL,
		"bundle_base64url":               reqWire.BundleBase64URL,
		"capsule_base64url":              reqWire.CapsuleBase64URL,
		"expected_bootstrap_spki_sha256": reqWire.ExpectedBootstrapSPKI,
		"durable_at":                     fixture.input.DurableAt.UTC().Format("2006-01-02T15:04:05Z"),
	}
	wrongCase := map[string]any{
		"MANIFEST_BASE64URL":             base["manifest_base64url"],
		"bundle_base64url":               base["bundle_base64url"],
		"capsule_base64url":              base["capsule_base64url"],
		"expected_bootstrap_spki_sha256": base["expected_bootstrap_spki_sha256"],
		"durable_at":                     base["durable_at"],
	}
	mixedDuplicate := map[string]any{
		"manifest_base64url":             base["manifest_base64url"],
		"MANIFEST_BASE64URL":             "YWJj",
		"bundle_base64url":               base["bundle_base64url"],
		"capsule_base64url":              base["capsule_base64url"],
		"expected_bootstrap_spki_sha256": base["expected_bootstrap_spki_sha256"],
		"durable_at":                     base["durable_at"],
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
			req := httptest.NewRequest(http.MethodPost, "/verify-and-archive", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			res := httptest.NewRecorder()
			handler.ServeHTTP(res, req)
			if res.Code != http.StatusBadRequest {
				t.Fatalf("case-mismatched key %s was accepted: HTTP %d %s", name, res.Code, res.Body.String())
			}
		})
	}
}
