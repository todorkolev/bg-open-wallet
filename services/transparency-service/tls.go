package transparency

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// ServerTLSConfig controls TLS 1.3 mTLS termination for the transparency HTTP server.
type ServerTLSConfig struct {
	CertFile          string
	KeyFile           string
	ClientCAFile      string
	AllowedClientSANs []string
	AllowInsecureHTTP bool
}

// ServerTLSConfigFromEnv reads server TLS settings from environment variables.
func ServerTLSConfigFromEnv() ServerTLSConfig {
	var allowed []string
	if raw := strings.TrimSpace(os.Getenv("BGOW_TLS_ALLOWED_CLIENT_SANS")); raw != "" {
		for _, part := range strings.Split(raw, ",") {
			allowed = append(allowed, strings.TrimSpace(part))
		}
	}
	return ServerTLSConfig{
		CertFile:          os.Getenv("BGOW_TLS_CERT_FILE"),
		KeyFile:           os.Getenv("BGOW_TLS_KEY_FILE"),
		ClientCAFile:      os.Getenv("BGOW_TLS_CLIENT_CA_FILE"),
		AllowedClientSANs: allowed,
		AllowInsecureHTTP: os.Getenv("BGOW_ALLOW_INSECURE_HTTP") == "true",
	}
}

// BuildServerTLSConfig validates server TLS configuration and returns a TLS 1.3 mTLS config.
// When no TLS variables are set, plaintext HTTP is permitted only on loopback or when AllowInsecureHTTP is true.
func BuildServerTLSConfig(listenAddr string, cfg ServerTLSConfig) (*tls.Config, error) {
	anyTLS := cfg.CertFile != "" || cfg.KeyFile != "" || cfg.ClientCAFile != "" || len(cfg.AllowedClientSANs) > 0
	if !anyTLS {
		if isLoopbackListenAddr(listenAddr) || cfg.AllowInsecureHTTP {
			return nil, nil
		}
		return nil, errors.New("TLS configuration (BGOW_TLS_CERT_FILE, BGOW_TLS_KEY_FILE, BGOW_TLS_CLIENT_CA_FILE) is required for non-loopback listener unless BGOW_ALLOW_INSECURE_HTTP=true")
	}
	if cfg.CertFile == "" || cfg.KeyFile == "" || cfg.ClientCAFile == "" {
		return nil, errors.New("partial server TLS configuration: BGOW_TLS_CERT_FILE, BGOW_TLS_KEY_FILE, and BGOW_TLS_CLIENT_CA_FILE must all be set")
	}
	cert, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("load server TLS key pair: %w", err)
	}
	caPEM, err := os.ReadFile(cfg.ClientCAFile)
	if err != nil {
		return nil, fmt.Errorf("read server TLS client CA: %w", err)
	}
	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("invalid server TLS client CA PEM")
	}
	allowedSet := make(map[string]struct{}, len(cfg.AllowedClientSANs))
	for _, san := range cfg.AllowedClientSANs {
		if san == "" {
			return nil, errors.New("empty entry in BGOW_TLS_ALLOWED_CLIENT_SANS")
		}
		allowedSet[san] = struct{}{}
	}
	// Fail closed: a non-loopback mTLS listener must pin the exact client identities it accepts.
	// Accepting any certificate chained to the client CA would admit every workload issued by that CA.
	if len(allowedSet) == 0 && !isLoopbackListenAddr(listenAddr) {
		return nil, errors.New("BGOW_TLS_ALLOWED_CLIENT_SANS must be non-empty for a non-loopback TLS listener")
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		ClientCAs:    caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.VerifiedChains) == 0 || len(cs.VerifiedChains[0]) == 0 {
				return errors.New("missing verified client certificate chain")
			}
			if len(allowedSet) == 0 {
				return nil
			}
			leaf := cs.VerifiedChains[0][0]
			for _, uri := range leaf.URIs {
				if _, ok := allowedSet[uri.String()]; ok {
					return nil
				}
			}
			for _, dns := range leaf.DNSNames {
				if _, ok := allowedSet[dns]; ok {
					return nil
				}
			}
			return errors.New("client certificate SAN not authorized")
		},
	}, nil
}

// WitnessTLSConfig controls TLS 1.3 mTLS transport settings for calls to the witness service.
type WitnessTLSConfig struct {
	CAFile            string
	ClientCertFile    string
	ClientKeyFile     string
	AllowInsecureHTTP bool
}

// WitnessTLSConfigFromEnv reads witness client TLS settings from environment variables.
func WitnessTLSConfigFromEnv() WitnessTLSConfig {
	return WitnessTLSConfig{
		CAFile:            os.Getenv("BGOW_WITNESS_CA_FILE"),
		ClientCertFile:    os.Getenv("BGOW_WITNESS_CLIENT_CERT_FILE"),
		ClientKeyFile:     os.Getenv("BGOW_WITNESS_CLIENT_KEY_FILE"),
		AllowInsecureHTTP: os.Getenv("BGOW_ALLOW_INSECURE_HTTP") == "true",
	}
}

// NewWitnessHTTPClient creates a fail-closed HTTP client configured for TLS 1.3 (and optional mTLS) to the witness endpoint.
func NewWitnessHTTPClient(endpoint string, timeout time.Duration, cfg WitnessTLSConfig) (*http.Client, error) {
	parsed, err := url.Parse(endpoint)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, errors.New("exact witness endpoint is required")
	}
	if (cfg.ClientCertFile != "") != (cfg.ClientKeyFile != "") {
		return nil, errors.New("partial witness client mTLS configuration: BGOW_WITNESS_CLIENT_CERT_FILE and BGOW_WITNESS_CLIENT_KEY_FILE must both be set")
	}
	hasTLS := cfg.CAFile != "" || cfg.ClientCertFile != "" || cfg.ClientKeyFile != ""
	if parsed.Scheme == "http" {
		if hasTLS {
			return nil, errors.New("witness TLS configuration cannot be combined with an http:// endpoint")
		}
		if !isLoopbackHost(parsed.Hostname()) && !cfg.AllowInsecureHTTP {
			return nil, errors.New("non-loopback http:// witness endpoint requires BGOW_ALLOW_INSECURE_HTTP=true")
		}
		return &http.Client{
			Timeout:       timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}, nil
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS13}
	if cfg.CAFile != "" {
		caPEM, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, fmt.Errorf("read witness CA file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, errors.New("invalid witness CA PEM")
		}
		tlsCfg.RootCAs = pool
	}
	if cfg.ClientCertFile != "" {
		cert, err := tls.LoadX509KeyPair(cfg.ClientCertFile, cfg.ClientKeyFile)
		if err != nil {
			return nil, fmt.Errorf("load witness client certificate: %w", err)
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = tlsCfg
	return &http.Client{
		Timeout:       timeout,
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func isLoopbackListenAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	return host != "" && isLoopbackHost(host)
}
