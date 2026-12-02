package witness

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
)

// ServerTLSConfig controls TLS 1.3 mTLS termination for the witness HTTP server.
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

func isLoopbackListenAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil || host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
