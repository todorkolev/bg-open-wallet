package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/spiffe/go-spiffe/v2/bundle/x509bundle"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"
	"github.com/spiffe/go-spiffe/v2/svid/x509svid"
	"github.com/spiffe/go-spiffe/v2/workloadapi"
	"github.com/spiffe/spire-plugin-sdk/pluginmain"
	keymanagerv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/plugin/server/keymanager/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const magic uint32 = 0x42474341
const maxFrame = 1024 * 1024

type credential struct {
	run, profile, audience, secret string
}

type x509Source interface {
	x509svid.Source
	x509bundle.Source
	io.Closer
}

type plugin struct {
	keymanagerv1.UnimplementedKeyManagerServer
	mu         sync.Mutex
	closed     bool
	source     x509Source
	dialSource func(context.Context, string) (x509Source, error)
}

func defaultDialSource(ctx context.Context, addr string) (x509Source, error) {
	return workloadapi.NewX509Source(ctx, workloadapi.WithClientOptions(workloadapi.WithAddr(addr)))
}

func (p *plugin) getSource(ctx context.Context) (x509Source, error) {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, errors.New("keymanager plugin closed")
	}
	if p.source != nil {
		src := p.source
		p.mu.Unlock()
		return src, nil
	}
	dial := p.dialSource
	p.mu.Unlock()

	if dial == nil {
		dial = defaultDialSource
	}
	created, err := dial(ctx, os.Getenv("BGOW_SPIFFE_SOCKET"))
	if err != nil {
		return nil, err
	}

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		_ = created.Close()
		return nil, errors.New("keymanager plugin closed")
	}
	if p.source != nil {
		existing := p.source
		p.mu.Unlock()
		_ = created.Close()
		return existing, nil
	}
	p.source = created
	p.mu.Unlock()
	return created, nil
}

func (p *plugin) Close() error {
	p.mu.Lock()
	p.closed = true
	src := p.source
	p.source = nil
	p.mu.Unlock()
	if src != nil {
		return src.Close()
	}
	return nil
}

func normalMTLSConfig(source x509Source) *tls.Config {
	broker := spiffeid.RequireFromString("spiffe://bg-open-wallet.test/ops-keys")
	config := tlsconfig.MTLSClientConfig(source, source, tlsconfig.AuthorizeID(broker))
	config.MinVersion = tls.VersionTLS13
	return config
}

func readCredential(path string) (credential, error) {
	var empty credential
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return empty, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return empty, err
	}
	if info.Mode().Perm() != 0600 || !info.Mode().IsRegular() {
		return empty, errors.New("bootstrap credential mode")
	}
	var fs syscall.Statfs_t
	if err := syscall.Fstatfs(int(f.Fd()), &fs); err != nil || fs.Type != 0x01021994 {
		return empty, errors.New("bootstrap credential is not on tmpfs")
	}
	b, err := io.ReadAll(io.LimitReader(f, 513))
	if err != nil {
		return empty, err
	}
	if len(b) > 512 {
		return empty, errors.New("bootstrap credential length")
	}
	parts := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	if len(parts) != 5 {
		return empty, errors.New("bootstrap credential shape")
	}
	expiry, err := strconv.ParseInt(parts[3], 10, 64)
	if err != nil || !time.Now().Before(time.Unix(expiry, 0)) {
		return empty, errors.New("bootstrap credential expired")
	}
	if parts[1] != "SYNTHETIC_E2E_V1" || parts[2] != "spire-keymanager" || len(parts[4]) != 64 {
		return empty, errors.New("bootstrap credential scope")
	}
	return credential{parts[0], parts[1], parts[2], parts[4]}, nil
}

func (p *plugin) connect(ctx context.Context) (net.Conn, credential, error) {
	file := os.Getenv("BGOW_BOOTSTRAP_CREDENTIAL_FILE")
	retired := os.Getenv("BGOW_BOOTSTRAP_RETIRED_MARKER")
	if file == "" || retired == "" {
		return nil, credential{}, errors.New("bootstrap paths absent")
	}
	if info, err := os.Lstat(retired); errors.Is(err, os.ErrNotExist) {
		capability, err := readCredential(file)
		if err != nil {
			return nil, credential{}, err
		} // Missing, expired or revoked never switches to the workload socket.
		pem, err := os.ReadFile(os.Getenv("BGOW_BOOTSTRAP_TLS_ROOT"))
		if err != nil {
			return nil, credential{}, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, credential{}, errors.New("bootstrap TLS root invalid")
		}
		config := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool, ServerName: "bootstrap.ops-keys"}
		conn, err := (&tls.Dialer{NetDialer: &net.Dialer{Timeout: 5 * time.Second}, Config: config}).DialContext(ctx, "tcp", os.Getenv("BGOW_CA_BOOTSTRAP_ADDRESS"))
		return conn, capability, err
	} else if err != nil {
		return nil, credential{}, err
	} else if !info.Mode().IsRegular() {
		return nil, credential{}, errors.New("bootstrap retired marker is not a regular file")
	}
	if _, err := os.Lstat(file); err == nil {
		return nil, credential{}, errors.New("retired bootstrap credential still present")
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, credential{}, err
	}
	source, err := p.getSource(ctx)
	if err != nil {
		return nil, credential{}, err
	}
	config := normalMTLSConfig(source)
	conn, err := (&tls.Dialer{NetDialer: &net.Dialer{Timeout: 5 * time.Second}, Config: config}).DialContext(ctx, "tcp", os.Getenv("BGOW_CA_NORMAL_ADDRESS"))
	return conn, credential{}, err
}

func writeUTF(w io.Writer, value string) error {
	if len(value) > 65535 {
		return errors.New("CA string too long")
	}
	if err := binary.Write(w, binary.BigEndian, uint16(len(value))); err != nil {
		return err
	}
	_, err := io.WriteString(w, value)
	return err
}

func readUTF(r io.Reader) (string, error) {
	var length uint16
	if err := binary.Read(r, binary.BigEndian, &length); err != nil {
		return "", err
	}
	b := make([]byte, length)
	_, err := io.ReadFull(r, b)
	return string(b), err
}

func writeFrame(w io.Writer, value []byte) error {
	if len(value) > maxFrame {
		return errors.New("CA frame too large")
	}
	if err := binary.Write(w, binary.BigEndian, uint32(len(value))); err != nil {
		return err
	}
	_, err := w.Write(value)
	return err
}

func readFrame(r io.Reader) ([]byte, error) {
	var length uint32
	if err := binary.Read(r, binary.BigEndian, &length); err != nil {
		return nil, err
	}
	if length > maxFrame {
		return nil, errors.New("CA response too large")
	}
	b := make([]byte, length)
	_, err := io.ReadFull(r, b)
	return b, err
}

func (p *plugin) call(ctx context.Context, op byte, keyID string, data []byte) ([]byte, string, []keyRecord, error) {
	conn, capability, err := p.connect(ctx)
	if err != nil {
		return nil, "", nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	w := bufio.NewWriter(conn)
	if err := binary.Write(w, binary.BigEndian, magic); err != nil {
		return nil, "", nil, err
	}
	for _, value := range []string{capability.run, capability.profile, capability.audience, capability.secret} {
		if err := writeUTF(w, value); err != nil {
			return nil, "", nil, err
		}
	}
	if err := w.WriteByte(op); err != nil {
		return nil, "", nil, err
	}
	if op != 3 {
		if err := writeUTF(w, keyID); err != nil {
			return nil, "", nil, err
		}
	}
	if op == 4 {
		if err := w.WriteByte(byte(keymanagerv1.HashAlgorithm_SHA256)); err != nil {
			return nil, "", nil, err
		}
		if err := writeFrame(w, data); err != nil {
			return nil, "", nil, err
		}
	}
	if err := w.Flush(); err != nil {
		return nil, "", nil, err
	}
	r := bufio.NewReader(conn)
	decision, err := r.ReadByte()
	if err != nil {
		return nil, "", nil, err
	}
	if decision != 0 {
		return nil, "", nil, status.Error(codes.PermissionDenied, "OPS-KEYS refused CA operation")
	}
	if op == 3 {
		count, err := r.ReadByte()
		if err != nil {
			return nil, "", nil, err
		}
		if count > 2 {
			return nil, "", nil, errors.New("unexpected CA key count")
		}
		var rows []keyRecord
		for range int(count) {
			id, err := readUTF(r)
			if err != nil {
				return nil, "", nil, err
			}
			pkix, err := readFrame(r)
			if err != nil {
				return nil, "", nil, err
			}
			fingerprint, err := readUTF(r)
			if err != nil {
				return nil, "", nil, err
			}
			rows = append(rows, keyRecord{id, pkix, fingerprint})
		}
		return nil, "", rows, nil
	}
	result, err := readFrame(r)
	if err != nil {
		return nil, "", nil, err
	}
	fingerprint, err := readUTF(r)
	return result, fingerprint, nil, err
}

type keyRecord struct {
	id          string
	pkix        []byte
	fingerprint string
}

func publicKey(id string, pkix []byte, fingerprint string) *keymanagerv1.PublicKey {
	return &keymanagerv1.PublicKey{Id: id, Type: keymanagerv1.KeyType_EC_P256, PkixData: pkix, Fingerprint: fingerprint}
}

func (p *plugin) GenerateKey(ctx context.Context, req *keymanagerv1.GenerateKeyRequest) (*keymanagerv1.GenerateKeyResponse, error) {
	if req.GetKeyType() != keymanagerv1.KeyType_EC_P256 {
		return nil, status.Error(codes.InvalidArgument, "only P-256 CA keys are allowed")
	}
	pkix, fingerprint, _, err := p.call(ctx, 1, req.GetKeyId(), nil)
	if err != nil {
		return nil, status.Error(codes.Unavailable, "CA key generation refused")
	}
	return &keymanagerv1.GenerateKeyResponse{PublicKey: publicKey(req.GetKeyId(), pkix, fingerprint)}, nil
}

func (p *plugin) GetPublicKey(ctx context.Context, req *keymanagerv1.GetPublicKeyRequest) (*keymanagerv1.GetPublicKeyResponse, error) {
	pkix, fingerprint, _, err := p.call(ctx, 2, req.GetKeyId(), nil)
	if err != nil {
		return nil, status.Error(codes.NotFound, "CA key unavailable")
	}
	return &keymanagerv1.GetPublicKeyResponse{PublicKey: publicKey(req.GetKeyId(), pkix, fingerprint)}, nil
}

func (p *plugin) GetPublicKeys(ctx context.Context, _ *keymanagerv1.GetPublicKeysRequest) (*keymanagerv1.GetPublicKeysResponse, error) {
	_, _, rows, err := p.call(ctx, 3, "", nil)
	if err != nil {
		return nil, status.Error(codes.Unavailable, "CA key inventory unavailable")
	}
	result := &keymanagerv1.GetPublicKeysResponse{}
	for _, row := range rows {
		result.PublicKeys = append(result.PublicKeys, publicKey(row.id, row.pkix, row.fingerprint))
	}
	return result, nil
}

func (p *plugin) SignData(ctx context.Context, req *keymanagerv1.SignDataRequest) (*keymanagerv1.SignDataResponse, error) {
	if req.GetHashAlgorithm() != keymanagerv1.HashAlgorithm_SHA256 || req.GetPssOptions() != nil {
		return nil, status.Error(codes.InvalidArgument, "only SHA-256/P-256 CA signing is allowed")
	}
	signature, fingerprint, _, err := p.call(ctx, 4, req.GetKeyId(), req.GetData())
	if err != nil {
		return nil, status.Error(codes.Unavailable, "CA signing unavailable")
	}
	return &keymanagerv1.SignDataResponse{Signature: signature, KeyFingerprint: fingerprint}, nil
}

func main() {
	p := new(plugin)
	defer p.Close()
	pluginmain.Serve(keymanagerv1.KeyManagerPluginServer(p))
}
