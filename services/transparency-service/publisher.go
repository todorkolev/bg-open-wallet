package transparency

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	MaximumManifestBytes = 262144
	MaximumBundleBytes   = 4194304
	zeroDigest           = "0000000000000000000000000000000000000000000000000000000000000000"
)

var (
	ErrInjectedCrash = errors.New("injected publication crash")
	ErrCASConflict   = errors.New("current release head compare-and-swap conflict")
)

type CrashPoint string

const (
	CrashNone CrashPoint = ""
)

var publicationCrashPoints = func() []CrashPoint {
	var result []CrashPoint
	for _, object := range []string{"manifest", "bundle", "head", "current"} {
		for _, boundary := range []string{"write", "file-sync", "close", "rename", "directory-sync"} {
			result = append(result, CrashPoint(object+"-after-"+boundary))
		}
	}
	return result
}()

func PublicationCrashPoints() []CrashPoint {
	return append([]CrashPoint(nil), publicationCrashPoints...)
}

type VerifiedBundle struct {
	ManifestDigest string `json:"manifest_digest"`
	PreviousDigest string `json:"previous_digest"`
	Sequence       uint64 `json:"sequence"`
}

type BundleVerifier interface {
	Verify(manifest, bundle, capsule []byte, expectedBootstrapSPKI string, projectionHistory map[string][]byte, consistencyPath []string, durableAt time.Time) (VerifiedBundle, error)
}

type PublishRequest struct {
	Manifest              []byte
	Bundle                []byte
	Capsule               []byte
	ExpectedBootstrapSPKI string
	ProjectionHistory     map[string][]byte
	ConsistencyPath       []string
	CrashAt               CrashPoint
}

type Head struct {
	SchemaVersion  int    `json:"schema_version"`
	Sequence       uint64 `json:"sequence"`
	ManifestDigest string `json:"manifest_digest"`
	PreviousDigest string `json:"previous_digest"`
}

type Publisher struct {
	root     string
	verifier BundleVerifier
	now      func() time.Time
	mu       sync.Mutex
}

func OpenPublisher(root string, verifier BundleVerifier, now func() time.Time) (*Publisher, error) {
	if root == "" || !filepath.IsAbs(root) || verifier == nil || now == nil {
		return nil, errors.New("absolute root, verifier, and clock are required")
	}
	for _, directory := range []string{"manifests", "transparency/by-manifest-sha256", "heads", "journal/operational", "journal/security"} {
		if err := os.MkdirAll(filepath.Join(root, directory), 0o700); err != nil {
			return nil, err
		}
	}
	return &Publisher{root: root, verifier: verifier, now: now}, nil
}

func (p *Publisher) Publish(request PublishRequest) (Head, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(request.Manifest) == 0 || len(request.Manifest) > MaximumManifestBytes || len(request.Bundle) == 0 || len(request.Bundle) > MaximumBundleBytes {
		return Head{}, errors.New("release object exceeds size contract")
	}
	manifestDigest := digest(request.Manifest)
	if err := verifyBundlePathBinding(request.Bundle, manifestDigest); err != nil {
		return Head{}, err
	}
	if err := writeImmutableAt(p.manifestPath(manifestDigest), request.Manifest, request.CrashAt, "manifest"); err != nil {
		return Head{}, err
	}
	if err := writeImmutableAt(p.bundlePath(manifestDigest), request.Bundle, request.CrashAt, "bundle"); err != nil {
		return Head{}, err
	}
	durableAt := p.now().UTC()
	verification, err := p.verifier.Verify(request.Manifest, request.Bundle, request.Capsule, request.ExpectedBootstrapSPKI, request.ProjectionHistory, request.ConsistencyPath, durableAt)
	if err != nil {
		return Head{}, fmt.Errorf("transparency quorum verification: %w", err)
	}
	if verification.ManifestDigest != manifestDigest || requireDigest(verification.PreviousDigest) != nil {
		return Head{}, errors.New("verifier returned a different manifest identity")
	}
	current, exists, err := p.readCurrentLocked()
	if err != nil {
		return Head{}, err
	}
	if (!exists && (verification.PreviousDigest != zeroDigest || verification.Sequence != 0)) || (exists && (verification.PreviousDigest != current.ManifestDigest || verification.Sequence != current.Sequence+1)) {
		return Head{}, ErrCASConflict
	}
	head := Head{SchemaVersion: 1, Sequence: verification.Sequence, ManifestDigest: manifestDigest, PreviousDigest: verification.PreviousDigest}
	headBytes, err := marshalJCS(head)
	if err != nil {
		return Head{}, err
	}
	if err := writeImmutableAt(p.headPath(manifestDigest), headBytes, request.CrashAt, "head"); err != nil {
		return Head{}, err
	}
	current, exists, err = p.readCurrentLocked()
	if err != nil {
		return Head{}, err
	}
	if (!exists && verification.PreviousDigest != zeroDigest) || (exists && current.ManifestDigest != verification.PreviousDigest) {
		return Head{}, ErrCASConflict
	}
	if err := writeReplaceAtomicAt(filepath.Join(p.root, "current.json"), headBytes, request.CrashAt, "current"); err != nil {
		return Head{}, err
	}
	return head, nil
}

func (p *Publisher) Recover() ([]Head, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	current, exists, err := p.readCurrentLocked()
	if err != nil || !exists {
		return nil, err
	}
	chain := []Head{}
	seen := map[string]bool{}
	for {
		if seen[current.ManifestDigest] {
			return nil, errors.New("release head chain cycle")
		}
		seen[current.ManifestDigest] = true
		if err := p.validateHeadObjectsLocked(current); err != nil {
			return nil, err
		}
		chain = append(chain, current)
		if current.PreviousDigest == zeroDigest {
			break
		}
		encoded, err := os.ReadFile(p.headPath(current.PreviousDigest))
		if err != nil {
			return nil, errors.New("release head chain is incomplete")
		}
		var previous Head
		if err := decodeExactJCS(encoded, &previous); err != nil || previous.ManifestDigest != current.PreviousDigest || previous.Sequence+1 != current.Sequence {
			return nil, errors.New("release head predecessor mismatch")
		}
		current = previous
	}
	for left, right := 0, len(chain)-1; left < right; left, right = left+1, right-1 {
		chain[left], chain[right] = chain[right], chain[left]
	}
	return chain, nil
}

func (p *Publisher) Manifest(manifestDigest string) ([]byte, error) {
	if err := requireDigest(manifestDigest); err != nil {
		return nil, err
	}
	value, err := os.ReadFile(p.manifestPath(manifestDigest))
	if err != nil {
		return nil, err
	}
	if digest(value) != manifestDigest {
		return nil, errors.New("manifest retrieved under wrong digest path")
	}
	return value, nil
}

func (p *Publisher) Bundle(manifestDigest string) ([]byte, error) {
	if err := requireDigest(manifestDigest); err != nil {
		return nil, err
	}
	value, err := os.ReadFile(p.bundlePath(manifestDigest))
	if err != nil {
		return nil, err
	}
	if err := verifyBundlePathBinding(value, manifestDigest); err != nil {
		return nil, err
	}
	manifest, err := p.Manifest(manifestDigest)
	if err != nil || digest(manifest) != manifestDigest {
		return nil, errors.New("bundle has no exact manifest at its digest path")
	}
	return value, nil
}

func (p *Publisher) PurgeJournals(now time.Time) error {
	for _, policy := range []struct {
		class string
		age   time.Duration
	}{{"operational", 30 * 24 * time.Hour}, {"security", 180 * 24 * time.Hour}} {
		directory := filepath.Join(p.root, "journal", policy.class)
		entries, err := os.ReadDir(directory)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			path := filepath.Join(directory, entry.Name())
			info, err := entry.Info()
			if err != nil {
				return err
			}
			if !info.ModTime().Add(policy.age).After(now) {
				if err := os.Remove(path); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func (p *Publisher) validateHeadObjectsLocked(head Head) error {
	if head.SchemaVersion != 1 || requireDigest(head.ManifestDigest) != nil || requireDigest(head.PreviousDigest) != nil {
		return errors.New("invalid release head")
	}
	manifest, err := p.Manifest(head.ManifestDigest)
	if err != nil || digest(manifest) != head.ManifestDigest {
		return errors.New("current release head manifest missing or corrupt")
	}
	if _, err := p.Bundle(head.ManifestDigest); err != nil {
		return errors.New("current release head bundle missing, misbound, or corrupt")
	}
	return nil
}

func (p *Publisher) readCurrentLocked() (Head, bool, error) {
	encoded, err := os.ReadFile(filepath.Join(p.root, "current.json"))
	if errors.Is(err, os.ErrNotExist) {
		return Head{}, false, nil
	}
	if err != nil {
		return Head{}, false, err
	}
	var head Head
	if err := decodeExactJCS(encoded, &head); err != nil {
		return Head{}, false, err
	}
	return head, true, nil
}

func (p *Publisher) manifestPath(value string) string {
	return filepath.Join(p.root, "manifests", value+".jws")
}

func (p *Publisher) bundlePath(value string) string {
	return filepath.Join(p.root, "transparency", "by-manifest-sha256", value+".json")
}

func (p *Publisher) headPath(value string) string {
	return filepath.Join(p.root, "heads", value+".json")
}

func verifyBundlePathBinding(encoded []byte, expected string) error {
	var envelope struct {
		ManifestDigest string `json:"release_manifest_digest"`
	}
	if err := decodeJCS(encoded, &envelope); err != nil {
		return fmt.Errorf("bundle is not canonical JSON: %w", err)
	}
	if envelope.ManifestDigest != expected || requireDigest(envelope.ManifestDigest) != nil {
		return errors.New("bundle stored or retrieved under another manifest digest path")
	}
	return nil
}

func writeImmutable(path string, value []byte) error {
	return writeImmutableAt(path, value, CrashNone, "")
}

func writeImmutableAt(path string, value []byte, crashAt CrashPoint, object string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	if existing, err := os.ReadFile(path); err == nil {
		if bytes.Equal(existing, value) {
			return nil
		}
		return errors.New("immutable release object conflict")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	temporary := path + ".new-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	file, err := os.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		_ = file.Close()
		if cleanup {
			_ = os.Remove(temporary)
		}
	}()
	if _, err := file.Write(value); err != nil {
		return err
	}
	if err := injectCrash(crashAt, object, "write"); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := injectCrash(crashAt, object, "file-sync"); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := injectCrash(crashAt, object, "close"); err != nil {
		return err
	}
	if err := os.Rename(temporary, path); err != nil {
		return err
	}
	cleanup = false
	if err := injectCrash(crashAt, object, "rename"); err != nil {
		return err
	}
	if err := syncDirectory(filepath.Dir(path)); err != nil {
		return err
	}
	return injectCrash(crashAt, object, "directory-sync")
}

func writeReplaceAtomic(path string, value []byte) error {
	return writeReplaceAtomicAt(path, value, CrashNone, "")
}

func writeReplaceAtomicAt(path string, value []byte, crashAt CrashPoint, object string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	temporary := path + ".new-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	file, err := os.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		_ = file.Close()
		if cleanup {
			_ = os.Remove(temporary)
		}
	}()
	if _, err := file.Write(value); err != nil {
		return err
	}
	if err := injectCrash(crashAt, object, "write"); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := injectCrash(crashAt, object, "file-sync"); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := injectCrash(crashAt, object, "close"); err != nil {
		return err
	}
	if err := os.Rename(temporary, path); err != nil {
		return err
	}
	cleanup = false
	if err := injectCrash(crashAt, object, "rename"); err != nil {
		return err
	}
	if err := syncDirectory(filepath.Dir(path)); err != nil {
		return err
	}
	return injectCrash(crashAt, object, "directory-sync")
}

func injectCrash(actual CrashPoint, object, boundary string) error {
	if actual != CrashNone && actual == CrashPoint(object+"-after-"+boundary) {
		return ErrInjectedCrash
	}
	return nil
}

func syncDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}

func marshalJCS(value any) ([]byte, error) {
	initial, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(initial))
	decoder.UseNumber()
	var generic any
	if err := decoder.Decode(&generic); err != nil {
		return nil, err
	}
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(generic); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buffer.Bytes(), []byte{'\n'}), nil
}

func decodeExactJCS(data []byte, target any) error {
	if _, err := canonicalBytes(data); err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	return decoder.Decode(target)
}

func decodeJCS(data []byte, target any) error {
	if _, err := canonicalBytes(data); err != nil {
		return err
	}
	return json.Unmarshal(data, target)
}

func canonicalBytes(data []byte) ([]byte, error) {
	if err := rejectDuplicateMembers(data); err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, err
	}
	if decoder.Decode(new(any)) == nil {
		return nil, errors.New("trailing JSON value")
	}
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	canonical := bytes.TrimSuffix(buffer.Bytes(), []byte{'\n'})
	if !bytes.Equal(canonical, data) {
		return nil, errors.New("JSON is not exact canonical encoding")
	}
	return canonical, nil
}

func rejectDuplicateMembers(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	var walk func() error
	walk = func() error {
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		delim, ok := token.(json.Delim)
		if !ok {
			return nil
		}
		switch delim {
		case '{':
			seen := map[string]bool{}
			for decoder.More() {
				nameToken, err := decoder.Token()
				if err != nil {
					return err
				}
				name, ok := nameToken.(string)
				if !ok || seen[name] {
					return errors.New("duplicate or invalid JSON member")
				}
				seen[name] = true
				if err := walk(); err != nil {
					return err
				}
			}
			_, err = decoder.Token()
			return err
		case '[':
			for decoder.More() {
				if err := walk(); err != nil {
					return err
				}
			}
			_, err = decoder.Token()
			return err
		default:
			return errors.New("invalid JSON delimiter")
		}
	}
	return walk()
}

func requireDigest(value string) error {
	if len(value) != 64 || strings.ToLower(value) != value {
		return errors.New("digest must be lowercase SHA-256 hex")
	}
	decoded, err := hex.DecodeString(value)
	if err != nil || len(decoded) != 32 {
		return errors.New("digest must be lowercase SHA-256 hex")
	}
	return nil
}

func digest(value []byte) string {
	sum := sha256.Sum256(value)
	return hex.EncodeToString(sum[:])
}
