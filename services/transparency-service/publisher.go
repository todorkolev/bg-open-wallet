package transparency

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	releasewire "bg.openwallet/services/transparency-service/wire"
)

const (
	MaximumManifestBytes = 262144
	MaximumBundleBytes   = 4194304
	zeroDigest           = "0000000000000000000000000000000000000000000000000000000000000000"
)

var (
	ErrInjectedCrash      = errors.New("injected publication crash")
	ErrCASConflict        = errors.New("current release head compare-and-swap conflict")
	ErrReleaseRejected    = errors.New("release evidence rejected")
	ErrWitnessUnavailable = errors.New("witness unavailable")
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
	Verify(ctx context.Context, manifest, bundle, capsule []byte, expectedBootstrapSPKI string, projectionHistory map[string][]byte, consistencyPath []string, durableAt time.Time) (VerifiedBundle, error)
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
	BundleDigest   string `json:"bundle_sha256,omitempty"`
}

type Publisher struct {
	root     string
	verifier BundleVerifier
	now      func() time.Time
	mu       sync.Mutex
	lock     *os.File
}

func OpenPublisher(root string, verifier BundleVerifier, now func() time.Time) (*Publisher, error) {
	if root == "" || !filepath.IsAbs(root) || verifier == nil || now == nil {
		return nil, errors.New("absolute root, verifier, and clock are required")
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, err
	}
	lock, err := os.Open(root)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = lock.Close()
		return nil, fmt.Errorf("lock publisher root: %w", err)
	}
	objectDirectories := []string{"manifests", "transparency/by-manifest-sha256", "heads"}
	for _, directory := range append(objectDirectories, "journal/operational", "journal/security") {
		if err := os.MkdirAll(filepath.Join(root, directory), 0o700); err != nil {
			_ = lock.Close()
			return nil, err
		}
	}
	if err := syncDirectory(filepath.Join(root, "transparency")); err != nil {
		_ = lock.Close()
		return nil, err
	}
	if err := syncDirectory(root); err != nil {
		_ = lock.Close()
		return nil, err
	}
	for _, directory := range append(objectDirectories, ".") {
		if err := discardStagedObjects(filepath.Join(root, directory)); err != nil {
			_ = lock.Close()
			return nil, err
		}
	}
	return &Publisher{root: root, verifier: verifier, now: now, lock: lock}, nil
}

func discardStagedObjects(directory string) error {
	entries, err := os.ReadDir(directory)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasPrefix(entry.Name(), ".staged-") {
			if err := os.Remove(filepath.Join(directory, entry.Name())); err != nil {
				return err
			}
		}
	}
	return nil
}

func (p *Publisher) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.lock == nil {
		return nil
	}
	err := p.lock.Close()
	p.lock = nil
	return err
}

func (p *Publisher) Publish(request PublishRequest) (Head, error) {
	return p.PublishContext(context.Background(), request)
}

func (p *Publisher) PublishContext(ctx context.Context, request PublishRequest) (Head, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.lock == nil {
		return Head{}, os.ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return Head{}, err
	}
	if err := p.recoverPendingLocked(ctx); err != nil {
		return Head{}, err
	}
	return p.beginOrFinishLocked(ctx, request, time.Time{})
}

type pendingPublication struct {
	Request   PublishRequest
	DurableAt time.Time
}

func (p *Publisher) pendingPath() string { return filepath.Join(p.root, "pending.json") }

func (p *Publisher) recoverPendingLocked(ctx context.Context) error {
	encoded, err := os.ReadFile(p.pendingPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var pending pendingPublication
	if err := json.Unmarshal(encoded, &pending); err != nil {
		return err
	}
	if pending.DurableAt.IsZero() {
		return errors.New("pending publication has no durable timestamp")
	}
	// The pending record must be durable even if a previous directory sync failed.
	if err := syncDirectory(p.root); err != nil {
		return err
	}
	_, err = p.beginOrFinishLocked(ctx, pending.Request, pending.DurableAt)
	var rejection *clearedPublicationRejection
	if errors.As(err, &rejection) {
		return nil
	}
	return err
}

type clearedPublicationRejection struct{ cause error }

func (r *clearedPublicationRejection) Error() string { return r.cause.Error() }
func (r *clearedPublicationRejection) Unwrap() error { return r.cause }

func (p *Publisher) rejectPendingLocked(rejection error) error {
	if err := p.clearPendingLocked(); err != nil {
		return fmt.Errorf("clear pending publication after %v: %w", rejection, err)
	}
	return &clearedPublicationRejection{cause: rejection}
}

func (p *Publisher) clearPendingLocked() error {
	if err := os.Remove(p.pendingPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return syncDirectory(p.root)
}

func (p *Publisher) beginOrFinishLocked(ctx context.Context, request PublishRequest, durableAt time.Time) (Head, error) {
	if len(request.Manifest) == 0 || len(request.Manifest) > MaximumManifestBytes || len(request.Bundle) == 0 || len(request.Bundle) > MaximumBundleBytes {
		return Head{}, ErrReleaseRejected
	}
	manifestDigest := digest(request.Manifest)
	capsuleDigest, err := verifyBundlePathBinding(request.Bundle, manifestDigest)
	if err != nil {
		return Head{}, fmt.Errorf("%w: %v", ErrReleaseRejected, err)
	}

	current, exists, err := p.readCurrentLocked()
	if err != nil {
		return Head{}, err
	}
	var committed Head
	var found bool
	if exists {
		committed, found, err = p.committedHead(current, manifestDigest)
		if err != nil {
			return Head{}, err
		}
	}
	manifestPath, bundlePath := p.manifestPath(manifestDigest), p.bundlePath(manifestDigest)
	hasManifest, err := matchesImmutable(manifestPath, request.Manifest)
	if err != nil {
		return Head{}, err
	}
	hasBundle, err := matchesImmutable(bundlePath, request.Bundle)
	if err != nil && (found || !errors.Is(err, ErrCASConflict)) {
		return Head{}, err
	}
	if found {
		if !hasManifest || !hasBundle {
			return Head{}, errors.New("committed release objects are missing")
		}
		if capsuleDigest != digest(request.Capsule) {
			return Head{}, fmt.Errorf("%w: committed release capsule differs", ErrCASConflict)
		}
		if request.ExpectedBootstrapSPKI != "" {
			var capsule struct {
				BootstrapPin string `json:"bootstrap_signer_spki_sha256"`
			}
			if json.Unmarshal(request.Capsule, &capsule) != nil || capsule.BootstrapPin != request.ExpectedBootstrapSPKI {
				return Head{}, fmt.Errorf("%w: committed release bootstrap assertion differs", ErrReleaseRejected)
			}
		}
		if err := syncDirectory(p.root); err != nil {
			return Head{}, err
		}
		if !durableAt.IsZero() {
			if err := p.clearPendingLocked(); err != nil {
				return Head{}, err
			}
		}
		return committed, nil
	}
	// Older publishers could leave unverified bytes at the digest path. Only a
	// successful witness check can replace such bytes for an uncommitted release.

	manifestStage, err := stageObject(manifestPath, request.Manifest, request.CrashAt, "manifest")
	if err != nil {
		return Head{}, err
	}
	defer os.Remove(manifestStage)
	bundleStage, err := stageObject(bundlePath, request.Bundle, request.CrashAt, "bundle")
	if err != nil {
		return Head{}, err
	}
	defer os.Remove(bundleStage)
	if err := ctx.Err(); err != nil {
		return Head{}, err
	}
	if durableAt.IsZero() {
		durableAt = p.now().UTC()
		pending := pendingPublication{Request: request, DurableAt: durableAt}
		pending.Request.CrashAt = CrashNone
		encoded, err := json.Marshal(pending)
		if err != nil {
			return Head{}, err
		}
		if err := writeAtomicAt(p.pendingPath(), encoded, CrashNone, "pending"); err != nil {
			return Head{}, err
		}
	}
	verification, err := p.verifier.Verify(ctx, request.Manifest, request.Bundle, request.Capsule, request.ExpectedBootstrapSPKI, request.ProjectionHistory, request.ConsistencyPath, durableAt)
	if err != nil {
		if errors.Is(err, ErrReleaseRejected) || errors.Is(err, ErrCASConflict) {
			err = p.rejectPendingLocked(err)
		}
		return Head{}, fmt.Errorf("transparency quorum verification: %w", err)
	}
	if verification.ManifestDigest != manifestDigest || releasewire.RequireDigest(verification.PreviousDigest) != nil {
		return Head{}, p.rejectPendingLocked(fmt.Errorf("%w: verifier returned a different manifest identity", ErrWitnessUnavailable))
	}
	if (!exists && (verification.PreviousDigest != zeroDigest || verification.Sequence != 0)) || (exists && (verification.PreviousDigest != current.ManifestDigest || verification.Sequence != current.Sequence+1)) {
		return Head{}, p.rejectPendingLocked(ErrCASConflict)
	}
	if err := ctx.Err(); err != nil {
		return Head{}, err
	}
	// Once promotion begins, finish the commit even if the caller disconnects.
	if err := promoteReleaseObject(manifestStage, manifestPath, hasManifest, request.CrashAt, "manifest"); err != nil {
		return Head{}, err
	}
	if err := promoteReleaseObject(bundleStage, bundlePath, hasBundle, request.CrashAt, "bundle"); err != nil {
		return Head{}, err
	}
	head := Head{SchemaVersion: 1, Sequence: verification.Sequence, ManifestDigest: manifestDigest, PreviousDigest: verification.PreviousDigest, BundleDigest: digest(request.Bundle)}
	headBytes, err := releasewire.MarshalJCS(head)
	if err != nil {
		return Head{}, err
	}
	if existing, err := matchesImmutable(p.headPath(manifestDigest), headBytes); err != nil {
		return Head{}, err
	} else if existing {
		if err := syncDirectory(filepath.Dir(p.headPath(manifestDigest))); err != nil {
			return Head{}, err
		}
	} else if err := writeAtomicAt(p.headPath(manifestDigest), headBytes, request.CrashAt, "head"); err != nil {
		return Head{}, err
	}
	if err := writeAtomicAt(filepath.Join(p.root, "current.json"), headBytes, request.CrashAt, "current"); err != nil {
		return Head{}, err
	}
	return head, p.clearPendingLocked()
}

// An immutable head file can precede the current pointer after a crash.
func (p *Publisher) committedHead(current Head, manifestDigest string) (Head, bool, error) {
	if current.ManifestDigest == manifestDigest {
		return current, true, nil
	}
	target, err := p.readHead(manifestDigest)
	if errors.Is(err, os.ErrNotExist) {
		return Head{}, false, nil
	}
	if err != nil {
		return Head{}, false, err
	}
	for current.Sequence > target.Sequence {
		current, err = p.predecessor(current)
		if err != nil {
			return Head{}, false, err
		}
	}
	return current, current == target, nil
}

func (p *Publisher) readHead(manifestDigest string) (Head, error) {
	if err := releasewire.RequireDigest(manifestDigest); err != nil {
		return Head{}, err
	}
	encoded, err := os.ReadFile(p.headPath(manifestDigest))
	if err != nil {
		return Head{}, err
	}
	var head Head
	if err := decodeExactJCS(encoded, &head); err != nil {
		return Head{}, err
	}
	if head.SchemaVersion != 1 || head.ManifestDigest != manifestDigest || releasewire.RequireDigest(head.PreviousDigest) != nil {
		return Head{}, errors.New("invalid release head")
	}
	return head, nil
}

func (p *Publisher) predecessor(head Head) (Head, error) {
	previous, err := p.readHead(head.PreviousDigest)
	if err != nil || head.Sequence == 0 || previous.Sequence != head.Sequence-1 {
		return Head{}, errors.New("release head predecessor mismatch")
	}
	return previous, nil
}

func (p *Publisher) Recover() ([]Head, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.lock == nil {
		return nil, os.ErrClosed
	}
	if err := p.recoverPendingLocked(context.Background()); err != nil {
		return nil, err
	}
	current, exists, err := p.readCurrentLocked()
	if err != nil || !exists {
		return nil, err
	}
	immutableCurrent, err := p.readHead(current.ManifestDigest)
	if err != nil || immutableCurrent != current {
		return nil, errors.New("current release head does not match immutable head record")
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
			if current.Sequence != 0 {
				return nil, errors.New("release head chain truncated before sequence zero")
			}
			break
		}
		current, err = p.predecessor(current)
		if err != nil {
			return nil, err
		}
	}
	for left, right := 0, len(chain)-1; left < right; left, right = left+1, right-1 {
		chain[left], chain[right] = chain[right], chain[left]
	}
	return chain, nil
}

func (p *Publisher) Manifest(manifestDigest string) ([]byte, error) {
	if err := releasewire.RequireDigest(manifestDigest); err != nil {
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
	if err := releasewire.RequireDigest(manifestDigest); err != nil {
		return nil, err
	}
	value, err := os.ReadFile(p.bundlePath(manifestDigest))
	if err != nil {
		return nil, err
	}
	if _, err := verifyBundlePathBinding(value, manifestDigest); err != nil {
		return nil, err
	}
	manifest, err := p.Manifest(manifestDigest)
	if err != nil || digest(manifest) != manifestDigest {
		return nil, errors.New("bundle has no exact manifest at its digest path")
	}
	head, err := p.readHead(manifestDigest)
	if err != nil {
		return nil, errors.New("bundle has no committed immutable release head")
	}
	if head.BundleDigest != "" && digest(value) != head.BundleDigest {
		return nil, errors.New("bundle digest does not match immutable release head")
	}
	return value, nil
}

func (p *Publisher) PurgeJournals(now time.Time) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.lock == nil {
		return os.ErrClosed
	}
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
		if err := syncDirectory(directory); err != nil {
			return err
		}
	}
	return nil
}

func (p *Publisher) validateHeadObjectsLocked(head Head) error {
	if head.SchemaVersion != 1 || releasewire.RequireDigest(head.ManifestDigest) != nil || releasewire.RequireDigest(head.PreviousDigest) != nil {
		return errors.New("invalid release head")
	}
	manifest, err := p.Manifest(head.ManifestDigest)
	if err != nil || digest(manifest) != head.ManifestDigest {
		return errors.New("current release head manifest missing or corrupt")
	}
	if bundle, err := p.Bundle(head.ManifestDigest); err != nil {
		return errors.New("current release head bundle missing, misbound, or corrupt")
	} else if head.BundleDigest != "" && digest(bundle) != head.BundleDigest {
		return errors.New("current release head bundle digest mismatch")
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
	if head.SchemaVersion != 1 || releasewire.RequireDigest(head.ManifestDigest) != nil || releasewire.RequireDigest(head.PreviousDigest) != nil {
		return Head{}, false, errors.New("invalid current release head")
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

func verifyBundlePathBinding(encoded []byte, expected string) (string, error) {
	var envelope struct {
		ManifestDigest string `json:"release_manifest_digest"`
		CapsuleDigest  string `json:"release_verification_trust_capsule_digest"`
	}
	if err := decodeJCS(encoded, &envelope); err != nil {
		return "", fmt.Errorf("bundle is not canonical JSON: %w", err)
	}
	if envelope.ManifestDigest != expected || releasewire.RequireDigest(envelope.ManifestDigest) != nil {
		return "", errors.New("bundle stored or retrieved under another manifest digest path")
	}
	return envelope.CapsuleDigest, nil
}

func matchesImmutable(path string, value []byte) (bool, error) {
	existing, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return false, nil
	case err != nil:
		return false, err
	case !bytes.Equal(existing, value):
		return false, fmt.Errorf("%w: immutable release object conflict", ErrCASConflict)
	default:
		return true, nil
	}
}

func stageObject(path string, value []byte, crashAt CrashPoint, object string) (string, error) {
	directory := filepath.Dir(path)
	file, err := os.CreateTemp(directory, ".staged-*")
	if err != nil {
		return "", err
	}
	keep := false
	defer func() {
		if !keep {
			_ = file.Close()
			_ = os.Remove(file.Name())
		}
	}()
	if _, err := file.Write(value); err != nil {
		return "", err
	}
	if err := injectCrash(crashAt, object, "write"); err != nil {
		return "", err
	}
	if err := file.Sync(); err != nil {
		return "", err
	}
	if err := injectCrash(crashAt, object, "file-sync"); err != nil {
		return "", err
	}
	if err := file.Close(); err != nil {
		return "", err
	}
	if err := injectCrash(crashAt, object, "close"); err != nil {
		return "", err
	}
	if err := syncDirectory(directory); err != nil {
		return "", err
	}
	keep = true
	return file.Name(), nil
}

func promoteObject(temporary, path string, crashAt CrashPoint, object string) error {
	if err := os.Rename(temporary, path); err != nil {
		return err
	}
	if err := injectCrash(crashAt, object, "rename"); err != nil {
		return err
	}
	if err := syncDirectory(filepath.Dir(path)); err != nil {
		return err
	}
	return injectCrash(crashAt, object, "directory-sync")
}

func promoteReleaseObject(temporary, path string, exists bool, crashAt CrashPoint, object string) error {
	if exists {
		return syncDirectory(filepath.Dir(path))
	}
	return promoteObject(temporary, path, crashAt, object)
}

func writeAtomicAt(path string, value []byte, crashAt CrashPoint, object string) error {
	temporary, err := stageObject(path, value, crashAt, object)
	if err != nil {
		return err
	}
	defer os.Remove(temporary)
	return promoteObject(temporary, path, crashAt, object)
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

func decodeExactJCS(data []byte, target any) error {
	return releasewire.DecodeJCS(data, target, releasewire.DecodeOptions{DisallowUnknownFields: true, ScanFloat64First: true})
}

func decodeJCS(data []byte, target any) error {
	return releasewire.DecodeJCS(data, target, releasewire.DecodeOptions{ScanFloat64First: true})
}

func digest(value []byte) string {
	sum := sha256.Sum256(value)
	return hex.EncodeToString(sum[:])
}
