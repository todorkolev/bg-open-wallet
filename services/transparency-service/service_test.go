package transparency

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	releasewire "bg.openwallet/services/transparency-service/wire"
)

type verifierStub struct {
	sequences map[string]uint64
	previous  map[string]string
	reject    error
}

func TestPublishContinuesAfterTerminalPendingRejection(t *testing.T) {
	for _, terminalStatus := range []int{http.StatusBadRequest, http.StatusConflict} {
		t.Run(strconv.Itoa(terminalStatus), func(t *testing.T) {
			prior := []byte("pending manifest A")
			next := []byte("incoming manifest B")
			request := func(manifest []byte) PublishRequest {
				return PublishRequest{Manifest: manifest, Bundle: bundleFor(t, digest(manifest)), Capsule: []byte("capsule")}
			}
			var priorStatus, nextCalls atomic.Int32
			priorStatus.Store(http.StatusServiceUnavailable)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var input PublishHTTPRequest
				if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
					t.Error(err)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				switch input.ManifestBase64URL {
				case base64.RawURLEncoding.EncodeToString(prior):
					w.WriteHeader(int(priorStatus.Load()))
				case base64.RawURLEncoding.EncodeToString(next):
					nextCalls.Add(1)
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{"manifest_digest": digest(next), "previous_digest": zeroDigest, "sequence": 0})
				default:
					t.Error("unexpected manifest")
					w.WriteHeader(http.StatusBadRequest)
				}
			}))
			defer server.Close()
			client, err := NewWitnessClient(server.URL, server.Client())
			if err != nil {
				t.Fatal(err)
			}
			publisher := openTestPublisher(t, client)
			if _, err := publisher.Publish(request(prior)); !errors.Is(err, ErrWitnessUnavailable) {
				t.Fatalf("expected pending A after witness outage: %v", err)
			}
			if _, err := publisher.Publish(request(next)); !errors.Is(err, ErrWitnessUnavailable) || nextCalls.Load() != 0 {
				t.Fatalf("B must wait during incomplete recovery: %v, B calls %d", err, nextCalls.Load())
			}
			if err := publisher.Close(); err != nil {
				t.Fatal(err)
			}
			publisher, err = OpenPublisher(publisher.root, client, testClock)
			if err != nil {
				t.Fatal(err)
			}
			defer publisher.Close()
			priorStatus.Store(int32(terminalStatus))
			head, err := publisher.Publish(request(next))
			if err != nil || head.ManifestDigest != digest(next) || nextCalls.Load() != 1 {
				t.Fatalf("B must be verified and committed on the first call: %+v, %v, B calls %d", head, err, nextCalls.Load())
			}
			if _, err := os.Stat(publisher.pendingPath()); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("pending publication survived terminal rejection and commit: %v", err)
			}
			if _, err := os.Stat(publisher.manifestPath(digest(prior))); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("rejected A was published: %v", err)
			}
		})
	}
}

func (v verifierStub) Verify(_ context.Context, manifest, bundle, capsule []byte, expectedBootstrapSPKI string, projectionHistory map[string][]byte, consistencyPath []string, durableAt time.Time) (VerifiedBundle, error) {
	if v.reject != nil {
		return VerifiedBundle{}, v.reject
	}
	manifestDigest := digest(manifest)
	sequence, ok := v.sequences[manifestDigest]
	if !ok {
		return VerifiedBundle{}, errors.New("unknown manifest fixture")
	}
	previous := zeroDigest
	if sequence > 0 {
		previous = v.previous[manifestDigest]
	}
	return VerifiedBundle{ManifestDigest: manifestDigest, PreviousDigest: previous, Sequence: sequence}, nil
}

func TestAcceptanceCriterion1DigestAddressedBundleStorage(t *testing.T) {
	manifest := []byte("exact-compact-manifest-jws")
	manifestDigest := digest(manifest)
	otherManifest := []byte("different-compact-manifest-jws")
	otherDigest := digest(otherManifest)
	bundle := bundleFor(t, manifestDigest)
	publisher := openTestPublisher(t, verifierStub{sequences: map[string]uint64{manifestDigest: 0, otherDigest: 1}, previous: map[string]string{otherDigest: manifestDigest}})
	if _, err := publisher.Publish(PublishRequest{Manifest: manifest, Bundle: bundle, Capsule: []byte("capsule")}); err != nil {
		t.Fatal(err)
	}
	if stored, err := publisher.Bundle(manifestDigest); err != nil || string(stored) != string(bundle) {
		t.Fatalf("exact bundle retrieval failed: %v", err)
	}

	t.Run("store under another digest path", func(t *testing.T) {
		if _, err := publisher.Publish(PublishRequest{Manifest: otherManifest, Bundle: bundle, Capsule: []byte("capsule")}); err == nil {
			t.Fatal("bundle was stored under a manifest digest other than its own")
		}
	})
	t.Run("retrieve from another digest path", func(t *testing.T) {
		wrongManifest := []byte("wrong-path-manifest")
		wrongDigest := digest(wrongManifest)
		wrongPath := publisher.bundlePath(wrongDigest)
		if err := os.WriteFile(wrongPath, bundle, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(publisher.manifestPath(wrongDigest), wrongManifest, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := publisher.Bundle(wrongDigest); err == nil {
			t.Fatal("bundle retrieved from a manifest digest path other than its own")
		}
	})
	t.Run("all digest paths enforce canonical lowercase SHA-256", func(t *testing.T) {
		if _, err := publisher.Bundle("ABC"); err == nil {
			t.Fatal("non-canonical digest path accepted")
		}
	})
}

func TestAcceptanceCriterion2DurableQuorumCASAndCrashRecovery(t *testing.T) {
	crashPoints := PublicationCrashPoints()
	if len(crashPoints) != 20 {
		t.Fatalf("publication boundary inventory changed: %d", len(crashPoints))
	}
	for _, crashPoint := range crashPoints {
		t.Run(string(crashPoint), func(t *testing.T) {
			priorManifest := []byte("manifest-prior-" + string(crashPoint))
			newManifest := []byte("manifest-new-" + string(crashPoint))
			priorDigest := digest(priorManifest)
			newDigest := digest(newManifest)
			verifier := verifierStub{sequences: map[string]uint64{priorDigest: 0, newDigest: 1}, previous: map[string]string{newDigest: priorDigest}}
			publisher := openTestPublisher(t, verifier)
			if _, err := publisher.Publish(PublishRequest{Manifest: priorManifest, Bundle: bundleFor(t, priorDigest), Capsule: []byte("capsule")}); err != nil {
				t.Fatal(err)
			}
			_, err := publisher.Publish(PublishRequest{Manifest: newManifest, Bundle: bundleFor(t, newDigest), Capsule: []byte("capsule"), CrashAt: crashPoint})
			if !errors.Is(err, ErrInjectedCrash) {
				t.Fatalf("crash point was not injected: %v", err)
			}
			if err := publisher.Close(); err != nil {
				t.Fatal(err)
			}
			reopened, openErr := OpenPublisher(publisher.root, verifier, testClock)
			if openErr != nil {
				t.Fatal(openErr)
			}
			t.Cleanup(func() { _ = reopened.Close() })
			chain, err := reopened.Recover()
			if err != nil {
				t.Fatalf("recovery left an incomplete current head: %v", err)
			}
			expectedLength := 1
			expectedDigest := priorDigest
			if crashPoint != "manifest-after-write" && crashPoint != "manifest-after-file-sync" &&
				crashPoint != "manifest-after-close" && crashPoint != "bundle-after-write" &&
				crashPoint != "bundle-after-file-sync" && crashPoint != "bundle-after-close" {
				expectedLength = 2
				expectedDigest = newDigest
			}
			if len(chain) != expectedLength || chain[len(chain)-1].ManifestDigest != expectedDigest {
				t.Fatalf("recovery selected neither complete prior nor complete new head: %+v", chain)
			}
			if _, err := reopened.Manifest(expectedDigest); err != nil {
				t.Fatalf("recovered current manifest unavailable: %v", err)
			}
			if _, err := reopened.Bundle(expectedDigest); err != nil {
				t.Fatalf("recovered current bundle unavailable: %v", err)
			}
		})
	}

	t.Run("verifier failure has no publication bypass", func(t *testing.T) {
		manifest := []byte("blocked-by-verifier")
		manifestDigest := digest(manifest)
		publisher := openTestPublisher(t, verifierStub{sequences: map[string]uint64{manifestDigest: 0}, reject: errors.New("witness verification failed")})
		if _, err := publisher.Publish(PublishRequest{Manifest: manifest, Bundle: bundleFor(t, manifestDigest), Capsule: []byte("capsule")}); err == nil {
			t.Fatal("release advanced after verifier failure")
		}
		if _, err := os.Stat(filepath.Join(publisher.root, "current.json")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("failed verification published a current head: %v", err)
		}
	})

	t.Run("compare and swap has no overwrite bypass", func(t *testing.T) {
		manifest := []byte("cas-genesis")
		manifestDigest := digest(manifest)
		stale := []byte("stale")
		staleDigest := digest(stale)
		publisher := openTestPublisher(t, verifierStub{sequences: map[string]uint64{manifestDigest: 0, staleDigest: 1}, previous: map[string]string{staleDigest: zeroDigest}})
		if _, err := publisher.Publish(PublishRequest{Manifest: manifest, Bundle: bundleFor(t, manifestDigest), Capsule: []byte("capsule")}); err != nil {
			t.Fatal(err)
		}
		if _, err := publisher.Publish(PublishRequest{Manifest: stale, Bundle: bundleFor(t, staleDigest), Capsule: []byte("capsule")}); !errors.Is(err, ErrCASConflict) {
			t.Fatalf("stale publisher did not fail CAS: %v", err)
		}
	})
}

func TestAcceptanceCriterion4IdentityAdjacentAllowlistNoCall(t *testing.T) {
	disabled := []string{
		"wallet_attestation",
		"wallet_unit_attestation",
		"pid_issuance_commit",
		"uep_event_commit",
		"qes_event_commit",
		"qseal_event_commit",
		"future_identity_event",
	}
	for _, eventType := range disabled {
		t.Run(eventType, func(t *testing.T) {
			preparations, calls := 0, 0
			prepare := func() (ReleaseCommitment, error) {
				preparations++
				return ReleaseCommitment{}, nil
			}
			sink := countingSink{calls: &calls}
			if err := Submit(eventType, prepare, sink); !errors.Is(err, ErrEventDisabled) {
				t.Fatalf("disabled event did not reject: %v", err)
			}
			if err := Retry(eventType, prepare, sink); !errors.Is(err, ErrEventDisabled) {
				t.Fatalf("disabled retry did not reject: %v", err)
			}
			if preparations != 0 || calls != 0 {
				t.Fatalf("disabled type reached preparation/queue/call: preparations=%d calls=%d", preparations, calls)
			}
		})
	}
	preparations, calls := 0, 0
	manifestDigest := digest([]byte("release"))
	prepare := func() (ReleaseCommitment, error) {
		preparations++
		return ReleaseCommitment{ManifestDigest: manifestDigest, ProvenanceURI: "https://build.bg-open-wallet.test/objects/sha256/" + manifestDigest, ProvenanceDigest: digest([]byte("provenance")), PolicyVersion: "v1", IssuerOrServiceID: "OPS-PLATFORM"}, nil
	}
	if err := Submit(ReleaseEventType, prepare, countingSink{calls: &calls}); err != nil {
		t.Fatal(err)
	}
	if preparations != 1 || calls != 1 {
		t.Fatalf("release allowlist path did not execute exactly once: preparations=%d calls=%d", preparations, calls)
	}
}

func TestProductionRuntimeWiresHTTPToPublisher(t *testing.T) {
	manifest := []byte("runtime-manifest")
	manifestDigest := digest(manifest)
	publisher := openTestPublisher(t, verifierStub{sequences: map[string]uint64{manifestDigest: 0}})
	wire := PublishHTTPRequest{ManifestBase64URL: base64.RawURLEncoding.EncodeToString(manifest), BundleBase64URL: base64.RawURLEncoding.EncodeToString(bundleFor(t, manifestDigest)), CapsuleBase64URL: base64.RawURLEncoding.EncodeToString([]byte("capsule")), ExpectedBootstrapSPKI: digest([]byte("external-pin")), ProjectionHistory: map[string]string{}, ConsistencyPath: []string{}}
	body, err := releasewire.MarshalJCS(wire)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/release", bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	NewRuntimeHandler(publisher).ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("production transparency path rejected valid release: %d %s", response.Code, response.Body.String())
	}
	chain, err := publisher.Recover()
	if err != nil || len(chain) != 1 || chain[0].ManifestDigest != manifestDigest {
		t.Fatalf("production HTTP path did not publish exact verified head: %+v %v", chain, err)
	}
}

func TestRuntimeAcceptsMaximumBundleAndSurfacesLocalIO(t *testing.T) {
	manifest := []byte("maximum-runtime-manifest")
	manifestDigest := digest(manifest)
	publisher := openTestPublisher(t, verifierStub{sequences: map[string]uint64{manifestDigest: 0}})
	prefix := `{"padding":"`
	suffix := `","release_manifest_digest":"` + manifestDigest + `"}`
	bundle := append([]byte(prefix), bytes.Repeat([]byte{'x'}, MaximumBundleBytes-len(prefix)-len(suffix))...)
	bundle = append(bundle, suffix...)
	wire := PublishHTTPRequest{
		ManifestBase64URL:     base64.RawURLEncoding.EncodeToString(manifest),
		BundleBase64URL:       base64.RawURLEncoding.EncodeToString(bundle),
		CapsuleBase64URL:      base64.RawURLEncoding.EncodeToString([]byte("capsule")),
		ExpectedBootstrapSPKI: digest([]byte("pin")),
	}
	body, err := releasewire.MarshalJCS(wire)
	if err != nil {
		t.Fatal(err)
	}
	handler := NewRuntimeHandler(publisher)
	probe := httptest.NewRecorder()
	handler.ServeHTTP(probe, httptest.NewRequest(http.MethodGet, "/release", nil))
	if probe.Code != http.StatusBadRequest || probe.Body.String() != "request rejected\n" {
		t.Fatalf("unexpected invalid probe response: %d %q", probe.Code, probe.Body.String())
	}
	post := func(want int) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/release", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, req)
		if res.Code != want {
			t.Fatalf("got HTTP %d want %d: %s", res.Code, want, res.Body)
		}
	}

	blocked := publisher.manifestPath(manifestDigest)
	if err := os.Mkdir(blocked, 0o700); err != nil {
		t.Fatal(err)
	}
	post(http.StatusInternalServerError)
	if err := os.Remove(blocked); err != nil {
		t.Fatal(err)
	}
	post(http.StatusOK)
}

func TestRuntimeCancellationReachesWitnessAndLeavesNoPublication(t *testing.T) {
	witnessStarted := make(chan struct{})
	witnessCanceled := make(chan struct{})
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		// Consume the request before waiting for the HTTP transport to observe cancellation.
		if _, err := io.Copy(io.Discard, req.Body); err != nil {
			return
		}
		close(witnessStarted)
		select {
		case <-req.Context().Done():
			close(witnessCanceled)
		case <-release:
		}
	}))
	t.Cleanup(server.Close)
	defer close(release)
	client, err := NewWitnessClient(server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	publisher := openTestPublisher(t, client)
	manifest := []byte("canceled-runtime-manifest")
	manifestDigest := digest(manifest)
	body, err := releasewire.MarshalJCS(PublishHTTPRequest{
		ManifestBase64URL:     base64.RawURLEncoding.EncodeToString(manifest),
		BundleBase64URL:       base64.RawURLEncoding.EncodeToString(bundleFor(t, manifestDigest)),
		CapsuleBase64URL:      base64.RawURLEncoding.EncodeToString([]byte("capsule")),
		ExpectedBootstrapSPKI: digest([]byte("pin")),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/release", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	done := make(chan struct{})
	go func() {
		defer close(done)
		NewRuntimeHandler(publisher).ServeHTTP(httptest.NewRecorder(), req)
	}()
	select {
	case <-witnessStarted:
	case <-ctx.Done():
		t.Fatal("witness did not receive verification")
	}
	cancel()
	for _, finished := range []<-chan struct{}{witnessCanceled, done} {
		select {
		case <-finished:
		case <-time.After(3 * time.Second):
			t.Fatal("HTTP cancellation did not reach the witness")
		}
	}
	if _, err := publisher.Bundle(manifestDigest); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("canceled publication made its bundle visible: %v", err)
	}
}

type countingSink struct {
	calls *int
}

func (s countingSink) CommitRelease(ReleaseCommitment) error {
	*s.calls++
	return nil
}

func openTestPublisher(t *testing.T, verifier BundleVerifier) *Publisher {
	t.Helper()
	publisher, err := OpenPublisher(t.TempDir(), verifier, testClock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = publisher.Close() })
	return publisher
}

func testClock() time.Time { return time.Date(2026, 8, 22, 12, 0, 0, 0, time.UTC) }

func bundleFor(t *testing.T, manifestDigest string) []byte {
	t.Helper()
	encoded, err := releasewire.MarshalJCS(map[string]any{
		"checkpoint_binding_jws":                    "checkpoint",
		"checkpoint_note_base64url":                 "bm90ZQ",
		"inclusion_proof_jcs_base64url":             "e30",
		"profile_id":                                "onboarding-synthetic-v1",
		"release_manifest_digest":                   manifestDigest,
		"release_verification_trust_capsule_digest": digest([]byte("capsule")),
		"run_id":         "MDEyMzQ1Njc4OWFiY2RlZg",
		"schema_version": 1,
		"witnesses":      []any{},
	})
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}
