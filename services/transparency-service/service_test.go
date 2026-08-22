package transparency

import (
	"bytes"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type verifierStub struct {
	sequences map[string]uint64
	previous  map[string]string
	reject    error
}

func (v verifierStub) Verify(manifest, bundle, capsule []byte, expectedBootstrapSPKI string, projectionHistory map[string][]byte, consistencyPath []string, durableAt time.Time) (VerifiedBundle, error) {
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
			reopened, openErr := OpenPublisher(publisher.root, verifier, testClock)
			if openErr != nil {
				t.Fatal(openErr)
			}
			chain, err := reopened.Recover()
			if err != nil {
				t.Fatalf("recovery left an incomplete current head: %v", err)
			}
			expectedLength := 1
			expectedDigest := priorDigest
			if crashPoint == "current-after-rename" || crashPoint == "current-after-directory-sync" {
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
	body, err := marshalJCS(wire)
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
	return publisher
}

func testClock() time.Time { return time.Date(2026, 8, 22, 12, 0, 0, 0, time.UTC) }

func bundleFor(t *testing.T, manifestDigest string) []byte {
	t.Helper()
	encoded, err := marshalJCS(map[string]any{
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
