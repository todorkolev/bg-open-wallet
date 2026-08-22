package witness

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	transparency "bg.openwallet/services/transparency-service"
)

type fixtureOptions struct {
	witnessOffset        time.Duration
	durableOffset        time.Duration
	reuseWitnessKey      bool
	externalState        KeyState
	wrongOrigin          bool
	extraManifestField   bool
	extraCapsuleField    bool
	sequence             uint64
	predecessorArtifact  *ArtifactIdentity
	predecessorArtifacts []ArtifactIdentity
	predecessorMutations []func(map[string]any)
	mutateManifest       func(map[string]any)
}

type verificationFixture struct {
	input             VerifyInput
	predecessorInputs []VerifyInput
}

const zeroDigestForTest = "0000000000000000000000000000000000000000000000000000000000000000"

func TestAcceptanceCriterion1ExactBundleAndQuorum(t *testing.T) {
	valid := newVerificationFixture(t, fixtureOptions{witnessOffset: 2 * time.Minute, durableOffset: 3 * time.Minute})
	result, err := Verify(valid.input)
	if err != nil {
		t.Fatalf("valid exact release bundle rejected: %v", err)
	}
	if len(result.Domains) != 2 || result.Domains[0] != "audit" || result.Domains[1] != "independent-review" {
		t.Fatalf("unexpected counted quorum: %v", result.Domains)
	}

	t.Run("manifest digest path binding", func(t *testing.T) {
		candidate := cloneInput(valid.input)
		var envelope bundle
		mustDecode(t, candidate.BundleBytes, &envelope)
		envelope.ManifestDigest = digest([]byte("another manifest"))
		candidate.BundleBytes = mustJCS(t, envelope)
		requireRejected(t, candidate)
	})
	t.Run("canonical base64url round trip", func(t *testing.T) {
		candidate := cloneInput(valid.input)
		var envelope bundle
		mustDecode(t, candidate.BundleBytes, &envelope)
		envelope.CheckpointNote += "="
		candidate.BundleBytes = mustJCS(t, envelope)
		requireRejected(t, candidate)
	})
	t.Run("exact external bytes", func(t *testing.T) {
		candidate := cloneInput(valid.input)
		var envelope bundle
		mustDecode(t, candidate.BundleBytes, &envelope)
		raw, err := strictRawURLDecode(envelope.WitnessBindings[0].ExternalLine, MaximumWitnessLine)
		if err != nil {
			t.Fatal(err)
		}
		raw[len(raw)-2] ^= 1
		envelope.WitnessBindings[0].ExternalLine = base64.RawURLEncoding.EncodeToString(raw)
		candidate.BundleBytes = mustJCS(t, envelope)
		requireRejected(t, candidate)
	})
	t.Run("ordered distinct domains", func(t *testing.T) {
		candidate := cloneInput(valid.input)
		var envelope bundle
		mustDecode(t, candidate.BundleBytes, &envelope)
		envelope.WitnessBindings[1] = envelope.WitnessBindings[0]
		candidate.BundleBytes = mustJCS(t, envelope)
		requireRejected(t, candidate)
	})
	t.Run("missing quorum", func(t *testing.T) {
		candidate := cloneInput(valid.input)
		var envelope bundle
		mustDecode(t, candidate.BundleBytes, &envelope)
		envelope.WitnessBindings = envelope.WitnessBindings[:1]
		candidate.BundleBytes = mustJCS(t, envelope)
		requireRejected(t, candidate)
	})
	t.Run("all witness domains require distinct public key material", func(t *testing.T) {
		candidate := newVerificationFixture(t, fixtureOptions{witnessOffset: 2 * time.Minute, durableOffset: 3 * time.Minute, reuseWitnessKey: true}).input
		requireRejected(t, candidate)
	})
	t.Run("profile and run are exact", func(t *testing.T) {
		candidate := cloneInput(valid.input)
		candidate.ExpectedBootstrapSPKI = digest([]byte("different-bootstrap-pin"))
		requireRejected(t, candidate)
	})
	t.Run("only current signed-time keys count", func(t *testing.T) {
		candidate := newVerificationFixture(t, fixtureOptions{witnessOffset: 2 * time.Minute, durableOffset: 3 * time.Minute, externalState: Next}).input
		requireRejected(t, candidate)
	})
	t.Run("authenticated time order", func(t *testing.T) {
		candidate := newVerificationFixture(t, fixtureOptions{witnessOffset: -time.Second, durableOffset: time.Minute}).input
		requireRejected(t, candidate)
	})
	t.Run("durable quorum deadline", func(t *testing.T) {
		candidate := cloneInput(valid.input)
		candidate.DurableAt = candidate.DurableAt.Add(13 * time.Minute)
		requireRejected(t, candidate)
	})
	t.Run("split view", func(t *testing.T) {
		candidate := newVerificationFixture(t, fixtureOptions{witnessOffset: 2 * time.Minute, durableOffset: 3 * time.Minute, sequence: 1}).input
		root := LeafHash(candidate.ManifestBytes)
		wrong := TreeHead{Origin: "bg-open-wallet.test/release-transparency/" + "MDEyMzQ1Njc4OWFiY2RlZg", Size: 1, Root: root}
		wrong.Root[0] ^= 1
		candidate.Previous.Head = wrong
		requireRejected(t, candidate)
	})
	t.Run("non-genesis predecessor cannot be omitted", func(t *testing.T) {
		candidate := newVerificationFixture(t, fixtureOptions{witnessOffset: 2 * time.Minute, durableOffset: 3 * time.Minute, sequence: 1}).input
		candidate.Previous = nil
		requireRejected(t, candidate)
	})
	t.Run("origin must equal the run template", func(t *testing.T) {
		candidate := newVerificationFixture(t, fixtureOptions{witnessOffset: 2 * time.Minute, durableOffset: 3 * time.Minute, wrongOrigin: true}).input
		requireRejected(t, candidate)
	})
	t.Run("capsule exact schema and bootstrap pin are mandatory", func(t *testing.T) {
		candidate := newVerificationFixture(t, fixtureOptions{witnessOffset: 2 * time.Minute, durableOffset: 3 * time.Minute, extraCapsuleField: true}).input
		requireRejected(t, candidate)
	})
	t.Run("manifest exact schema is mandatory", func(t *testing.T) {
		candidate := newVerificationFixture(t, fixtureOptions{witnessOffset: 2 * time.Minute, durableOffset: 3 * time.Minute, extraManifestField: true}).input
		requireRejected(t, candidate)
	})
	t.Run("manifest fields enforce canonical grammar and local comparisons", func(t *testing.T) {
		mutations := map[string]func(map[string]any){
			"unknown device signing lane":  func(fields map[string]any) { fields["device_signing_lane"] = "NOT_A_CANONICAL_LANE" },
			"wrong release profile":        func(fields map[string]any) { fields["release_profile_id"] = "SOMETHING_ELSE" },
			"noncanonical source commit":   func(fields map[string]any) { fields["source_commit"] = "ABC" },
			"noncanonical release version": func(fields map[string]any) { fields["version"] = "01.0.0" },
			"noncanonical build ID":        func(fields map[string]any) { fields["build_id"] = "01" },
			"unordered blocked versions":   func(fields map[string]any) { fields["blocked_versions"] = []string{"1.0.0", "0.9.0"} },
			"overlapping rollback policy": func(fields map[string]any) {
				fields["blocked_versions"] = []string{"0.9.0"}
				fields["compatible_rollback_versions"] = []string{"0.9.0"}
			},
		}
		for name, mutate := range mutations {
			t.Run(name, func(t *testing.T) {
				candidate := newVerificationFixture(t, fixtureOptions{witnessOffset: 2 * time.Minute, durableOffset: 3 * time.Minute, mutateManifest: mutate}).input
				requireRejected(t, candidate)
			})
		}
	})
	t.Run("signed previous digest binds the archived compact manifest", func(t *testing.T) {
		validSuccessor := newVerificationFixture(t, fixtureOptions{witnessOffset: 2 * time.Minute, durableOffset: 3 * time.Minute, sequence: 1}).input
		if _, err := Verify(validSuccessor); err != nil {
			t.Fatalf("canonical successor rejected: %v", err)
		}
		candidate := newVerificationFixture(t, fixtureOptions{witnessOffset: 2 * time.Minute, durableOffset: 3 * time.Minute, sequence: 1, mutateManifest: func(fields map[string]any) {
			fields["previous_digest"] = digest([]byte("different-preceding-compact-manifest"))
		}}).input
		requireRejected(t, candidate)
	})
}

func TestSequenceOneUnresolvedBlockedVersionIsRejected(t *testing.T) {
	t.Run("archive-derived accepted history control", func(t *testing.T) {
		fixture := newVerificationFixture(t, fixtureOptions{witnessOffset: 2 * time.Minute, durableOffset: 3 * time.Minute, sequence: 1})
		candidate := fixture.input
		runtime := runtimeWithAcceptedPredecessors(t, fixture)
		candidate.Previous = nil
		if _, err := runtime.VerifyAndArchive(candidate); err != nil {
			t.Fatalf("valid sequence-one policy head rejected after archive-derived history lookup: %v", err)
		}
	})
	t.Run("blocked 0.9.0 has no accepted release", func(t *testing.T) {
		fixture := newVerificationFixture(t, fixtureOptions{
			witnessOffset: 2 * time.Minute, durableOffset: 3 * time.Minute, sequence: 1,
			mutateManifest: func(fields map[string]any) { fields["blocked_versions"] = []string{"0.9.0"} },
		})
		candidate := fixture.input
		runtime := runtimeWithAcceptedPredecessors(t, fixture)
		candidate.Previous = nil
		_, err := runtime.VerifyAndArchive(candidate)
		if err == nil {
			t.Fatal("fully signed sequence-one manifest resolved a blocked version absent from accepted history")
		}
		if !strings.Contains(err.Error(), "blocked version 0.9.0 does not resolve to accepted history") {
			t.Fatalf("escape rejected for the wrong reason: %v", err)
		}
		t.Logf("archive-derived rejection: %v", err)
	})
}

func runtimeWithAcceptedPredecessors(t *testing.T, fixture verificationFixture) *RuntimeVerifier {
	t.Helper()
	if len(fixture.predecessorInputs) == 0 {
		t.Fatal("runtime history fixture requires at least one signed predecessor")
	}
	archive, err := OpenArchive(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	runtime := &RuntimeVerifier{Archive: archive, Now: func() time.Time { return fixture.input.DurableAt }}
	for sequence, predecessor := range fixture.predecessorInputs {
		predecessor.Previous = nil
		if _, err := runtime.VerifyAndArchive(predecessor); err != nil {
			t.Fatalf("production runtime did not accept signed predecessor sequence %d: %v", sequence, err)
		}
	}
	return runtime
}

func TestSignedManifestPolicyInvariantConformance(t *testing.T) {
	const (
		artifactHeadAdmission = "SEQUENCE_ZERO_OR_ARTIFACT_CHANGING_HEAD_THAT_IS_BELOW_MINIMUM_OR_BLOCKED_IS_REJECTED"
		serverPolicyHead      = "SERVER_ACCEPTS_VALID_POLICY_ONLY_HEAD_THAT_BLOCKS_ITS_OWN_ARTIFACT_OR_SETS_FUTURE_MINIMUM"
		compatibleResolution  = "COMPATIBLE_VERSION_BELOW_MINIMUM_BLOCKED_FUTURE_OR_UNRESOLVED_IS_REJECTED"
		signedUnblock         = "POLICY_ONLY_SUCCESSOR_MAY_UNBLOCK_ONLY_BY_NEW_VALID_SIGNED_HEAD"
		exactRollback         = "ROLLBACK_RESOLVES_ONE_EXACT_HISTORICAL_BUILD_SOURCE_COMMIT_ARTIFACT_SET_IMPLEMENTATION_LOCK_INDEX_CANDIDATE_CUT_RECORD_EARLIEST_ORIGIN_SEQUENCE_ORIGINAL_TRANSPARENCY_BUNDLE_APPLICATION_ID_AND_SIGNER"
		heartbeatOrigin       = "LATER_POLICY_ONLY_HEARTBEAT_WITH_THE_SAME_TUPLE_CANNOT_REPLACE_THE_ROLLBACK_ARTIFACT_ORIGIN_OR_BUNDLE"
		partialSuccessor      = "SOURCE_IMPLEMENTATION_LOCK_INDEX_OR_CANDIDATE_CUT_RECORD_ONLY_CHANGE_VERSION_OR_BUILD_ONLY_CHANGE_AND_ARTIFACT_CHANGE_WITHOUT_BOTH_INCREMENTS_ARE_REJECTED"
	)
	expected := []string{artifactHeadAdmission, serverPolicyHead, compatibleResolution, signedUnblock, exactRollback, heartbeatOrigin, partialSuccessor}
	cases := map[string]func(*testing.T){
		artifactHeadAdmission: testArtifactHeadAdmission,
		serverPolicyHead:      testServerPolicyHeadAcceptance,
		compatibleResolution:  testCompatibleVersionResolution,
		signedUnblock:         testSignedPolicyUnblock,
		exactRollback:         testExactRollbackResolution,
		heartbeatOrigin:       testPolicyHeartbeatKeepsArtifactOrigin,
		partialSuccessor:      testPartialArtifactSuccessors,
	}
	if len(cases) != len(expected) {
		t.Fatalf("signed manifest policy conformance mapping has %d cases, want %d", len(cases), len(expected))
	}
	for _, name := range expected {
		test, exists := cases[name]
		if !exists || test == nil {
			t.Fatalf("signed manifest policy conformance case is missing: %s", name)
		}
		t.Run(name, test)
	}
}

func testArtifactHeadAdmission(t *testing.T) {
	t.Run("sequence-zero policy is canonical", func(t *testing.T) {
		control := newVerificationFixture(t, fixtureOptions{witnessOffset: 2 * time.Minute, durableOffset: 3 * time.Minute}).input
		if _, err := Verify(control); err != nil {
			t.Fatalf("canonical sequence-zero policy rejected: %v", err)
		}
		mutations := map[string]struct {
			mutate        func(map[string]any)
			expectedError string
		}{
			"minimum differs from current": {func(fields map[string]any) { fields["minimum_supported_version"] = "0.9.0" }, "genesis manifest version policy is invalid"},
			"blocked list is nonempty":     {func(fields map[string]any) { fields["blocked_versions"] = []string{"1.0.0"} }, "genesis manifest version policy is invalid"},
			// With minimum=current at genesis, no version can be both >=minimum and <current.
			"compatible list is nonempty": {func(fields map[string]any) { fields["compatible_rollback_versions"] = []string{"0.9.0"} }, "manifest compatible rollback policy is invalid"},
		}
		for name, mutation := range mutations {
			t.Run(name, func(t *testing.T) {
				candidate := newVerificationFixture(t, fixtureOptions{witnessOffset: 2 * time.Minute, durableOffset: 3 * time.Minute, mutateManifest: mutation.mutate}).input
				_, err := Verify(candidate)
				if err == nil || !strings.Contains(err.Error(), mutation.expectedError) {
					t.Fatalf("sequence-zero policy violation did not hit its enforcing constraint: %v", err)
				}
			})
		}
	})

	predecessor := policyArtifact("0.9.0", "1", "v090")
	current := policyArtifact("1.0.0", "2", "v100")
	mutations := map[string]func(map[string]any){
		"below future minimum": func(fields map[string]any) {
			applyPolicyArtifact(fields, current)
			fields["minimum_supported_version"] = "1.1.0"
		},
		"blocked artifact-changing head": func(fields map[string]any) {
			applyPolicyArtifact(fields, current)
			fields["blocked_versions"] = []string{"1.0.0"}
		},
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			candidate := newVerificationFixture(t, fixtureOptions{witnessOffset: 2 * time.Minute, durableOffset: 3 * time.Minute, sequence: 1, predecessorArtifact: &predecessor, mutateManifest: mutate}).input
			requireRejected(t, candidate)
		})
	}
}

// Client-side KILLED-state behavior is owned by BGOW-001.28. This server test
// proves only signed policy-head acceptance and preservation of artifact origin.
func testServerPolicyHeadAcceptance(t *testing.T) {
	candidate := newVerificationFixture(t, fixtureOptions{
		witnessOffset: 2 * time.Minute, durableOffset: 3 * time.Minute, sequence: 1,
		mutateManifest: func(fields map[string]any) {
			fields["minimum_supported_version"] = "1.1.0"
			fields["blocked_versions"] = []string{"1.0.0"}
		},
	}).input
	verified, err := Verify(candidate)
	if err != nil {
		t.Fatalf("valid signed kill policy was not accepted as a policy head: %v", err)
	}
	if verified.Accepted.ArtifactOriginSequence != 0 {
		t.Fatalf("kill policy replaced artifact origin: %d", verified.Accepted.ArtifactOriginSequence)
	}
}

func testCompatibleVersionResolution(t *testing.T) {
	artifact080 := policyArtifact("0.8.0", "1", "v080")
	artifact090 := policyArtifact("0.9.0", "2", "v090")
	artifact100 := policyArtifact("1.0.0", "3", "v100")
	mutations := map[string]func(map[string]any){
		"below minimum": func(fields map[string]any) {
			applyPolicyArtifact(fields, artifact100)
			fields["minimum_supported_version"] = "0.9.0"
			fields["compatible_rollback_versions"] = []string{"0.8.0"}
		},
		"blocked": func(fields map[string]any) {
			applyPolicyArtifact(fields, artifact100)
			fields["minimum_supported_version"] = "0.9.0"
			fields["blocked_versions"] = []string{"0.9.0"}
			fields["compatible_rollback_versions"] = []string{"0.9.0"}
		},
		"future": func(fields map[string]any) {
			applyPolicyArtifact(fields, artifact100)
			fields["minimum_supported_version"] = "0.9.0"
			fields["compatible_rollback_versions"] = []string{"1.1.0"}
		},
		"unresolved": func(fields map[string]any) {
			applyPolicyArtifact(fields, artifact100)
			fields["minimum_supported_version"] = "0.9.0"
			fields["compatible_rollback_versions"] = []string{"0.9.5"}
		},
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			candidate := newVerificationFixture(t, fixtureOptions{witnessOffset: 2 * time.Minute, durableOffset: 3 * time.Minute, sequence: 2, predecessorArtifacts: []ArtifactIdentity{artifact080, artifact090}, mutateManifest: mutate}).input
			requireRejected(t, candidate)
		})
	}
}

func testSignedPolicyUnblock(t *testing.T) {
	artifact := policyArtifact("1.0.0", "1", "v100")
	fixture := newVerificationFixture(t, fixtureOptions{
		witnessOffset: 2 * time.Minute, durableOffset: 3 * time.Minute, sequence: 2,
		predecessorArtifacts: []ArtifactIdentity{artifact, artifact},
		predecessorMutations: []func(map[string]any){nil, func(fields map[string]any) {
			fields["blocked_versions"] = []string{"1.0.0"}
		}},
		mutateManifest: func(fields map[string]any) { applyPolicyArtifact(fields, artifact) },
	})
	blocked := signedManifestWire(t, fixture.predecessorInputs[1].ManifestBytes)
	if len(blocked.BlockedVersions) != 1 || blocked.BlockedVersions[0] != artifact.Version {
		t.Fatalf("predecessor is not a genuinely blocked policy head: %+v", blocked.BlockedVersions)
	}
	runtime := runtimeWithAcceptedPredecessors(t, fixture)
	origin := fixture.input.Previous.Head.Origin

	invalid := cloneInput(fixture.input)
	invalid.Previous = nil
	parts := strings.Split(string(invalid.ManifestBytes), ".")
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	signature[0] ^= 1
	parts[2] = base64.RawURLEncoding.EncodeToString(signature)
	invalid.ManifestBytes = []byte(strings.Join(parts, "."))
	if _, err := runtime.VerifyAndArchive(invalid); err == nil || !strings.Contains(err.Error(), "JWS signature verification failed") {
		t.Fatalf("invalid signed head did not fail at signature verification: %v", err)
	}
	heads, err := runtime.Archive.Recover(origin)
	if err != nil || len(heads) != 2 {
		t.Fatalf("invalid head changed the blocked predecessor archive: heads=%d err=%v", len(heads), err)
	}

	valid := fixture.input
	valid.Previous = nil
	if _, err := runtime.VerifyAndArchive(valid); err != nil {
		t.Fatalf("new valid signed policy-only head could not unblock the accepted predecessor: %v", err)
	}
	heads, err = runtime.Archive.Recover(origin)
	if err != nil || len(heads) != 3 {
		t.Fatalf("valid signed unblock did not advance accepted history: heads=%d err=%v", len(heads), err)
	}
}

func testExactRollbackResolution(t *testing.T) {
	predecessor := policyArtifact("0.9.0", "1", "v090")
	current := policyArtifact("1.0.0", "2", "v100")
	candidate := newVerificationFixture(t, fixtureOptions{
		witnessOffset: 2 * time.Minute, durableOffset: 3 * time.Minute, sequence: 1,
		predecessorArtifact: &predecessor,
		mutateManifest: func(fields map[string]any) {
			applyPolicyArtifact(fields, current)
			fields["minimum_supported_version"] = "0.9.0"
			fields["compatible_rollback_versions"] = []string{"0.9.0"}
		},
	}).input
	verified, err := Verify(candidate)
	if err != nil {
		t.Fatalf("valid uniquely resolved rollback rejected: %v", err)
	}
	if len(verified.Rollbacks) != 1 {
		t.Fatalf("rollback resolution count=%d, want 1", len(verified.Rollbacks))
	}
	rollback := verified.Rollbacks[0]
	history := candidate.Previous.AcceptedHistory[0]
	if rollback.Version != predecessor.Version || rollback.Artifact != predecessor || rollback.ApplicationID != history.ApplicationID || rollback.SignerIdentity != history.SignerIdentity || rollback.OriginSequence != 0 || rollback.OriginManifestDigest != history.ManifestDigest || rollback.OriginBundleDigest != history.BundleDigest {
		t.Fatalf("rollback did not resolve the exact earliest accepted identity and bundle: %+v", rollback)
	}
}

func testPolicyHeartbeatKeepsArtifactOrigin(t *testing.T) {
	artifact := policyArtifact("1.0.0", "1", "v100")
	candidate := newVerificationFixture(t, fixtureOptions{
		witnessOffset: 2 * time.Minute, durableOffset: 3 * time.Minute, sequence: 2,
		predecessorArtifacts: []ArtifactIdentity{artifact, artifact},
		mutateManifest:       func(fields map[string]any) { applyPolicyArtifact(fields, artifact) },
	}).input
	verified, err := Verify(candidate)
	if err != nil {
		t.Fatalf("valid later policy-only heartbeat rejected: %v", err)
	}
	origin := candidate.Previous.AcceptedHistory[0]
	later := candidate.Previous.AcceptedHistory[1]
	if verified.Accepted.ArtifactOriginSequence != 0 || verified.Accepted.ArtifactOriginManifestDigest != origin.ManifestDigest || verified.Accepted.ArtifactOriginBundleDigest != origin.BundleDigest || verified.Accepted.ArtifactOriginBundleDigest == later.BundleDigest {
		t.Fatalf("later heartbeat replaced earliest artifact origin or bundle: %+v", verified.Accepted)
	}
}

func testPartialArtifactSuccessors(t *testing.T) {
	mutations := map[string]func(map[string]any){
		"source only": func(fields map[string]any) { fields["source_commit"] = digest([]byte("changed-source"))[:40] },
		"implementation lock index only": func(fields map[string]any) {
			fields["implementation_lock_index_digest"] = digest([]byte("changed-index"))
		},
		"candidate cut record only":   func(fields map[string]any) { fields["candidate_cut_record_digest"] = digest([]byte("changed-cut")) },
		"version only":                func(fields map[string]any) { fields["version"] = "1.1.0" },
		"build only":                  func(fields map[string]any) { fields["build_id"] = "2" },
		"artifact without increments": func(fields map[string]any) { fields["artifact_set_digest"] = digest([]byte("changed-artifact")) },
		"artifact without build increment": func(fields map[string]any) {
			fields["artifact_set_digest"] = digest([]byte("changed-artifact"))
			fields["version"] = "1.1.0"
		},
		"artifact without version increment": func(fields map[string]any) {
			fields["artifact_set_digest"] = digest([]byte("changed-artifact"))
			fields["build_id"] = "2"
		},
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			candidate := newVerificationFixture(t, fixtureOptions{witnessOffset: 2 * time.Minute, durableOffset: 3 * time.Minute, sequence: 1, mutateManifest: mutate}).input
			requireRejected(t, candidate)
		})
	}
}

func policyArtifact(version, buildID, label string) ArtifactIdentity {
	return ArtifactIdentity{
		Version: version, BuildID: buildID, SourceCommit: digest([]byte("source-" + label))[:40],
		ArtifactSetDigest: digest([]byte("artifact-" + label)), ImplementationLockIndexDigest: digest([]byte("index-" + label)),
		CandidateCutRecordDigest: digest([]byte("cut-" + label)),
	}
}

func applyPolicyArtifact(fields map[string]any, artifact ArtifactIdentity) {
	fields["version"] = artifact.Version
	fields["build_id"] = artifact.BuildID
	fields["source_commit"] = artifact.SourceCommit
	fields["artifact_set_digest"] = artifact.ArtifactSetDigest
	fields["implementation_lock_index_digest"] = artifact.ImplementationLockIndexDigest
	fields["candidate_cut_record_digest"] = artifact.CandidateCutRecordDigest
}

func TestC2SPWitnessKeyIDsMatchPinnedSpecBytes(t *testing.T) {
	for _, domain := range allowedDomains {
		seed := sha256.Sum256([]byte("witness-key-material-" + domain))
		private := ed25519.NewKeyFromSeed(seed[:])
		name := "bg-open-wallet.test/release-transparency/MDEyMzQ1Njc4OWFiY2RlZg/witness/" + domain
		got := witnessKeyID(name, private.Public().(ed25519.PublicKey))
		want := hardcodedWitnessKeyID(t, domain)
		if got != want {
			t.Fatalf("C2SP type-0x04 key ID changed for %s: got %x want %x", domain, got, want)
		}
	}
}

func TestProductionRuntimeWiresVerifyAndDurableArchive(t *testing.T) {
	fixture := newVerificationFixture(t, fixtureOptions{witnessOffset: 2 * time.Minute, durableOffset: 3 * time.Minute})
	archive, err := OpenArchive(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	runtime := &RuntimeVerifier{Archive: archive, Now: func() time.Time { return fixture.input.DurableAt }}
	witnessServer := httptest.NewServer(NewRuntimeHandler(runtime))
	defer witnessServer.Close()
	witnessClient, err := transparency.NewWitnessClient(witnessServer.URL, witnessServer.Client())
	if err != nil {
		t.Fatal(err)
	}
	publisher, err := transparency.OpenPublisher(t.TempDir(), witnessClient, func() time.Time { return fixture.input.DurableAt })
	if err != nil {
		t.Fatal(err)
	}
	transparencyServer := httptest.NewServer(transparency.NewRuntimeHandler(publisher))
	defer transparencyServer.Close()
	wire := transparency.PublishHTTPRequest{ManifestBase64URL: base64.RawURLEncoding.EncodeToString(fixture.input.ManifestBytes), BundleBase64URL: base64.RawURLEncoding.EncodeToString(fixture.input.BundleBytes), CapsuleBase64URL: base64.RawURLEncoding.EncodeToString(fixture.input.CapsuleBytes), ExpectedBootstrapSPKI: fixture.input.ExpectedBootstrapSPKI, ProjectionHistory: map[string]string{}, ConsistencyPath: []string{}}
	body := mustJCS(t, wire)
	response, err := http.Post(transparencyServer.URL+"/release", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("production cross-service path rejected valid release: %s", response.Status)
	}
	chain, err := publisher.Recover()
	if err != nil || len(chain) != 1 || chain[0].ManifestDigest != digest(fixture.input.ManifestBytes) {
		t.Fatalf("production transparency path did not publish verified head: chain=%v err=%v", chain, err)
	}
	heads, err := archive.Recover("bg-open-wallet.test/release-transparency/MDEyMzQ1Njc4OWFiY2RlZg")
	if err != nil || len(heads) != 1 {
		t.Fatalf("production verification was not durably archived: heads=%d err=%v", len(heads), err)
	}
}

func TestAcceptanceCriterion3ArchiveGossipRecoveryAndRetention(t *testing.T) {
	root := t.TempDir()
	archive, err := OpenArchive(root)
	if err != nil {
		t.Fatal(err)
	}
	origin := "bg-open-wallet.test/release-transparency/run"
	leafA := LeafHash([]byte("manifest-a"))
	leafB := LeafHash([]byte("manifest-b"))
	rootAB := NodeHash(leafA, leafB)
	headA := TreeHead{Origin: origin, Size: 1, Root: leafA}
	headAB := TreeHead{Origin: origin, Size: 2, Root: rootAB}
	artifact := ArtifactIdentity{
		Version: "1.0.0", BuildID: "1", SourceCommit: "0123456789abcdef0123456789abcdef01234567",
		ArtifactSetDigest: digest([]byte("artifact-set")), ImplementationLockIndexDigest: digest([]byte("lock-index")), CandidateCutRecordDigest: digest([]byte("cut-record")),
	}
	releaseA := AcceptedRelease{
		Sequence: 0, ManifestDigest: digest([]byte("a")), BundleDigest: digest([]byte("bundle-a")),
		ApplicationID: "bg.openwallet.synthetic.r0123456789abcdef.wallet", SignerIdentity: digest([]byte("manifest-signer")), Artifact: artifact,
		ArtifactOriginSequence: 0, ArtifactOriginManifestDigest: digest([]byte("a")), ArtifactOriginBundleDigest: digest([]byte("bundle-a")),
	}
	releaseB := AcceptedRelease{
		Sequence: 1, ManifestDigest: digest([]byte("b")), BundleDigest: digest([]byte("bundle-b")),
		ApplicationID: releaseA.ApplicationID, SignerIdentity: releaseA.SignerIdentity, Artifact: artifact,
		ArtifactOriginSequence: 0, ArtifactOriginManifestDigest: releaseA.ManifestDigest, ArtifactOriginBundleDigest: releaseA.BundleDigest,
	}
	old := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if err := archive.Observe(Observation{Head: headA, ManifestDigest: digest([]byte("a")), NoteDigest: digest([]byte("note-a")), Accepted: releaseA}, old); err != nil {
		t.Fatal(err)
	}
	if err := archive.Observe(Observation{Head: headAB, ManifestDigest: digest([]byte("b")), NoteDigest: digest([]byte("note-b")), Accepted: releaseB, Previous: &headA, ConsistencyPath: [][32]byte{leafB}}, old.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	recovered, err := archive.Recover(origin)
	if err != nil || len(recovered) != 2 || recovered[0] != headA || recovered[1] != headAB {
		t.Fatalf("immutable history recovery failed: heads=%v err=%v", recovered, err)
	}
	fork := headAB
	fork.Root[0] ^= 1
	if err := archive.Gossip(fork, old.Add(2*time.Hour)); err == nil {
		t.Fatal("gossip accepted a same-size fork")
	}
	if entries, _ := os.ReadDir(filepath.Join(root, "journal", "security")); len(entries) != 1 {
		t.Fatalf("split-view finding was not durably journaled: %d", len(entries))
	}
	if err := archive.PurgeJournals(old.Add(31 * 24 * time.Hour)); err != nil {
		t.Fatal(err)
	}
	if entries, _ := os.ReadDir(filepath.Join(root, "journal", "operational")); len(entries) != 0 {
		t.Fatalf("30-day operational journals retained: %d", len(entries))
	}
	if entries, _ := os.ReadDir(filepath.Join(root, "journal", "security")); len(entries) != 1 {
		t.Fatalf("security journal did not retain for 180 days: %d", len(entries))
	}
	if err := archive.PurgeJournals(old.Add(181 * 24 * time.Hour)); err != nil {
		t.Fatal(err)
	}
	if entries, _ := os.ReadDir(filepath.Join(root, "journal", "security")); len(entries) != 0 {
		t.Fatalf("180-day security journal retained: %d", len(entries))
	}
	if recovered, err := archive.Recover(origin); err != nil || len(recovered) != 2 {
		t.Fatalf("journal expiry altered indefinite release history: heads=%d err=%v", len(recovered), err)
	}

	t.Run("all archived instances are immutable", func(t *testing.T) {
		directory := filepath.Dir(archive.historyPath(origin, 1))
		entries, err := os.ReadDir(directory)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			path := filepath.Join(directory, entry.Name())
			encoded, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var record archiveRecord
			if err := decodeExactJCS(encoded, &record); err != nil {
				t.Fatal(err)
			}
			record.ManifestDigest = digest([]byte("mutated-" + entry.Name()))
			mutated := mustJCS(t, record)
			if err := os.WriteFile(path, mutated, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := archive.Recover(origin); err == nil {
			t.Fatal("recovery accepted all canonically mutated immutable history records")
		}
	})
}

func newVerificationFixture(t *testing.T, options fixtureOptions) verificationFixture {
	t.Helper()
	start := time.Date(2026, 8, 22, 10, 0, 0, 0, time.UTC)
	end := start.Add(48 * time.Hour)
	issued := start.Add(time.Hour)
	runID := base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef"))

	manifestPrivate := mustP256(t)
	checkpointPrivate := mustP256(t)
	logPrivate := mustP256(t)
	bootstrapPrivate := mustP256(t)
	projectionPrivate := mustP256(t)
	keys := KeySet{
		RunID:      runID,
		RunStart:   start,
		RunEnd:     end,
		Manifest:   projectKey("release-manifest-signer", "manifest-object", ManifestType, "", manifestPrivate, start, end),
		Checkpoint: projectKey("transparency-log-signer", "checkpoint-object", CheckpointType, "", checkpointPrivate, start, end),
		Log:        ExternalLogKey{LogicalID: "transparency-log-c2sp-note-signer", VersionID: "log-external-v1", ObjectID: "log-external-object", Name: "bg-open-wallet.test/release-transparency/" + runID + "/checkpoint", Public: &logPrivate.PublicKey, NotBefore: start, NotAfter: end, State: Current},
		Witnesses:  map[string]WitnessKeyPair{},
	}
	type privatePair struct {
		project  *ecdsa.PrivateKey
		external ed25519.PrivateKey
	}
	privatePairs := map[string]privatePair{}
	sharedSeed := sha256.Sum256([]byte("shared-witness-key-material"))
	for _, domain := range allowedDomains {
		projectPrivate := mustP256(t)
		seed := sha256.Sum256([]byte("witness-key-material-" + domain))
		if options.reuseWitnessKey {
			seed = sharedSeed
		}
		private := ed25519.NewKeyFromSeed(seed[:])
		public := private.Public().(ed25519.PublicKey)
		state := Current
		if options.externalState != "" {
			state = options.externalState
		}
		keys.Witnesses[domain] = WitnessKeyPair{
			Project:  projectKey("witness-"+domain, "project-"+domain+"-object", WitnessType, domain, projectPrivate, start, end),
			External: ExternalWitnessKey{LogicalID: "witness-" + domain + "-c2sp", VersionID: keyVersionID("witness-"+domain+"-c2sp", public), ObjectID: "external-" + domain + "-object", Name: "bg-open-wallet.test/release-transparency/" + runID + "/witness/" + domain, Domain: domain, Public: public, NotBefore: start, NotAfter: end, State: state},
		}
		privatePairs[domain] = privatePair{project: projectPrivate, external: private}
	}

	releaseRows := []keyHistoryRow{
		keyHistoryP256(t, keys.Manifest.LogicalID, manifestPrivate, start, end, Current),
		keyHistoryP256(t, keys.Log.LogicalID, logPrivate, start, end, Current),
		keyHistoryP256(t, keys.Checkpoint.LogicalID, checkpointPrivate, start, end, Current),
	}
	for _, domain := range allowedDomains {
		releaseRows = append(releaseRows,
			keyHistoryP256(t, keys.Witnesses[domain].Project.LogicalID, privatePairs[domain].project, start, end, Current),
			keyHistoryEd25519(t, keys.Witnesses[domain].External.LogicalID, privatePairs[domain].external.Public().(ed25519.PublicKey), start, end, keys.Witnesses[domain].External.State),
		)
	}
	sortKeyHistory(releaseRows)
	bootstrapRow := keyHistoryP256(t, "synthetic-run-bootstrap-signer", bootstrapPrivate, start.Add(-10*time.Minute), start, Current)
	projectionRow := keyHistoryP256(t, "trust-projection-signer", projectionPrivate, start, end, Current)
	bootstrapPin := bootstrapRow.SPKISHA
	bootstrapPayloadBytes := mustJCS(t, bootstrapPayload{
		SchemaVersion: 1, ProfileID: bootstrapProfile, ExecutionOverlay: "SYNTHETIC_E2E_V1", RunID: runID,
		GeneratedAt: start.Add(-5 * time.Minute).Format("2006-01-02T15:04:05Z"), RunStart: start.Format("2006-01-02T15:04:05Z"), ExpiresAt: end.Format("2006-01-02T15:04:05Z"),
		BootstrapSignerSPKISHA: bootstrapPin, InitialTrustProjectionSignerKeyVersionID: projectionRow.KeyVersionID,
		TrustRoots: []json.RawMessage{}, KeyHistory: []keyHistoryRow{bootstrapRow, projectionRow},
		InitialMonotonicChainGenesisDigests: map[string]string{"PROJECTION_RP_REGISTRY": zeroDigestForTest, "STATUS_PID_PAIR_SNAPSHOT": zeroDigestForTest, "TRUSTED_TIME_SIGNED_ANCHOR": zeroDigestForTest},
	})
	bootstrapJWS := signJWS(t, bootstrapPrivate, bootstrapRow.KeyVersionID, bootstrapType, bootstrapPayloadBytes)
	projectionRows := append(append([]keyHistoryRow(nil), releaseRows...), projectionRow)
	sortKeyHistory(projectionRows)
	projectionPayloadBytes := mustJCS(t, projectionPayload{SchemaVersion: 1, ProfileID: ProfileID, RunID: runID, BootstrapDigest: digest(bootstrapJWS), TrustDomains: []json.RawMessage{}, KeyHistory: projectionRows, FinalTeardownPublication: json.RawMessage(`"NONE"`)})
	projectionEnvelopeBytes := mustJCS(t, projectionEnvelope{ProfileID: ProfileID, RunID: runID, Sequence: 0, IssuedAt: start.Format("2006-01-02T15:04:05Z"), ExpiresAt: start.Add(24 * time.Hour).Format("2006-01-02T15:04:05Z"), PreviousDigest: zeroDigestForTest, Payload: projectionPayloadBytes, PayloadDigest: digest(projectionPayloadBytes)})
	initialProjectionJWS := signJWS(t, projectionPrivate, projectionRow.KeyVersionID, projectionType, projectionEnvelopeBytes)
	if options.sequence > 2 {
		t.Fatal("fixture supports at most two accepted predecessor sequences")
	}
	defaultArtifact := ArtifactIdentity{
		Version: "1.0.0", BuildID: "1", SourceCommit: "0123456789abcdef0123456789abcdef01234567",
		ArtifactSetDigest: digest([]byte("artifact-set")), ImplementationLockIndexDigest: digest([]byte("lock-index")),
		CandidateCutRecordDigest: digest([]byte("cut-record")),
	}
	artifacts := make([]ArtifactIdentity, options.sequence+1)
	for index := range artifacts {
		artifacts[index] = defaultArtifact
	}
	if options.predecessorArtifact != nil {
		for index := uint64(0); index < options.sequence; index++ {
			artifacts[index] = *options.predecessorArtifact
		}
	}
	if options.predecessorArtifacts != nil {
		if len(options.predecessorArtifacts) != int(options.sequence) {
			t.Fatal("predecessor artifact fixture must cover every accepted sequence")
		}
		copy(artifacts, options.predecessorArtifacts)
	}
	if len(options.predecessorMutations) > int(options.sequence) {
		t.Fatal("predecessor policy fixture exceeds accepted sequence count")
	}

	capsules := make([][]byte, options.sequence+1)
	manifests := make([][]byte, options.sequence+1)
	for sequence := uint64(0); sequence <= options.sequence; sequence++ {
		sequenceIssued := issued.Add(time.Duration(sequence) * 5 * time.Minute)
		capsuleObject := trustCapsule{SchemaVersion: 1, ProfileID: trustCapsuleProfile, RunID: runID, BootstrapCompactJWS: string(bootstrapJWS), BootstrapSignerSPKISHA: bootstrapPin, InitialTrustProjectionCompactJWS: string(initialProjectionJWS), RequiredTrustHeadSequence: 0, RequiredTrustHeadDigest: digest(initialProjectionJWS), RequiredTrustHeadCompactJWS: string(initialProjectionJWS), ReleaseKeyIDs: append([]string(nil), requiredReleaseKeyIDs...), CreatedAt: sequenceIssued.Format("2006-01-02T15:04:05Z")}
		capsule := mustJCS(t, capsuleObject)
		if sequence == options.sequence && options.extraCapsuleField {
			var fields map[string]any
			mustDecode(t, capsule, &fields)
			fields["untrusted_extra"] = "must reject"
			capsule = mustJCS(t, fields)
		}
		capsules[sequence] = capsule
		previousDigest := zeroDigestForTest
		if sequence > 0 {
			previousDigest = digest(manifests[sequence-1])
		}
		artifact := artifacts[sequence]
		manifestObject := map[string]any{
			"active_local_profile_manifest_digest": digest([]byte("local-profile")), "artifact_set_digest": artifact.ArtifactSetDigest, "blocked_versions": []string{}, "build_id": artifact.BuildID,
			"candidate_cut_record_digest": artifact.CandidateCutRecordDigest, "compatible_rollback_versions": []string{}, "device_signing_lane": "SYNTHETIC_ADAPTER", "execution_overlay": "SYNTHETIC_E2E_V1",
			"expires_at": sequenceIssued.Add(24 * time.Hour).Format("2006-01-02T15:04:05Z"), "implementation_lock_index_digest": artifact.ImplementationLockIndexDigest, "initial_trust_projection_digest": digest(initialProjectionJWS),
			"issued_at": sequenceIssued.Format("2006-01-02T15:04:05Z"), "minimum_supported_version": artifact.Version, "previous_digest": previousDigest, "profile_id": ProfileID,
			"release_profile_id": "V1-A_SYNTHETIC_SIGNING_ONLY", "release_verification_trust_capsule_digest": digest(capsule), "run_id": runID, "schema_version": 1,
			"sequence": sequence, "source_commit": artifact.SourceCommit, "trust_bootstrap_digest": digest(bootstrapJWS), "version": artifact.Version,
		}
		if sequence < uint64(len(options.predecessorMutations)) && options.predecessorMutations[sequence] != nil {
			options.predecessorMutations[sequence](manifestObject)
		}
		if sequence == options.sequence {
			if options.extraManifestField {
				manifestObject["untrusted_extra"] = "must reject"
			}
			if options.mutateManifest != nil {
				options.mutateManifest(manifestObject)
			}
		}
		manifests[sequence] = signJWS(t, manifestPrivate, keys.Manifest.VersionID, ManifestType, mustJCS(t, manifestObject))
	}

	leaves := make([][32]byte, len(manifests))
	for index := range manifests {
		leaves[index] = LeafHash(manifests[index])
	}
	acceptedHistory := make([]AcceptedRelease, 0, options.sequence)
	predecessorInputs := make([]VerifyInput, 0, options.sequence)
	var currentInput VerifyInput
	for sequence := uint64(0); sequence <= options.sequence; sequence++ {
		sequenceIssued := issued.Add(time.Duration(sequence) * 5 * time.Minute)
		integratedAt := sequenceIssued.Add(time.Minute)
		witnessedAt := integratedAt.Add(options.witnessOffset)
		root := leaves[0]
		if sequence >= 1 {
			root = NodeHash(leaves[0], leaves[1])
		}
		if sequence == 2 {
			root = NodeHash(root, leaves[2])
		}
		proofHashes := []string{}
		consistencyPath := [][32]byte(nil)
		var predecessor *Predecessor
		if sequence > 0 {
			previousRoot := leaves[0]
			if sequence == 2 {
				previousRoot = NodeHash(leaves[0], leaves[1])
			}
			proofHashes = []string{hex.EncodeToString(previousRoot[:])}
			consistencyPath = [][32]byte{leaves[sequence]}
			predecessor = &Predecessor{Head: TreeHead{Origin: "bg-open-wallet.test/release-transparency/" + runID, Size: sequence, Root: previousRoot}, ManifestDigest: digest(manifests[sequence-1]), AcceptedHistory: append([]AcceptedRelease(nil), acceptedHistory...)}
		}
		proof := mustJCS(t, inclusionProof{LeafIndex: sequence, TreeSize: sequence + 1, Hashes: proofHashes})
		origin := keys.Log.Name[:len(keys.Log.Name)-len("/checkpoint")]
		if sequence == options.sequence && options.wrongOrigin {
			origin = "wrong.example/release-transparency/" + runID
		}
		noteBodyBytes := []byte(origin + "\n" + strconv.FormatUint(sequence+1, 10) + "\n" + base64.StdEncoding.EncodeToString(root[:]) + "\n")
		logID, err := logKeyID(&logPrivate.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		logSignature := signECDSADER(t, logPrivate, noteBodyBytes)
		logRaw := append(logID[:], logSignature...)
		note := append(append(append([]byte{}, noteBodyBytes...), '\n'), []byte("— "+keys.Log.Name+" "+base64.StdEncoding.EncodeToString(logRaw)+"\n")...)
		checkpointPayload := mustJCS(t, checkpointBinding{ProfileID: ProfileID, RunID: runID, ManifestDigest: digest(manifests[sequence]), LogOrigin: origin, TreeSize: sequence + 1, RootHash: hex.EncodeToString(root[:]), NoteDigest: digest(note), InclusionDigest: digest(proof), IntegratedAt: integratedAt.Format("2006-01-02T15:04:05Z")})
		checkpointJWS := signJWS(t, checkpointPrivate, keys.Checkpoint.VersionID, CheckpointType, checkpointPayload)
		rows := make([]witnessRow, 0, 2)
		for _, domain := range []string{"audit", "independent-review"} {
			pair := keys.Witnesses[domain]
			privatePair := privatePairs[domain]
			seconds := uint64(witnessedAt.Unix())
			message := []byte("cosignature/v1\ntime " + new(big.Int).SetUint64(seconds).String() + "\n")
			message = append(message, noteBodyBytes...)
			externalSignature := ed25519.Sign(privatePair.external, message)
			keyID := hardcodedWitnessKeyID(t, domain)
			if options.reuseWitnessKey {
				keyID = hardcodedSharedWitnessKeyID(t, domain)
			}
			raw := append(keyID[:], make([]byte, 8)...)
			binary.BigEndian.PutUint64(raw[4:12], seconds)
			raw = append(raw, externalSignature...)
			line := []byte("— " + pair.External.Name + " " + base64.StdEncoding.EncodeToString(raw) + "\n")
			bindingPayload := mustJCS(t, witnessBinding{ProfileID: ProfileID, RunID: runID, Domain: domain, CheckpointDigest: digest(checkpointJWS), NoteDigest: digest(note), CosignatureHash: digest(line), WitnessedAt: witnessedAt.Format("2006-01-02T15:04:05Z")})
			bindingJWS := signJWS(t, privatePair.project, pair.Project.VersionID, WitnessType, bindingPayload)
			rows = append(rows, witnessRow{Domain: domain, BindingJWS: string(bindingJWS), ExternalLine: base64.RawURLEncoding.EncodeToString(line)})
		}
		bundleBytes := mustJCS(t, bundle{SchemaVersion: 1, ProfileID: ProfileID, RunID: runID, ManifestDigest: digest(manifests[sequence]), CapsuleDigest: digest(capsules[sequence]), CheckpointJWS: string(checkpointJWS), CheckpointNote: base64.RawURLEncoding.EncodeToString(note), InclusionProof: base64.RawURLEncoding.EncodeToString(proof), WitnessBindings: rows})
		input := VerifyInput{ManifestBytes: manifests[sequence], BundleBytes: bundleBytes, CapsuleBytes: capsules[sequence], ExpectedBootstrapSPKI: bootstrapPin, ProjectionHistory: map[string][]byte{}, DurableAt: sequenceIssued.Add(options.durableOffset), Previous: predecessor, ConsistencyPath: consistencyPath}
		if sequence == options.sequence {
			currentInput = input
			continue
		}
		verified, err := Verify(input)
		if err != nil {
			t.Fatalf("signed predecessor sequence %d was not independently verifiable: %v", sequence, err)
		}
		acceptedHistory = append(acceptedHistory, verified.Accepted)
		predecessorInputs = append(predecessorInputs, input)
	}
	return verificationFixture{input: currentInput, predecessorInputs: predecessorInputs}
}

func hardcodedWitnessKeyID(t *testing.T, domain string) [4]byte {
	t.Helper()
	encoded, ok := map[string]string{"audit": "06d93734", "independent-review": "0436d577", "release-operator": "0744a924"}[domain]
	if !ok {
		t.Fatalf("no pinned C2SP fixture for %s", domain)
	}
	raw, err := hex.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	var result [4]byte
	copy(result[:], raw)
	return result
}

func hardcodedSharedWitnessKeyID(t *testing.T, domain string) [4]byte {
	t.Helper()
	encoded, ok := map[string]string{"audit": "e9559cdd", "independent-review": "161b37d6", "release-operator": "6794c3bd"}[domain]
	if !ok {
		t.Fatalf("no pinned shared-key fixture for %s", domain)
	}
	raw, err := hex.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	var result [4]byte
	copy(result[:], raw)
	return result
}

func projectKey(logical, object, typ, domain string, private *ecdsa.PrivateKey, start, end time.Time) ProjectKey {
	return ProjectKey{LogicalID: logical, VersionID: keyVersionID(logical, &private.PublicKey), ObjectID: object, Domain: domain, Type: typ, Public: &private.PublicKey, NotBefore: start, NotAfter: end, State: Current}
}

func keyVersionID(logical string, public any) string {
	spki, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		panic(err)
	}
	sum := sha256.Sum256(spki)
	return logical + "." + base64.RawURLEncoding.EncodeToString(sum[:])
}

func keyHistoryP256(t *testing.T, logical string, private *ecdsa.PrivateKey, start, end time.Time, state KeyState) keyHistoryRow {
	t.Helper()
	return keyHistoryRowFor(t, logical, &private.PublicKey, mustJCS(t, map[string]any{
		"crv": "P-256", "kty": "EC", "x": base64.RawURLEncoding.EncodeToString(private.X.FillBytes(make([]byte, 32))), "y": base64.RawURLEncoding.EncodeToString(private.Y.FillBytes(make([]byte, 32))),
	}), start, end, state, "ES256")
}

func keyHistoryEd25519(t *testing.T, logical string, public ed25519.PublicKey, start, end time.Time, state KeyState) keyHistoryRow {
	t.Helper()
	return keyHistoryRowFor(t, logical, public, mustJCS(t, map[string]any{"crv": "Ed25519", "kty": "OKP", "x": base64.RawURLEncoding.EncodeToString(public)}), start, end, state, "Ed25519")
}

func keyHistoryRowFor(t *testing.T, logical string, public any, jwk []byte, start, end time.Time, state KeyState, algorithm string) keyHistoryRow {
	t.Helper()
	spki, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	return keyHistoryRow{LogicalKeyID: logical, KeyVersionID: keyVersionID(logical, public), ArtifactIDs: []string{"RELEASE_FIXTURE"}, Purpose: "RELEASE_VERIFICATION", Algorithm: algorithm, PublicJWK: json.RawMessage(jwk), SPKISHA: digest(spki), CertificateDERSHA: "NONE", ValidFrom: start.Format("2006-01-02T15:04:05Z"), ValidUntil: end.Format("2006-01-02T15:04:05Z"), SigningNotBefore: start.Format("2006-01-02T15:04:05Z"), SigningNotAfter: end.Format("2006-01-02T15:04:05Z"), State: state, ActivationSequence: 0}
}

func sortKeyHistory(rows []keyHistoryRow) {
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].LogicalKeyID == rows[j].LogicalKeyID {
			return rows[i].ActivationSequence < rows[j].ActivationSequence
		}
		return rows[i].LogicalKeyID < rows[j].LogicalKeyID
	})
}

func mustP256(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func signJWS(t *testing.T, key *ecdsa.PrivateKey, version, typ string, payload []byte) []byte {
	t.Helper()
	header := mustJCS(t, map[string]any{"alg": "ES256", "kid": version, "typ": typ})
	encodedHeader := base64.RawURLEncoding.EncodeToString(header)
	encodedPayload := base64.RawURLEncoding.EncodeToString(payload)
	input := encodedHeader + "." + encodedPayload
	hash := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, key, hash[:])
	if err != nil {
		t.Fatal(err)
	}
	half := new(big.Int).Rsh(new(big.Int).Set(key.Params().N), 1)
	if s.Cmp(half) > 0 {
		s.Sub(key.Params().N, s)
	}
	signature := make([]byte, 64)
	r.FillBytes(signature[:32])
	s.FillBytes(signature[32:])
	return []byte(input + "." + base64.RawURLEncoding.EncodeToString(signature))
}

func signECDSADER(t *testing.T, key *ecdsa.PrivateKey, message []byte) []byte {
	t.Helper()
	hash := sha256.Sum256(message)
	r, s, err := ecdsa.Sign(rand.Reader, key, hash[:])
	if err != nil {
		t.Fatal(err)
	}
	half := new(big.Int).Rsh(new(big.Int).Set(key.Params().N), 1)
	if s.Cmp(half) > 0 {
		s.Sub(key.Params().N, s)
	}
	encoded, err := asn1.Marshal(struct{ R, S *big.Int }{r, s})
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

func mustJCS(t *testing.T, value any) []byte {
	t.Helper()
	encoded, err := marshalJCS(value)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

func mustDecode(t *testing.T, encoded []byte, target any) {
	t.Helper()
	if err := decodeExactJCS(encoded, target); err != nil {
		t.Fatal(err)
	}
}

func requireRejected(t *testing.T, input VerifyInput) {
	t.Helper()
	if _, err := Verify(input); err == nil {
		t.Fatal("invalid transparency evidence was accepted")
	}
}

func signedManifestWire(t *testing.T, compact []byte) releaseManifestWire {
	t.Helper()
	parts := strings.Split(string(compact), ".")
	if len(parts) != 3 {
		t.Fatal("signed manifest is not a compact JWS")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var wire releaseManifestWire
	mustDecode(t, payload, &wire)
	return wire
}

func cloneInput(input VerifyInput) VerifyInput {
	clone := input
	clone.ManifestBytes = append([]byte(nil), input.ManifestBytes...)
	clone.BundleBytes = append([]byte(nil), input.BundleBytes...)
	clone.CapsuleBytes = append([]byte(nil), input.CapsuleBytes...)
	clone.ProjectionHistory = make(map[string][]byte, len(input.ProjectionHistory))
	for key, value := range input.ProjectionHistory {
		clone.ProjectionHistory[key] = append([]byte(nil), value...)
	}
	if input.Previous != nil {
		previous := *input.Previous
		previous.AcceptedHistory = append([]AcceptedRelease(nil), input.Previous.AcceptedHistory...)
		clone.Previous = &previous
	}
	return clone
}
