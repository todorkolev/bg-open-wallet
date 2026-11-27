package witness

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	ProfileID             = "onboarding-synthetic-v1"
	ManifestType          = "application/vnd.bg-open-wallet.release-manifest.v1+jws"
	CheckpointType        = "application/vnd.bg-open-wallet.release-transparency-checkpoint-binding.v1+jws"
	WitnessType           = "application/vnd.bg-open-wallet.release-witness-binding.v1+jws"
	MaximumManifestBytes  = 262144
	MaximumBundleBytes    = 4194304
	MaximumCheckpointData = 1048576
	MaximumWitnessLine    = 65536
)

var allowedDomains = []string{"audit", "independent-review", "release-operator"}

type KeyState string

const (
	Current               KeyState = "CURRENT"
	RetiredValidationOnly KeyState = "RETIRED_VALIDATION_ONLY"
	Next                  KeyState = "NEXT"
	Revoked               KeyState = "REVOKED"
)

type ProjectKey struct {
	LogicalID string
	VersionID string
	ObjectID  string
	Domain    string
	Type      string
	Public    *ecdsa.PublicKey
	NotBefore time.Time
	NotAfter  time.Time
	State     KeyState
}

type ExternalLogKey struct {
	LogicalID string
	VersionID string
	ObjectID  string
	Name      string
	Public    *ecdsa.PublicKey
	NotBefore time.Time
	NotAfter  time.Time
	State     KeyState
}

type ExternalWitnessKey struct {
	LogicalID string
	VersionID string
	ObjectID  string
	Name      string
	Domain    string
	Public    ed25519.PublicKey
	NotBefore time.Time
	NotAfter  time.Time
	State     KeyState
}

type WitnessKeyPair struct {
	Project  ProjectKey
	External ExternalWitnessKey
}

type KeySet struct {
	RunID      string
	RunStart   time.Time
	RunEnd     time.Time
	Manifest   ProjectKey
	Checkpoint ProjectKey
	Log        ExternalLogKey
	Witnesses  map[string]WitnessKeyPair
}

type TreeHead struct {
	Origin string
	Size   uint64
	Root   [32]byte
}

type VerifyInput struct {
	ManifestBytes         []byte
	BundleBytes           []byte
	CapsuleBytes          []byte
	ExpectedBootstrapSPKI string
	ProjectionHistory     map[string][]byte
	DurableAt             time.Time
	Previous              *Predecessor
	ConsistencyPath       [][32]byte
}

// Predecessor is obtained from the witness's durable archive. Keeping the
// checkpoint and manifest digest together prevents a caller from supplying a
// consistency head for one release and a previous_digest for another.
type Predecessor struct {
	Head            TreeHead
	ManifestDigest  string
	AcceptedHistory []AcceptedRelease
}

type Verification struct {
	ManifestDigest string
	PreviousDigest string
	Sequence       uint64
	Head           TreeHead
	Domains        []string
	Accepted       AcceptedRelease
	Rollbacks      []RollbackResolution
}

// ArtifactIdentity is the complete identity of one release artifact set. A
// policy-only successor preserves every field byte-for-byte.
type ArtifactIdentity struct {
	Version                       string `json:"version"`
	BuildID                       string `json:"build_id"`
	SourceCommit                  string `json:"source_commit"`
	ArtifactSetDigest             string `json:"artifact_set_digest"`
	ImplementationLockIndexDigest string `json:"implementation_lock_index_digest"`
	CandidateCutRecordDigest      string `json:"candidate_cut_record_digest"`
}

// AcceptedRelease is the semantic, archive-derived release history used by
// manifest policy verification. Origin fields always identify the earliest
// accepted genesis or artifact-changing sequence for Artifact.
type AcceptedRelease struct {
	Sequence                     uint64           `json:"sequence"`
	ManifestDigest               string           `json:"manifest_digest"`
	BundleDigest                 string           `json:"bundle_digest"`
	ApplicationID                string           `json:"application_id"`
	SignerIdentity               string           `json:"signer_identity"`
	Artifact                     ArtifactIdentity `json:"artifact"`
	ArtifactOriginSequence       uint64           `json:"artifact_origin_sequence"`
	ArtifactOriginManifestDigest string           `json:"artifact_origin_manifest_digest"`
	ArtifactOriginBundleDigest   string           `json:"artifact_origin_bundle_digest"`
}

type RollbackResolution struct {
	Version              string
	Artifact             ArtifactIdentity
	ApplicationID        string
	SignerIdentity       string
	OriginSequence       uint64
	OriginManifestDigest string
	OriginBundleDigest   string
}

type releaseManifest struct {
	ProfileID            string
	RunID                string
	Sequence             uint64
	IssuedAt             time.Time
	ExpiresAt            time.Time
	CapsuleSHA           string
	BootstrapSHA         string
	InitialProjectionSHA string
	PreviousDigest       string
	Artifact             ArtifactIdentity
	MinimumVersion       string
	BlockedVersions      []string
	CompatibleVersions   []string
}

type releaseManifestWire struct {
	SchemaVersion                         int      `json:"schema_version"`
	ProfileID                             string   `json:"profile_id"`
	RunID                                 string   `json:"run_id"`
	ReleaseProfileID                      string   `json:"release_profile_id"`
	ExecutionOverlay                      string   `json:"execution_overlay"`
	ActiveLocalProfileManifestDigest      string   `json:"active_local_profile_manifest_digest"`
	TrustBootstrapDigest                  string   `json:"trust_bootstrap_digest"`
	InitialTrustProjectionDigest          string   `json:"initial_trust_projection_digest"`
	ReleaseVerificationTrustCapsuleDigest string   `json:"release_verification_trust_capsule_digest"`
	ImplementationLockIndexDigest         string   `json:"implementation_lock_index_digest"`
	CandidateCutRecordDigest              string   `json:"candidate_cut_record_digest"`
	DeviceSigningLane                     string   `json:"device_signing_lane"`
	BuildID                               string   `json:"build_id"`
	Version                               string   `json:"version"`
	Sequence                              uint64   `json:"sequence"`
	IssuedAt                              string   `json:"issued_at"`
	ExpiresAt                             string   `json:"expires_at"`
	PreviousDigest                        string   `json:"previous_digest"`
	SourceCommit                          string   `json:"source_commit"`
	ArtifactSetDigest                     string   `json:"artifact_set_digest"`
	MinimumSupportedVersion               string   `json:"minimum_supported_version"`
	BlockedVersions                       []string `json:"blocked_versions"`
	CompatibleRollbackVersions            []string `json:"compatible_rollback_versions"`
}

type bundle struct {
	SchemaVersion   int          `json:"schema_version"`
	ProfileID       string       `json:"profile_id"`
	RunID           string       `json:"run_id"`
	ManifestDigest  string       `json:"release_manifest_digest"`
	CapsuleDigest   string       `json:"release_verification_trust_capsule_digest"`
	CheckpointJWS   string       `json:"checkpoint_binding_jws"`
	CheckpointNote  string       `json:"checkpoint_note_base64url"`
	InclusionProof  string       `json:"inclusion_proof_jcs_base64url"`
	WitnessBindings []witnessRow `json:"witnesses"`
}

type witnessRow struct {
	Domain       string `json:"witness_domain"`
	BindingJWS   string `json:"witness_binding_jws"`
	ExternalLine string `json:"external_cosignature_base64url"`
}

type checkpointBinding struct {
	ProfileID       string `json:"profile_id"`
	RunID           string `json:"run_id"`
	ManifestDigest  string `json:"release_manifest_digest"`
	LogOrigin       string `json:"log_origin"`
	TreeSize        uint64 `json:"tree_size"`
	RootHash        string `json:"root_hash"`
	NoteDigest      string `json:"checkpoint_note_digest"`
	InclusionDigest string `json:"inclusion_proof_digest"`
	IntegratedAt    string `json:"integrated_at"`
}

type witnessBinding struct {
	ProfileID        string `json:"profile_id"`
	RunID            string `json:"run_id"`
	Domain           string `json:"witness_domain"`
	CheckpointDigest string `json:"checkpoint_binding_digest"`
	NoteDigest       string `json:"checkpoint_note_digest"`
	CosignatureHash  string `json:"external_cosignature_digest"`
	WitnessedAt      string `json:"witnessed_at"`
}

type inclusionProof struct {
	LeafIndex uint64   `json:"leaf_index"`
	TreeSize  uint64   `json:"tree_size"`
	Hashes    []string `json:"hashes"`
}

var errReleasePredecessorConflict = errors.New("release does not advance the archived predecessor")

func Verify(in VerifyInput) (Verification, error) {
	if len(in.ManifestBytes) == 0 || len(in.ManifestBytes) > MaximumManifestBytes {
		return Verification{}, errors.New("manifest size outside contract")
	}
	if len(in.BundleBytes) == 0 || len(in.BundleBytes) > MaximumBundleBytes {
		return Verification{}, errors.New("bundle size outside contract")
	}
	keys, trust, err := resolveTrustedKeySet(in.CapsuleBytes, in.ExpectedBootstrapSPKI, in.ProjectionHistory)
	if err != nil {
		return Verification{}, fmt.Errorf("release trust capsule: %w", err)
	}
	if err := validateKeySet(keys); err != nil {
		return Verification{}, err
	}
	manifest, err := verifyManifest(in.ManifestBytes, keys.Manifest, keys)
	if err != nil {
		return Verification{}, fmt.Errorf("manifest: %w", err)
	}
	var b bundle
	if err := decodeExactJCS(in.BundleBytes, &b); err != nil {
		return Verification{}, fmt.Errorf("bundle: %w", err)
	}
	manifestHash := digest(in.ManifestBytes)
	if b.SchemaVersion != 1 || b.ProfileID != ProfileID || b.ProfileID != manifest.ProfileID || b.RunID != manifest.RunID || b.RunID != keys.RunID {
		return Verification{}, errors.New("bundle profile or run mismatch")
	}
	if err := requireDigest(b.ManifestDigest); err != nil || b.ManifestDigest != manifestHash {
		return Verification{}, errors.New("bundle manifest digest mismatch")
	}
	if err := requireDigest(b.CapsuleDigest); err != nil || b.CapsuleDigest != manifest.CapsuleSHA || b.CapsuleDigest != digest(in.CapsuleBytes) {
		return Verification{}, errors.New("release trust capsule binding mismatch")
	}
	if manifest.BootstrapSHA != digest(trust.BootstrapJWS) || manifest.InitialProjectionSHA != digest(trust.InitialProjectionJWS) || !manifest.IssuedAt.Equal(trust.CreatedAt) {
		return Verification{}, errors.New("manifest trust bootstrap, initial projection, or capsule time mismatch")
	}
	note, err := strictRawURLDecode(b.CheckpointNote, MaximumCheckpointData)
	if err != nil {
		return Verification{}, fmt.Errorf("checkpoint note: %w", err)
	}
	proofBytes, err := strictRawURLDecode(b.InclusionProof, MaximumCheckpointData)
	if err != nil {
		return Verification{}, fmt.Errorf("inclusion proof: %w", err)
	}
	checkpointPayload, err := verifyProjectJWS([]byte(b.CheckpointJWS), keys.Checkpoint, manifest.IssuedAt, keys, CheckpointType)
	if err != nil {
		return Verification{}, fmt.Errorf("checkpoint binding: %w", err)
	}
	var checkpoint checkpointBinding
	if err := decodeExactJCS(checkpointPayload, &checkpoint); err != nil {
		return Verification{}, fmt.Errorf("checkpoint payload: %w", err)
	}
	integratedAt, err := parseTime(checkpoint.IntegratedAt)
	if err != nil {
		return Verification{}, fmt.Errorf("integrated_at: %w", err)
	}
	if checkpoint.ProfileID != manifest.ProfileID || checkpoint.RunID != manifest.RunID || checkpoint.ManifestDigest != manifestHash || checkpoint.NoteDigest != digest(note) || checkpoint.InclusionDigest != digest(proofBytes) {
		return Verification{}, errors.New("checkpoint exact-byte binding mismatch")
	}
	if integratedAt.Before(manifest.IssuedAt) || integratedAt.After(manifest.ExpiresAt) || !inside(integratedAt, keys.RunStart, keys.RunEnd) || !inside(integratedAt, keys.Checkpoint.NotBefore, keys.Checkpoint.NotAfter) || !inside(integratedAt, keys.Log.NotBefore, keys.Log.NotAfter) {
		return Verification{}, errors.New("checkpoint signed time outside allowed order, key interval, or run")
	}
	head, err := verifyCheckpointNote(note, checkpoint, keys.Log, keys.RunID)
	if err != nil {
		return Verification{}, err
	}
	var proof inclusionProof
	if err := decodeExactJCS(proofBytes, &proof); err != nil {
		return Verification{}, fmt.Errorf("inclusion proof JCS: %w", err)
	}
	if proof.TreeSize != head.Size {
		return Verification{}, errors.New("inclusion proof tree size mismatch")
	}
	proofPath, err := decodeHashPath(proof.Hashes)
	if err != nil {
		return Verification{}, err
	}
	if err := VerifyInclusion(in.ManifestBytes, proof.LeafIndex, proof.TreeSize, proofPath, head.Root); err != nil {
		return Verification{}, err
	}
	if manifest.Sequence == 0 {
		if manifest.PreviousDigest != strings.Repeat("0", 64) {
			return Verification{}, errors.New("genesis manifest previous digest must be zero")
		}
		if in.Previous != nil {
			return Verification{}, errReleasePredecessorConflict
		}
		if head.Size != 1 {
			return Verification{}, errors.New("genesis release must bind the one-leaf log genesis")
		}
	} else {
		if in.Previous == nil {
			return Verification{}, errReleasePredecessorConflict
		}
		if requireDigest(in.Previous.ManifestDigest) != nil || manifest.PreviousDigest != in.Previous.ManifestDigest {
			return Verification{}, errReleasePredecessorConflict
		}
		if in.Previous.Head.Origin != head.Origin {
			return Verification{}, errors.New("checkpoint origin changed")
		}
		if err := VerifyConsistency(in.Previous.Head.Size, head.Size, in.Previous.Head.Root, head.Root, in.ConsistencyPath); err != nil {
			return Verification{}, fmt.Errorf("split view or inconsistent tree: %w", err)
		}
	}
	accepted, rollbacks, err := validateManifestPolicy(manifest, in.Previous, manifestHash, digest(in.BundleBytes), keys.Manifest.Public)
	if err != nil {
		return Verification{}, fmt.Errorf("manifest policy: %w", err)
	}
	if len(b.WitnessBindings) < 2 || len(b.WitnessBindings) > 3 {
		return Verification{}, errors.New("witness quorum must contain two or three rows")
	}
	checkpointHash := digest([]byte(b.CheckpointJWS))
	domains := make([]string, 0, len(b.WitnessBindings))
	previousDomain := ""
	for _, row := range b.WitnessBindings {
		if row.Domain <= previousDomain || !isAllowedDomain(row.Domain) {
			return Verification{}, errors.New("witness rows are not ordered unique allowlisted domains")
		}
		previousDomain = row.Domain
		pair, ok := keys.Witnesses[row.Domain]
		if !ok {
			return Verification{}, errors.New("unknown witness domain key")
		}
		line, err := strictRawURLDecode(row.ExternalLine, MaximumWitnessLine)
		if err != nil {
			return Verification{}, fmt.Errorf("witness %s line: %w", row.Domain, err)
		}
		payload, err := verifyProjectJWS([]byte(row.BindingJWS), pair.Project, manifest.IssuedAt, keys, WitnessType)
		if err != nil {
			return Verification{}, fmt.Errorf("witness %s binding: %w", row.Domain, err)
		}
		var binding witnessBinding
		if err := decodeExactJCS(payload, &binding); err != nil {
			return Verification{}, fmt.Errorf("witness %s payload: %w", row.Domain, err)
		}
		witnessedAt, err := parseTime(binding.WitnessedAt)
		if err != nil {
			return Verification{}, fmt.Errorf("witness %s time: %w", row.Domain, err)
		}
		if binding.ProfileID != manifest.ProfileID || binding.RunID != manifest.RunID || binding.Domain != row.Domain || binding.CheckpointDigest != checkpointHash || binding.NoteDigest != digest(note) || binding.CosignatureHash != digest(line) {
			return Verification{}, fmt.Errorf("witness %s exact-byte binding mismatch", row.Domain)
		}
		if witnessedAt.Before(integratedAt) || witnessedAt.After(manifest.ExpiresAt) || !inside(witnessedAt, keys.RunStart, keys.RunEnd) || !inside(witnessedAt, pair.Project.NotBefore, pair.Project.NotAfter) || !inside(witnessedAt, pair.External.NotBefore, pair.External.NotAfter) {
			return Verification{}, fmt.Errorf("witness %s time outside order, key interval, or run", row.Domain)
		}
		if err := verifyCosignature(line, noteBody(note), witnessedAt, pair.External); err != nil {
			return Verification{}, fmt.Errorf("witness %s external cosignature: %w", row.Domain, err)
		}
		domains = append(domains, row.Domain)
	}
	deadline := manifest.IssuedAt.Add(15 * time.Minute)
	if in.DurableAt.Before(manifest.IssuedAt) || in.DurableAt.After(deadline) || !in.DurableAt.Before(manifest.ExpiresAt) {
		return Verification{}, errors.New("durable quorum missed the 15-minute or expiry deadline")
	}
	return Verification{ManifestDigest: manifestHash, PreviousDigest: manifest.PreviousDigest, Sequence: manifest.Sequence, Head: head, Domains: domains, Accepted: accepted, Rollbacks: rollbacks}, nil
}

func verifyManifest(compact []byte, key ProjectKey, keys KeySet) (releaseManifest, error) {
	payload, err := verifyProjectJWS(compact, key, key.NotBefore, keys, ManifestType)
	if err != nil {
		return releaseManifest{}, err
	}
	var wire releaseManifestWire
	if err := decodeExactJCS(payload, &wire); err != nil {
		return releaseManifest{}, err
	}
	issued, err := parseTime(wire.IssuedAt)
	if err != nil {
		return releaseManifest{}, err
	}
	expires, err := parseTime(wire.ExpiresAt)
	if err != nil {
		return releaseManifest{}, err
	}
	if wire.SchemaVersion != 1 || wire.ProfileID != ProfileID || wire.RunID != keys.RunID || wire.ReleaseProfileID != "V1-A_SYNTHETIC_SIGNING_ONLY" || wire.ExecutionOverlay != "SYNTHETIC_E2E_V1" || !isAllowedDeviceSigningLane(wire.DeviceSigningLane) || wire.BlockedVersions == nil || wire.CompatibleRollbackVersions == nil {
		return releaseManifest{}, errors.New("manifest profile or run mismatch")
	}
	if err := validateRunID(wire.RunID); err != nil {
		return releaseManifest{}, err
	}
	if !expires.Equal(issued.Add(24*time.Hour)) || !inside(issued, keys.RunStart, keys.RunEnd) || !inside(issued, key.NotBefore, key.NotAfter) || expires.After(keys.RunEnd.Add(24*time.Hour)) {
		return releaseManifest{}, errors.New("manifest time horizon is invalid")
	}
	for _, value := range []string{wire.ActiveLocalProfileManifestDigest, wire.TrustBootstrapDigest, wire.InitialTrustProjectionDigest, wire.ReleaseVerificationTrustCapsuleDigest, wire.ImplementationLockIndexDigest, wire.CandidateCutRecordDigest, wire.PreviousDigest, wire.ArtifactSetDigest} {
		if err := requireDigest(value); err != nil {
			return releaseManifest{}, err
		}
	}
	if err := validateBuildID(wire.BuildID); err != nil {
		return releaseManifest{}, err
	}
	version, err := parseReleaseVersion(wire.Version)
	if err != nil {
		return releaseManifest{}, fmt.Errorf("manifest version: %w", err)
	}
	minimum, err := parseReleaseVersion(wire.MinimumSupportedVersion)
	if err != nil {
		return releaseManifest{}, fmt.Errorf("manifest minimum supported version: %w", err)
	}
	if err := validateVersionList(wire.BlockedVersions); err != nil {
		return releaseManifest{}, fmt.Errorf("manifest blocked versions: %w", err)
	}
	if err := validateVersionList(wire.CompatibleRollbackVersions); err != nil {
		return releaseManifest{}, fmt.Errorf("manifest compatible rollback versions: %w", err)
	}
	blocked := make(map[string]struct{}, len(wire.BlockedVersions))
	for _, value := range wire.BlockedVersions {
		parsed, _ := parseReleaseVersion(value)
		if compareReleaseVersions(parsed, version) > 0 {
			return releaseManifest{}, errors.New("manifest blocked version is newer than head version")
		}
		blocked[value] = struct{}{}
	}
	for _, value := range wire.CompatibleRollbackVersions {
		parsed, _ := parseReleaseVersion(value)
		if _, exists := blocked[value]; exists || compareReleaseVersions(parsed, minimum) < 0 || compareReleaseVersions(parsed, version) >= 0 {
			return releaseManifest{}, errors.New("manifest compatible rollback policy is invalid")
		}
	}
	if len(wire.SourceCommit) != 40 {
		return releaseManifest{}, errors.New("manifest source commit must be lowercase Git SHA-1 hex")
	}
	if _, err := hex.DecodeString(wire.SourceCommit); err != nil || strings.ToLower(wire.SourceCommit) != wire.SourceCommit {
		return releaseManifest{}, errors.New("manifest source commit must be lowercase Git SHA-1 hex")
	}
	if wire.Sequence == 0 && (wire.PreviousDigest != strings.Repeat("0", 64) || wire.MinimumSupportedVersion != wire.Version || len(wire.BlockedVersions) != 0 || len(wire.CompatibleRollbackVersions) != 0) {
		return releaseManifest{}, errors.New("genesis manifest version policy is invalid")
	}
	if wire.Sequence > 0 && wire.PreviousDigest == strings.Repeat("0", 64) {
		return releaseManifest{}, errors.New("non-genesis manifest cannot use the genesis previous digest")
	}
	return releaseManifest{
		ProfileID: wire.ProfileID, RunID: wire.RunID, Sequence: wire.Sequence,
		IssuedAt: issued, ExpiresAt: expires, CapsuleSHA: wire.ReleaseVerificationTrustCapsuleDigest,
		BootstrapSHA: wire.TrustBootstrapDigest, InitialProjectionSHA: wire.InitialTrustProjectionDigest,
		PreviousDigest: wire.PreviousDigest,
		Artifact: ArtifactIdentity{
			Version: wire.Version, BuildID: wire.BuildID, SourceCommit: wire.SourceCommit,
			ArtifactSetDigest: wire.ArtifactSetDigest, ImplementationLockIndexDigest: wire.ImplementationLockIndexDigest,
			CandidateCutRecordDigest: wire.CandidateCutRecordDigest,
		},
		MinimumVersion:     wire.MinimumSupportedVersion,
		BlockedVersions:    append([]string(nil), wire.BlockedVersions...),
		CompatibleVersions: append([]string(nil), wire.CompatibleRollbackVersions...),
	}, nil
}

type releaseVersion [3]uint16

func parseReleaseVersion(value string) (releaseVersion, error) {
	parts := strings.Split(value, ".")
	if len(parts) != 3 {
		return releaseVersion{}, errors.New("must contain exactly three numeric components")
	}
	var result releaseVersion
	for index, part := range parts {
		if !isCanonicalDecimal(part) {
			return releaseVersion{}, errors.New("component is not canonical decimal")
		}
		parsed, err := strconv.ParseUint(part, 10, 16)
		if err != nil || parsed > 999 {
			return releaseVersion{}, errors.New("component is outside 0..999")
		}
		result[index] = uint16(parsed)
	}
	return result, nil
}

func compareReleaseVersions(left, right releaseVersion) int {
	for index := range left {
		if left[index] < right[index] {
			return -1
		}
		if left[index] > right[index] {
			return 1
		}
	}
	return 0
}

type versionResolution struct {
	Artifact             ArtifactIdentity
	ApplicationID        string
	SignerIdentity       string
	OriginSequence       uint64
	OriginManifestDigest string
	OriginBundleDigest   string
}

func validateManifestPolicy(manifest releaseManifest, predecessor *Predecessor, manifestDigest, bundleDigest string, signer *ecdsa.PublicKey) (AcceptedRelease, []RollbackResolution, error) {
	applicationID, err := manifestApplicationID(manifest.RunID)
	if err != nil {
		return AcceptedRelease{}, nil, err
	}
	signerIdentity, err := manifestSignerIdentity(signer)
	if err != nil {
		return AcceptedRelease{}, nil, err
	}
	history := []AcceptedRelease(nil)
	if predecessor != nil {
		history = predecessor.AcceptedHistory
	}
	if uint64(len(history)) != manifest.Sequence {
		return AcceptedRelease{}, nil, errors.New("accepted history is not complete through the predecessor sequence")
	}
	resolutions, err := validateAcceptedHistory(history, applicationID, signerIdentity)
	if err != nil {
		return AcceptedRelease{}, nil, err
	}

	accepted := AcceptedRelease{
		Sequence: manifest.Sequence, ManifestDigest: manifestDigest, BundleDigest: bundleDigest,
		ApplicationID: applicationID, SignerIdentity: signerIdentity, Artifact: manifest.Artifact,
		ArtifactOriginSequence: manifest.Sequence, ArtifactOriginManifestDigest: manifestDigest,
		ArtifactOriginBundleDigest: bundleDigest,
	}
	policyOnly := false
	if manifest.Sequence > 0 {
		if predecessor == nil || len(history) == 0 || predecessor.ManifestDigest != history[len(history)-1].ManifestDigest {
			return AcceptedRelease{}, nil, errors.New("accepted history does not end at the archived predecessor")
		}
		policyOnly, err = validateArtifactSuccessor(history[len(history)-1].Artifact, manifest.Artifact)
		if err != nil {
			return AcceptedRelease{}, nil, err
		}
		if policyOnly {
			origin := history[len(history)-1]
			accepted.ArtifactOriginSequence = origin.ArtifactOriginSequence
			accepted.ArtifactOriginManifestDigest = origin.ArtifactOriginManifestDigest
			accepted.ArtifactOriginBundleDigest = origin.ArtifactOriginBundleDigest
		}
	}
	if resolved, exists := resolutions[manifest.Artifact.Version]; exists && resolved.Artifact != manifest.Artifact {
		return AcceptedRelease{}, nil, errors.New("accepted version resolves to a different artifact identity")
	}

	currentVersion, _ := parseReleaseVersion(manifest.Artifact.Version)
	minimumVersion, _ := parseReleaseVersion(manifest.MinimumVersion)
	minimumComparison := compareReleaseVersions(minimumVersion, currentVersion)
	if manifest.MinimumVersion != manifest.Artifact.Version {
		if minimumComparison > 0 {
			if !policyOnly {
				return AcceptedRelease{}, nil, errors.New("future minimum is permitted only on a policy-only successor")
			}
		} else if _, exists := resolutions[manifest.MinimumVersion]; !exists {
			return AcceptedRelease{}, nil, errors.New("minimum supported version does not resolve to accepted history")
		}
	}

	blocked := make(map[string]struct{}, len(manifest.BlockedVersions))
	for _, version := range manifest.BlockedVersions {
		if version == manifest.Artifact.Version {
			if !policyOnly {
				return AcceptedRelease{}, nil, errors.New("genesis or artifact-changing head cannot block its own artifact")
			}
		} else if _, exists := resolutions[version]; !exists {
			return AcceptedRelease{}, nil, fmt.Errorf("blocked version %s does not resolve to accepted history", version)
		}
		blocked[version] = struct{}{}
	}

	rollbacks := make([]RollbackResolution, 0, len(manifest.CompatibleVersions))
	for _, version := range manifest.CompatibleVersions {
		resolved, exists := resolutions[version]
		if !exists {
			return AcceptedRelease{}, nil, fmt.Errorf("compatible rollback version %s does not resolve to accepted history", version)
		}
		if _, blockedVersion := blocked[version]; blockedVersion || compareReleaseVersions(mustReleaseVersion(version), minimumVersion) < 0 || compareReleaseVersions(mustReleaseVersion(version), currentVersion) >= 0 {
			return AcceptedRelease{}, nil, errors.New("compatible rollback version violates minimum, blocked, or historical ordering")
		}
		rollbacks = append(rollbacks, RollbackResolution{
			Version: version, Artifact: resolved.Artifact, ApplicationID: resolved.ApplicationID,
			SignerIdentity: resolved.SignerIdentity, OriginSequence: resolved.OriginSequence,
			OriginManifestDigest: resolved.OriginManifestDigest, OriginBundleDigest: resolved.OriginBundleDigest,
		})
	}
	if !policyOnly {
		if minimumComparison > 0 {
			return AcceptedRelease{}, nil, errors.New("genesis or artifact-changing head is below its minimum")
		}
		if _, isBlocked := blocked[manifest.Artifact.Version]; isBlocked {
			return AcceptedRelease{}, nil, errors.New("genesis or artifact-changing head is blocked")
		}
	}
	return accepted, rollbacks, nil
}

func validateAcceptedHistory(history []AcceptedRelease, applicationID, signerIdentity string) (map[string]versionResolution, error) {
	resolutions := make(map[string]versionResolution)
	for index, entry := range history {
		if err := validateAcceptedReleaseShape(entry); err != nil {
			return nil, fmt.Errorf("accepted history sequence %d: %w", index, err)
		}
		if entry.Sequence != uint64(index) || entry.ApplicationID != applicationID || entry.SignerIdentity != signerIdentity {
			return nil, errors.New("accepted history sequence, application ID, or signer identity mismatch")
		}
		if index == 0 {
			if entry.ArtifactOriginSequence != 0 || entry.ArtifactOriginManifestDigest != entry.ManifestDigest || entry.ArtifactOriginBundleDigest != entry.BundleDigest {
				return nil, errors.New("genesis artifact origin is not self-identifying")
			}
		} else {
			policyOnly, err := validateArtifactSuccessor(history[index-1].Artifact, entry.Artifact)
			if err != nil {
				return nil, fmt.Errorf("accepted history transition %d: %w", index, err)
			}
			if policyOnly {
				previous := history[index-1]
				if entry.ArtifactOriginSequence != previous.ArtifactOriginSequence || entry.ArtifactOriginManifestDigest != previous.ArtifactOriginManifestDigest || entry.ArtifactOriginBundleDigest != previous.ArtifactOriginBundleDigest {
					return nil, errors.New("policy-only history entry replaced the earliest artifact origin or bundle")
				}
			} else if entry.ArtifactOriginSequence != entry.Sequence || entry.ArtifactOriginManifestDigest != entry.ManifestDigest || entry.ArtifactOriginBundleDigest != entry.BundleDigest {
				return nil, errors.New("artifact-changing history entry is not its own origin")
			}
		}
		resolved := versionResolution{
			Artifact: entry.Artifact, ApplicationID: entry.ApplicationID, SignerIdentity: entry.SignerIdentity,
			OriginSequence: entry.ArtifactOriginSequence, OriginManifestDigest: entry.ArtifactOriginManifestDigest,
			OriginBundleDigest: entry.ArtifactOriginBundleDigest,
		}
		if existing, exists := resolutions[entry.Artifact.Version]; exists {
			if existing != resolved {
				return nil, errors.New("same accepted version has a different or ambiguous artifact resolution")
			}
		} else {
			resolutions[entry.Artifact.Version] = resolved
		}
	}
	return resolutions, nil
}

func validateArtifactSuccessor(previous, current ArtifactIdentity) (bool, error) {
	if previous == current {
		return true, nil
	}
	if previous.ArtifactSetDigest == current.ArtifactSetDigest {
		return false, errors.New("partial successor changed the artifact tuple without changing the artifact set")
	}
	previousVersion, err := parseReleaseVersion(previous.Version)
	if err != nil {
		return false, errors.New("archived predecessor version is invalid")
	}
	currentVersion, err := parseReleaseVersion(current.Version)
	if err != nil {
		return false, errors.New("successor version is invalid")
	}
	previousBuild, err := strconv.ParseUint(previous.BuildID, 10, 31)
	if err != nil {
		return false, errors.New("archived predecessor build ID is invalid")
	}
	currentBuild, err := strconv.ParseUint(current.BuildID, 10, 31)
	if err != nil {
		return false, errors.New("successor build ID is invalid")
	}
	if compareReleaseVersions(currentVersion, previousVersion) <= 0 || currentBuild <= previousBuild {
		return false, errors.New("artifact-changing successor must strictly increase version and build ID")
	}
	return false, nil
}

func validateAcceptedReleaseShape(entry AcceptedRelease) error {
	for _, value := range []string{entry.ManifestDigest, entry.BundleDigest, entry.SignerIdentity, entry.Artifact.ArtifactSetDigest, entry.Artifact.ImplementationLockIndexDigest, entry.Artifact.CandidateCutRecordDigest, entry.ArtifactOriginManifestDigest, entry.ArtifactOriginBundleDigest} {
		if requireDigest(value) != nil {
			return errors.New("accepted release contains an invalid digest")
		}
	}
	if entry.ApplicationID == "" || entry.ArtifactOriginSequence > entry.Sequence || validateBuildID(entry.Artifact.BuildID) != nil {
		return errors.New("accepted release identity or origin is invalid")
	}
	if _, err := parseReleaseVersion(entry.Artifact.Version); err != nil {
		return errors.New("accepted release version is invalid")
	}
	if len(entry.Artifact.SourceCommit) != 40 || strings.ToLower(entry.Artifact.SourceCommit) != entry.Artifact.SourceCommit {
		return errors.New("accepted release source commit is invalid")
	}
	if decoded, err := hex.DecodeString(entry.Artifact.SourceCommit); err != nil || len(decoded) != 20 {
		return errors.New("accepted release source commit is invalid")
	}
	return nil
}

func manifestApplicationID(runID string) (string, error) {
	decoded, err := strictRawURLDecode(runID, 16)
	if err != nil || len(decoded) != 16 {
		return "", errors.New("cannot derive manifest application ID from run ID")
	}
	return "bg.openwallet.synthetic.r" + hex.EncodeToString(decoded) + ".wallet", nil
}

func manifestSignerIdentity(public *ecdsa.PublicKey) (string, error) {
	if public == nil {
		return "", errors.New("manifest signer public key is missing")
	}
	spki, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		return "", errors.New("manifest signer public key is invalid")
	}
	return digest(spki), nil
}

func mustReleaseVersion(value string) releaseVersion {
	parsed, _ := parseReleaseVersion(value)
	return parsed
}

func validateVersionList(values []string) error {
	var previous releaseVersion
	for index, value := range values {
		parsed, err := parseReleaseVersion(value)
		if err != nil {
			return err
		}
		if index > 0 && compareReleaseVersions(previous, parsed) >= 0 {
			return errors.New("versions must be numeric ascending and unique")
		}
		previous = parsed
	}
	return nil
}

func validateBuildID(value string) error {
	if !isCanonicalDecimal(value) {
		return errors.New("manifest build ID is not canonical decimal")
	}
	parsed, err := strconv.ParseUint(value, 10, 31)
	if err != nil || parsed == 0 || parsed > 2100000000 {
		return errors.New("manifest build ID is outside 1..2100000000")
	}
	return nil
}

func isCanonicalDecimal(value string) bool {
	if value == "" || len(value) > 1 && value[0] == '0' {
		return false
	}
	for index := range value {
		if value[index] < '0' || value[index] > '9' {
			return false
		}
	}
	return true
}

func isAllowedDeviceSigningLane(value string) bool {
	return value == "PHYSICAL_DEVICE" || value == "SYNTHETIC_ADAPTER"
}

func verifyProjectJWS(compact []byte, key ProjectKey, signedAt time.Time, keys KeySet, expectedType string) ([]byte, error) {
	if key.State != Current || key.Public == nil || key.Public.Curve != elliptic.P256() || key.Type != expectedType || key.VersionID == "" || key.LogicalID == "" || key.ObjectID == "" {
		return nil, errors.New("project key is not the exact current P-256 key")
	}
	parts := strings.Split(string(compact), ".")
	if len(parts) != 3 {
		return nil, errors.New("compact JWS must have three segments")
	}
	headerBytes, err := strictRawURLDecode(parts[0], 4096)
	if err != nil {
		return nil, err
	}
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
		Typ string `json:"typ"`
	}
	if err := decodeExactJCS(headerBytes, &header); err != nil {
		return nil, err
	}
	if header.Alg != "ES256" || header.Kid != key.VersionID || header.Typ != expectedType {
		return nil, errors.New("JWS protected header key or type mismatch")
	}
	payload, err := strictRawURLDecode(parts[1], MaximumManifestBytes)
	if err != nil {
		return nil, err
	}
	if _, err := canonicalBytes(payload); err != nil {
		return nil, fmt.Errorf("JWS payload is not canonical JSON: %w", err)
	}
	signature, err := strictRawURLDecode(parts[2], 64)
	if err != nil || len(signature) != 64 {
		return nil, errors.New("JWS signature must be exact P1363 ES256")
	}
	r := new(big.Int).SetBytes(signature[:32])
	s := new(big.Int).SetBytes(signature[32:])
	if r.Sign() <= 0 || s.Sign() <= 0 || s.Cmp(new(big.Int).Rsh(new(big.Int).Set(key.Public.Params().N), 1)) > 0 {
		return nil, errors.New("JWS signature is invalid or high-S")
	}
	h := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(key.Public, h[:], r, s) {
		return nil, errors.New("JWS signature verification failed")
	}
	if !inside(signedAt, key.NotBefore, key.NotAfter) || !inside(signedAt, keys.RunStart, keys.RunEnd.Add(24*time.Hour)) {
		return nil, errors.New("project signature outside key or run horizon")
	}
	return payload, nil
}

func verifyCheckpointNote(note []byte, binding checkpointBinding, key ExternalLogKey, runID string) (TreeHead, error) {
	if len(note) == 0 || len(note) > MaximumCheckpointData || !utf8.Valid(note) || bytes.Contains(note, []byte{'\r'}) {
		return TreeHead{}, errors.New("checkpoint note encoding invalid")
	}
	parts := bytes.Split(note, []byte("\n\n"))
	if len(parts) != 2 || len(parts[0]) == 0 || len(parts[1]) == 0 || !bytes.HasSuffix(parts[1], []byte{'\n'}) || bytes.Count(parts[1], []byte{'\n'}) != 1 {
		return TreeHead{}, errors.New("checkpoint must contain one exact signature line")
	}
	body := append(append([]byte(nil), parts[0]...), '\n')
	lines := strings.Split(string(parts[0]), "\n")
	if len(lines) < 3 {
		return TreeHead{}, errors.New("checkpoint body needs origin, size, and root")
	}
	for _, line := range lines {
		if line == "" {
			return TreeHead{}, errors.New("checkpoint body contains empty line")
		}
	}
	size, err := parseCanonicalUint(lines[1])
	if err != nil {
		return TreeHead{}, err
	}
	rootBytes, err := strictStdDecode(lines[2], 32)
	if err != nil || len(rootBytes) != 32 {
		return TreeHead{}, errors.New("checkpoint root is not exact padded base64 SHA-256")
	}
	var root [32]byte
	copy(root[:], rootBytes)
	expectedOrigin := "bg-open-wallet.test/release-transparency/" + runID
	if lines[0] != expectedOrigin || binding.LogOrigin != expectedOrigin || size != binding.TreeSize || hex.EncodeToString(root[:]) != binding.RootHash {
		return TreeHead{}, errors.New("checkpoint parsed fields mismatch project binding")
	}
	if key.State != Current || key.Public == nil || key.Public.Curve != elliptic.P256() {
		return TreeHead{}, errors.New("external log key is not current P-256")
	}
	name, raw, err := parseSignatureLine(parts[1])
	if err != nil || name != key.Name || len(raw) < 5 {
		return TreeHead{}, errors.New("checkpoint signature line key mismatch")
	}
	expectedID, err := logKeyID(key.Public)
	if err != nil || !bytes.Equal(raw[:4], expectedID[:]) {
		return TreeHead{}, errors.New("checkpoint C2SP key ID mismatch")
	}
	if err := verifyECDSADER(key.Public, body, raw[4:]); err != nil {
		return TreeHead{}, fmt.Errorf("checkpoint signature: %w", err)
	}
	return TreeHead{Origin: lines[0], Size: size, Root: root}, nil
}

func noteBody(note []byte) []byte {
	parts := bytes.SplitN(note, []byte("\n\n"), 2)
	return append(append([]byte(nil), parts[0]...), '\n')
}

func verifyCosignature(line, body []byte, witnessedAt time.Time, key ExternalWitnessKey) error {
	if len(line) == 0 || len(line) > MaximumWitnessLine || !utf8.Valid(line) || bytes.Contains(line, []byte{'\r'}) || bytes.Count(line, []byte{'\n'}) != 1 || !bytes.HasSuffix(line, []byte{'\n'}) {
		return errors.New("cosignature line encoding invalid")
	}
	name, raw, err := parseSignatureLine(line)
	if err != nil || name != key.Name || len(raw) != 4+8+ed25519.SignatureSize {
		return errors.New("cosignature line key or length mismatch")
	}
	expectedID := witnessKeyID(key.Name, key.Public)
	if !bytes.Equal(raw[:4], expectedID[:]) {
		return errors.New("cosignature C2SP key ID mismatch")
	}
	seconds := binary.BigEndian.Uint64(raw[4:12])
	if seconds > uint64(^uint64(0)>>1) || int64(seconds) != witnessedAt.Unix() {
		return errors.New("cosignature timestamp mismatch")
	}
	message := []byte("cosignature/v1\ntime " + strconv.FormatUint(seconds, 10) + "\n")
	message = append(message, body...)
	if !ed25519.Verify(key.Public, message, raw[12:]) {
		return errors.New("Ed25519 cosignature verification failed")
	}
	return nil
}

func parseSignatureLine(line []byte) (string, []byte, error) {
	const prefix = "— "
	if !bytes.HasPrefix(line, []byte(prefix)) || !bytes.HasSuffix(line, []byte{'\n'}) {
		return "", nil, errors.New("invalid signed-note line framing")
	}
	content := string(line[len(prefix) : len(line)-1])
	if strings.Count(content, " ") != 1 {
		return "", nil, errors.New("invalid signed-note line fields")
	}
	name, encoded, _ := strings.Cut(content, " ")
	if name == "" || strings.ContainsAny(name, "+\t\r\n") {
		return "", nil, errors.New("invalid key name")
	}
	raw, err := strictStdDecode(encoded, MaximumWitnessLine)
	if err != nil {
		return "", nil, err
	}
	return name, raw, nil
}

func verifyECDSADER(key *ecdsa.PublicKey, message, signature []byte) error {
	var parsed struct{ R, S *big.Int }
	rest, err := asn1.Unmarshal(signature, &parsed)
	if err != nil || len(rest) != 0 || parsed.R == nil || parsed.S == nil {
		return errors.New("non-canonical ECDSA DER")
	}
	canonical, err := asn1.Marshal(parsed)
	if err != nil || !bytes.Equal(canonical, signature) || parsed.R.Sign() <= 0 || parsed.S.Sign() <= 0 || parsed.S.Cmp(new(big.Int).Rsh(new(big.Int).Set(key.Params().N), 1)) > 0 {
		return errors.New("invalid or high-S ECDSA signature")
	}
	h := sha256.Sum256(message)
	if !ecdsa.Verify(key, h[:], parsed.R, parsed.S) {
		return errors.New("ECDSA signature verification failed")
	}
	return nil
}

func validateKeySet(keys KeySet) error {
	runDuration := keys.RunEnd.Sub(keys.RunStart)
	if err := validateRunID(keys.RunID); err != nil || runDuration <= 24*time.Hour || runDuration > 30*24*time.Hour {
		return errors.New("invalid run key context")
	}
	if keys.Manifest.LogicalID != "release-manifest-signer" || keys.Checkpoint.LogicalID != "transparency-log-signer" || keys.Log.LogicalID != "transparency-log-c2sp-note-signer" || keys.Log.VersionID == "" || keys.Log.Public == nil || keys.Log.State != Current {
		return errors.New("required log key roles missing")
	}
	objects := map[string]bool{}
	logical := map[string]bool{}
	publicMaterials := map[string]bool{}
	add := func(logicalID, objectID string, public any) error {
		if logicalID == "" || objectID == "" || logical[logicalID] || objects[objectID] {
			return errors.New("signing key logical or private-object reuse")
		}
		material, err := canonicalPublicBytes(public)
		if err != nil || publicMaterials[string(material)] {
			return errors.New("signing key public material reuse")
		}
		logical[logicalID], objects[objectID] = true, true
		publicMaterials[string(material)] = true
		return nil
	}
	for _, key := range []struct {
		logical, object string
		public          any
	}{{keys.Manifest.LogicalID, keys.Manifest.ObjectID, keys.Manifest.Public}, {keys.Checkpoint.LogicalID, keys.Checkpoint.ObjectID, keys.Checkpoint.Public}, {keys.Log.LogicalID, keys.Log.ObjectID, keys.Log.Public}} {
		if err := add(key.logical, key.object, key.public); err != nil {
			return err
		}
	}
	if len(keys.Witnesses) != 3 {
		return errors.New("exact three witness domains required")
	}
	for _, domain := range allowedDomains {
		pair, ok := keys.Witnesses[domain]
		if !ok || pair.Project.Domain != domain || pair.External.Domain != domain || pair.Project.LogicalID != "witness-"+domain || pair.External.LogicalID != "witness-"+domain+"-c2sp" || pair.Project.Type != WitnessType || pair.Project.VersionID == "" || pair.Project.Public == nil || pair.Project.Public.Curve != elliptic.P256() || pair.External.VersionID == "" || len(pair.External.Public) != ed25519.PublicKeySize || pair.Project.State != Current || pair.External.State != Current {
			return errors.New("witness domain key profile mismatch")
		}
		if err := add(pair.Project.LogicalID, pair.Project.ObjectID, pair.Project.Public); err != nil {
			return err
		}
		if err := add(pair.External.LogicalID, pair.External.ObjectID, pair.External.Public); err != nil {
			return err
		}
	}
	return nil
}

func logKeyID(key *ecdsa.PublicKey) ([4]byte, error) {
	var id [4]byte
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return id, err
	}
	sum := sha256.Sum256(der)
	copy(id[:], sum[:4])
	return id, nil
}

func witnessKeyID(name string, key ed25519.PublicKey) [4]byte {
	b := append([]byte(name+"\n\x04"), key...)
	sum := sha256.Sum256(b)
	var id [4]byte
	copy(id[:], sum[:4])
	return id
}

func decodeHashPath(values []string) ([][32]byte, error) {
	if len(values) > 64 {
		return nil, errors.New("Merkle proof exceeds bound")
	}
	result := make([][32]byte, len(values))
	for i, value := range values {
		if err := requireDigest(value); err != nil {
			return nil, fmt.Errorf("invalid Merkle hash %d", i)
		}
		raw, _ := hex.DecodeString(value)
		copy(result[i][:], raw)
	}
	return result, nil
}

func strictRawURLDecode(value string, maximum int) ([]byte, error) {
	if len(value) > base64.RawURLEncoding.EncodedLen(maximum) || strings.Contains(value, "=") {
		return nil, errors.New("base64url exceeds bound or contains padding")
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(value)
	if err != nil || len(decoded) > maximum || base64.RawURLEncoding.EncodeToString(decoded) != value {
		return nil, errors.New("non-canonical base64url")
	}
	return decoded, nil
}

func strictStdDecode(value string, maximum int) ([]byte, error) {
	decoded, err := base64.StdEncoding.Strict().DecodeString(value)
	if err != nil || len(decoded) > maximum || base64.StdEncoding.EncodeToString(decoded) != value {
		return nil, errors.New("non-canonical padded base64")
	}
	return decoded, nil
}

func decodeExactJCS(data []byte, target any) error {
	if _, err := canonicalBytes(data); err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if decoder.Decode(new(any)) == nil {
		return errors.New("trailing JSON value")
	}
	return nil
}

func decodeJCS(data []byte, target any) error {
	if _, err := canonicalBytes(data); err != nil {
		return err
	}
	return json.Unmarshal(data, target)
}

func canonicalBytes(data []byte) ([]byte, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, err
	}
	if decoder.Decode(new(any)) == nil {
		return nil, errors.New("trailing JSON value")
	}
	if err := rejectDuplicateMembers(data); err != nil {
		return nil, err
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
	decoder.UseNumber()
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

func parseTime(value string) (time.Time, error) {
	parsed, err := time.Parse("2006-01-02T15:04:05Z", value)
	if err != nil || parsed.Format("2006-01-02T15:04:05Z") != value {
		return time.Time{}, errors.New("time must be RFC3339 UTC seconds Z")
	}
	return parsed, nil
}

func parseCanonicalUint(value string) (uint64, error) {
	if value == "" || (len(value) > 1 && value[0] == '0') || strings.IndexFunc(value, func(r rune) bool { return r < '0' || r > '9' }) >= 0 {
		return 0, errors.New("integer is not canonical decimal")
	}
	return strconv.ParseUint(value, 10, 64)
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

func validateRunID(value string) error {
	decoded, err := strictRawURLDecode(value, 16)
	if err != nil || len(decoded) != 16 {
		return errors.New("run ID must be canonical base64url of 16 bytes")
	}
	return nil
}

func digest(value []byte) string {
	sum := sha256.Sum256(value)
	return hex.EncodeToString(sum[:])
}

func inside(value, start, end time.Time) bool {
	return !value.Before(start) && value.Before(end)
}

func isAllowedDomain(domain string) bool {
	for _, candidate := range allowedDomains {
		if domain == candidate {
			return true
		}
	}
	return false
}
