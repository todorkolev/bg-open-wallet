package witness

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"strings"
	"time"

	releasewire "bg.openwallet/services/transparency-service/wire"
)

const (
	trustCapsuleProfile    = "synthetic-release-verification-trust-capsule-v1"
	bootstrapProfile       = "synthetic-run-trust-bootstrap-v1"
	bootstrapType          = "application/vnd.bg-open-wallet.synthetic-run-trust-bootstrap.v1+jws"
	projectionType         = "application/vnd.bg-open-wallet.trust-projection.v1+jws"
	maximumProjectionBytes = 262144
)

var requiredReleaseKeyIDs = []string{
	"release-manifest-signer",
	"transparency-log-c2sp-note-signer",
	"transparency-log-signer",
	"witness-audit",
	"witness-audit-c2sp",
	"witness-independent-review",
	"witness-independent-review-c2sp",
	"witness-release-operator",
	"witness-release-operator-c2sp",
}

type resolvedTrust struct {
	BootstrapJWS         []byte
	InitialProjectionJWS []byte
	CreatedAt            time.Time
}

type trustCapsule struct {
	SchemaVersion                    int      `json:"schema_version"`
	ProfileID                        string   `json:"profile_id"`
	RunID                            string   `json:"run_id"`
	BootstrapCompactJWS              string   `json:"bootstrap_compact_jws"`
	BootstrapSignerSPKISHA           string   `json:"bootstrap_signer_spki_sha256"`
	InitialTrustProjectionCompactJWS string   `json:"initial_trust_projection_compact_jws"`
	RequiredTrustHeadSequence        uint64   `json:"required_trust_head_sequence"`
	RequiredTrustHeadDigest          string   `json:"required_trust_head_digest"`
	RequiredTrustHeadCompactJWS      string   `json:"required_trust_head_compact_jws"`
	ReleaseKeyIDs                    []string `json:"release_key_ids"`
	CreatedAt                        string   `json:"created_at"`
}

type keyHistoryRow struct {
	LogicalKeyID       string          `json:"logical_key_id"`
	KeyVersionID       string          `json:"key_version_id"`
	ArtifactIDs        []string        `json:"artifact_ids"`
	Purpose            string          `json:"purpose"`
	Algorithm          string          `json:"algorithm"`
	PublicJWK          json.RawMessage `json:"public_jwk"`
	SPKISHA            string          `json:"spki_sha256"`
	CertificateDERSHA  string          `json:"certificate_der_sha256"`
	ValidFrom          string          `json:"valid_from"`
	ValidUntil         string          `json:"valid_until"`
	SigningNotBefore   string          `json:"signing_not_before"`
	SigningNotAfter    string          `json:"signing_not_after"`
	State              KeyState        `json:"state"`
	ActivationSequence uint64          `json:"activation_sequence"`
}

type bootstrapPayload struct {
	SchemaVersion                            int               `json:"schema_version"`
	ProfileID                                string            `json:"profile_id"`
	ExecutionOverlay                         string            `json:"execution_overlay"`
	RunID                                    string            `json:"run_id"`
	GeneratedAt                              string            `json:"generated_at"`
	RunStart                                 string            `json:"run_start"`
	ExpiresAt                                string            `json:"expires_at"`
	BootstrapSignerSPKISHA                   string            `json:"bootstrap_signer_spki_sha256"`
	InitialTrustProjectionSignerKeyVersionID string            `json:"initial_trust_projection_signer_key_version_id"`
	TrustRoots                               []json.RawMessage `json:"trust_roots"`
	KeyHistory                               []keyHistoryRow   `json:"key_history"`
	InitialMonotonicChainGenesisDigests      map[string]string `json:"initial_monotonic_chain_genesis_digests"`
}

type projectionEnvelope struct {
	ProfileID      string          `json:"profile_id"`
	RunID          string          `json:"run_id"`
	Sequence       uint64          `json:"sequence"`
	IssuedAt       string          `json:"issued_at"`
	ExpiresAt      string          `json:"expires_at"`
	PreviousDigest string          `json:"previous_digest"`
	Payload        json.RawMessage `json:"payload"`
	PayloadDigest  string          `json:"payload_digest"`
}

type projectionPayload struct {
	SchemaVersion            int               `json:"schema_version"`
	ProfileID                string            `json:"profile_id"`
	RunID                    string            `json:"run_id"`
	BootstrapDigest          string            `json:"bootstrap_digest"`
	TrustDomains             []json.RawMessage `json:"trust_domains"`
	KeyHistory               []keyHistoryRow   `json:"key_history"`
	FinalTeardownPublication json.RawMessage   `json:"final_teardown_publication"`
}

type parsedProjection struct {
	wire    projectionEnvelope
	payload projectionPayload
}

func resolveTrustedKeySet(capsuleBytes []byte, expectedPin string, history map[string][]byte) (KeySet, resolvedTrust, error) {
	if len(capsuleBytes) == 0 || len(capsuleBytes) > maximumCapsuleBytes {
		return KeySet{}, resolvedTrust{}, errors.New("capsule size outside contract")
	}
	var capsule trustCapsule
	if err := decodeExactJCS(capsuleBytes, &capsule); err != nil {
		return KeySet{}, resolvedTrust{}, fmt.Errorf("exact capsule schema: %w", err)
	}
	createdAt, err := parseTime(capsule.CreatedAt)
	if err != nil || capsule.SchemaVersion != 1 || capsule.ProfileID != trustCapsuleProfile || validateRunID(capsule.RunID) != nil || !equalStrings(capsule.ReleaseKeyIDs, requiredReleaseKeyIDs) || releasewire.RequireDigest(capsule.RequiredTrustHeadDigest) != nil {
		return KeySet{}, resolvedTrust{}, errors.New("capsule profile, run, key IDs, or time is invalid")
	}
	if expectedPin == "" || releasewire.RequireDigest(expectedPin) != nil || capsule.BootstrapSignerSPKISHA != expectedPin {
		return KeySet{}, resolvedTrust{}, errors.New("bootstrap SPKI does not match caller's independent pin")
	}
	bootstrapJWS := []byte(capsule.BootstrapCompactJWS)
	bootstrap, bootstrapSigner, err := verifyBootstrap(bootstrapJWS, expectedPin, capsule.RunID)
	if err != nil {
		return KeySet{}, resolvedTrust{}, err
	}
	_ = bootstrapSigner
	bootstrapDigest := digest(bootstrapJWS)
	initialBytes := []byte(capsule.InitialTrustProjectionCompactJWS)
	headBytes := []byte(capsule.RequiredTrustHeadCompactJWS)
	if digest(headBytes) != capsule.RequiredTrustHeadDigest {
		return KeySet{}, resolvedTrust{}, errors.New("required projection head digest mismatch")
	}
	chain, err := collectProjectionChain(initialBytes, headBytes, history)
	if err != nil {
		return KeySet{}, resolvedTrust{}, err
	}
	initialSigner, err := findP256Row(bootstrap.KeyHistory, "trust-projection-signer", bootstrap.InitialTrustProjectionSignerKeyVersionID, bootstrap.RunStart)
	if err != nil {
		return KeySet{}, resolvedTrust{}, fmt.Errorf("initial projection signer: %w", err)
	}
	var previousDigest = strings.Repeat("0", 64)
	var previousRows = bootstrap.KeyHistory
	var head parsedProjection
	for index, encoded := range chain {
		var signer *ecdsa.PublicKey
		var version string
		if index == 0 {
			signer, version = initialSigner.Public, initialSigner.VersionID
		} else {
			_, _, unsignedPayload, splitErr := splitJWS(encoded, projectionType)
			var unsignedEnvelope projectionEnvelope
			if splitErr != nil || decodeExactJCS(unsignedPayload, &unsignedEnvelope) != nil {
				return KeySet{}, resolvedTrust{}, errors.New("projection envelope cannot resolve prior signer")
			}
			signerAt, timeErr := parseTime(unsignedEnvelope.IssuedAt)
			if timeErr != nil {
				return KeySet{}, resolvedTrust{}, timeErr
			}
			row, findErr := findP256Row(previousRows, "trust-projection-signer", "", signerAt)
			if findErr != nil {
				return KeySet{}, resolvedTrust{}, fmt.Errorf("projection signer transition: %w", findErr)
			}
			signer, version = row.Public, row.VersionID
		}
		parsed, verifyErr := verifyProjection(encoded, signer, version, capsule.RunID, bootstrapDigest, uint64(index), previousDigest)
		if verifyErr != nil {
			return KeySet{}, resolvedTrust{}, verifyErr
		}
		head = parsed
		previousRows = parsed.payload.KeyHistory
		previousDigest = digest(encoded)
	}
	if head.wire.Sequence != capsule.RequiredTrustHeadSequence || previousDigest != capsule.RequiredTrustHeadDigest {
		return KeySet{}, resolvedTrust{}, errors.New("projection chain did not reach required head")
	}
	keys, err := keySetFromRows(capsule.RunID, bootstrap.RunStart, bootstrap.ExpiresAt, createdAt, head.payload.KeyHistory)
	if err != nil {
		return KeySet{}, resolvedTrust{}, err
	}
	return keys, resolvedTrust{BootstrapJWS: bootstrapJWS, InitialProjectionJWS: initialBytes, CreatedAt: createdAt}, nil
}

type bootstrapSignerKey struct {
	Public    *ecdsa.PublicKey
	VersionID string
}
type bootstrapResolved struct {
	KeyHistory                               []keyHistoryRow
	RunStart, ExpiresAt                      time.Time
	InitialTrustProjectionSignerKeyVersionID string
}

func verifyBootstrap(compact []byte, expectedPin, runID string) (bootstrapResolved, bootstrapSignerKey, error) {
	parts, header, payload, err := splitJWS(compact, bootstrapType)
	if err != nil {
		return bootstrapResolved{}, bootstrapSignerKey{}, fmt.Errorf("bootstrap JWS: %w", err)
	}
	var wire bootstrapPayload
	if err := decodeExactJCS(payload, &wire); err != nil {
		return bootstrapResolved{}, bootstrapSignerKey{}, err
	}
	generated, err1 := parseTime(wire.GeneratedAt)
	runStart, err2 := parseTime(wire.RunStart)
	expires, err3 := parseTime(wire.ExpiresAt)
	if err1 != nil || err2 != nil || err3 != nil || wire.SchemaVersion != 1 || wire.ProfileID != bootstrapProfile || wire.ExecutionOverlay != "SYNTHETIC_E2E_V1" || wire.RunID != runID || wire.BootstrapSignerSPKISHA != expectedPin || !generated.Before(runStart) || !runStart.Before(expires) || wire.TrustRoots == nil || len(wire.InitialMonotonicChainGenesisDigests) != 3 {
		return bootstrapResolved{}, bootstrapSignerKey{}, errors.New("bootstrap payload profile, run, pin, or horizon mismatch")
	}
	for _, name := range []string{"PROJECTION_RP_REGISTRY", "STATUS_PID_PAIR_SNAPSHOT", "TRUSTED_TIME_SIGNED_ANCHOR"} {
		if releasewire.RequireDigest(wire.InitialMonotonicChainGenesisDigests[name]) != nil {
			return bootstrapResolved{}, bootstrapSignerKey{}, errors.New("bootstrap monotonic genesis digest missing")
		}
	}
	row, err := findP256Row(wire.KeyHistory, "synthetic-run-bootstrap-signer", header.Kid, generated)
	if err != nil || row.SPKISHA != expectedPin {
		return bootstrapResolved{}, bootstrapSignerKey{}, errors.New("bootstrap signer row does not match external pin")
	}
	if err := verifyJWSParts(parts, row.Public); err != nil {
		return bootstrapResolved{}, bootstrapSignerKey{}, err
	}
	return bootstrapResolved{wire.KeyHistory, runStart, expires, wire.InitialTrustProjectionSignerKeyVersionID}, bootstrapSignerKey{row.Public, row.VersionID}, nil
}

func collectProjectionChain(initial, head []byte, history map[string][]byte) ([][]byte, error) {
	initialDigest := digest(initial)
	current := append([]byte(nil), head...)
	reverse := make([][]byte, 0, 8)
	seen := map[string]bool{}
	for len(reverse) <= 2881 {
		d := digest(current)
		if seen[d] {
			return nil, errors.New("projection history cycle")
		}
		seen[d] = true
		reverse = append(reverse, current)
		if d == initialDigest {
			break
		}
		_, _, payload, err := splitJWS(current, projectionType)
		if err != nil {
			return nil, err
		}
		var envelope projectionEnvelope
		if err := decodeExactJCS(payload, &envelope); err != nil || releasewire.RequireDigest(envelope.PreviousDigest) != nil {
			return nil, errors.New("projection history link invalid")
		}
		next, ok := history[envelope.PreviousDigest]
		if !ok || digest(next) != envelope.PreviousDigest || len(next) > maximumProjectionBytes {
			return nil, errors.New("projection history link missing or digest-mismatched")
		}
		current = append([]byte(nil), next...)
	}
	if digest(reverse[len(reverse)-1]) != initialDigest {
		return nil, errors.New("projection history did not reach sequence zero")
	}
	for left, right := 0, len(reverse)-1; left < right; left, right = left+1, right-1 {
		reverse[left], reverse[right] = reverse[right], reverse[left]
	}
	return reverse, nil
}

func verifyProjection(compact []byte, signer *ecdsa.PublicKey, version, runID, bootstrapDigest string, sequence uint64, previousDigest string) (parsedProjection, error) {
	if len(compact) == 0 || len(compact) > maximumProjectionBytes {
		return parsedProjection{}, errors.New("projection size outside contract")
	}
	parts, header, payload, err := splitJWS(compact, projectionType)
	if err != nil || header.Kid != version {
		return parsedProjection{}, errors.New("projection JWS signer mismatch")
	}
	if err := verifyJWSParts(parts, signer); err != nil {
		return parsedProjection{}, err
	}
	var envelope projectionEnvelope
	if err := decodeExactJCS(payload, &envelope); err != nil {
		return parsedProjection{}, err
	}
	issued, err1 := parseTime(envelope.IssuedAt)
	expires, err2 := parseTime(envelope.ExpiresAt)
	if err1 != nil || err2 != nil || envelope.ProfileID != ProfileID || envelope.RunID != runID || envelope.Sequence != sequence || envelope.PreviousDigest != previousDigest || !expires.Equal(issued.Add(24*time.Hour)) || envelope.PayloadDigest != digest(envelope.Payload) {
		return parsedProjection{}, errors.New("projection envelope chain, time, or payload digest mismatch")
	}
	var projected projectionPayload
	if err := decodeExactJCS(envelope.Payload, &projected); err != nil {
		return parsedProjection{}, err
	}
	if projected.SchemaVersion != 1 || projected.ProfileID != ProfileID || projected.RunID != runID || projected.BootstrapDigest != bootstrapDigest || projected.KeyHistory == nil || projected.TrustDomains == nil || len(projected.FinalTeardownPublication) == 0 {
		return parsedProjection{}, errors.New("projection payload profile, bootstrap, or schema mismatch")
	}
	return parsedProjection{envelope, projected}, nil
}

type jwsHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Typ string `json:"typ"`
}

func splitJWS(compact []byte, typ string) ([]string, jwsHeader, []byte, error) {
	parts := strings.Split(string(compact), ".")
	if len(parts) != 3 {
		return nil, jwsHeader{}, nil, errors.New("compact JWS must have three segments")
	}
	headerBytes, err := releasewire.StrictRawURLDecode(parts[0], 4096)
	if err != nil {
		return nil, jwsHeader{}, nil, err
	}
	var header jwsHeader
	if err := decodeExactJCS(headerBytes, &header); err != nil || header.Alg != "ES256" || header.Kid == "" || header.Typ != typ {
		return nil, jwsHeader{}, nil, errors.New("JWS protected header mismatch")
	}
	payload, err := releasewire.StrictRawURLDecode(parts[1], maximumProjectionBytes)
	if err != nil {
		return nil, jwsHeader{}, nil, err
	}
	if err := releasewire.ValidateJCS(payload); err != nil {
		return nil, jwsHeader{}, nil, err
	}
	return parts, header, payload, nil
}

func verifyJWSParts(parts []string, key *ecdsa.PublicKey) error {
	if key == nil || key.Curve != elliptic.P256() {
		return errors.New("JWS key is not P-256")
	}
	sig, err := releasewire.StrictRawURLDecode(parts[2], 64)
	if err != nil || len(sig) != 64 {
		return errors.New("JWS signature length invalid")
	}
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:])
	if r.Sign() <= 0 || s.Sign() <= 0 || s.Cmp(new(big.Int).Rsh(new(big.Int).Set(key.Params().N), 1)) > 0 {
		return errors.New("JWS signature is invalid or high-S")
	}
	h := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(key, h[:], r, s) {
		return errors.New("JWS signature verification failed")
	}
	return nil
}

type resolvedP256Row struct {
	Public              *ecdsa.PublicKey
	VersionID, SPKISHA  string
	NotBefore, NotAfter time.Time
	State               KeyState
}

func findP256Row(rows []keyHistoryRow, logical, version string, at any) (resolvedP256Row, error) {
	var instant time.Time
	switch value := at.(type) {
	case time.Time:
		instant = value
	case string:
		instant, _ = parseTime(value)
	}
	var found *keyHistoryRow
	for i := range rows {
		if rows[i].LogicalKeyID == logical && (version == "" || rows[i].KeyVersionID == version) && rows[i].State == Current {
			if found != nil {
				return resolvedP256Row{}, errors.New("duplicate current key row")
			}
			found = &rows[i]
		}
	}
	if found == nil {
		return resolvedP256Row{}, errors.New("required current key row missing")
	}
	public, spki, before, after, err := parseP256Row(*found)
	if err != nil || !inside(instant, before, after) {
		return resolvedP256Row{}, errors.New("P-256 row material or interval invalid")
	}
	return resolvedP256Row{public, found.KeyVersionID, spki, before, after, found.State}, nil
}

func parseP256Row(row keyHistoryRow) (*ecdsa.PublicKey, string, time.Time, time.Time, error) {
	if err := validateKeyHistoryMetadata(row, "ES256"); err != nil {
		return nil, "", time.Time{}, time.Time{}, err
	}
	var jwk struct {
		KTY string `json:"kty"`
		CRV string `json:"crv"`
		X   string `json:"x"`
		Y   string `json:"y"`
	}
	if err := decodeExactJCS(row.PublicJWK, &jwk); err != nil || jwk.KTY != "EC" || jwk.CRV != "P-256" {
		return nil, "", time.Time{}, time.Time{}, errors.New("invalid P-256 JWK")
	}
	xb, err1 := releasewire.StrictRawURLDecode(jwk.X, 32)
	yb, err2 := releasewire.StrictRawURLDecode(jwk.Y, 32)
	if err1 != nil || err2 != nil || len(xb) != 32 || len(yb) != 32 {
		return nil, "", time.Time{}, time.Time{}, errors.New("invalid P-256 coordinates")
	}
	key := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(xb), Y: new(big.Int).SetBytes(yb)}
	if !key.Curve.IsOnCurve(key.X, key.Y) {
		return nil, "", time.Time{}, time.Time{}, errors.New("P-256 point off curve")
	}
	spki, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return nil, "", time.Time{}, time.Time{}, err
	}
	spkiSHA := digest(spki)
	before, e1 := parseTime(row.SigningNotBefore)
	after, e2 := parseTime(row.SigningNotAfter)
	if e1 != nil || e2 != nil || row.SPKISHA != spkiSHA || row.KeyVersionID != row.LogicalKeyID+"."+base64.RawURLEncoding.EncodeToString(mustHex(spkiSHA)) {
		return nil, "", time.Time{}, time.Time{}, errors.New("P-256 SPKI or version binding mismatch")
	}
	return key, spkiSHA, before, after, nil
}

func parseEdRow(row keyHistoryRow) (ed25519.PublicKey, time.Time, time.Time, error) {
	if err := validateKeyHistoryMetadata(row, "Ed25519"); err != nil {
		return nil, time.Time{}, time.Time{}, err
	}
	var jwk struct {
		KTY string `json:"kty"`
		CRV string `json:"crv"`
		X   string `json:"x"`
	}
	if err := decodeExactJCS(row.PublicJWK, &jwk); err != nil || jwk.KTY != "OKP" || jwk.CRV != "Ed25519" {
		return nil, time.Time{}, time.Time{}, errors.New("invalid Ed25519 JWK")
	}
	raw, err := releasewire.StrictRawURLDecode(jwk.X, 32)
	if err != nil || len(raw) != 32 {
		return nil, time.Time{}, time.Time{}, errors.New("invalid Ed25519 key")
	}
	key := ed25519.PublicKey(append([]byte(nil), raw...))
	spki, _ := x509.MarshalPKIXPublicKey(key)
	sha := digest(spki)
	before, e1 := parseTime(row.SigningNotBefore)
	after, e2 := parseTime(row.SigningNotAfter)
	if e1 != nil || e2 != nil || row.SPKISHA != sha || row.KeyVersionID != row.LogicalKeyID+"."+base64.RawURLEncoding.EncodeToString(mustHex(sha)) {
		return nil, time.Time{}, time.Time{}, errors.New("Ed25519 SPKI or version binding mismatch")
	}
	return key, before, after, nil
}

func validateKeyHistoryMetadata(row keyHistoryRow, algorithm string) error {
	if row.LogicalKeyID == "" || row.KeyVersionID == "" || row.Purpose == "" || row.Algorithm != algorithm || row.CertificateDERSHA != "NONE" || len(row.ArtifactIDs) == 0 || !sort.StringsAreSorted(row.ArtifactIDs) || len(uniqueStrings(row.ArtifactIDs)) != len(row.ArtifactIDs) {
		return errors.New("key history metadata invalid")
	}
	validFrom, e1 := parseTime(row.ValidFrom)
	validUntil, e2 := parseTime(row.ValidUntil)
	signingFrom, e3 := parseTime(row.SigningNotBefore)
	signingUntil, e4 := parseTime(row.SigningNotAfter)
	if e1 != nil || e2 != nil || e3 != nil || e4 != nil || validUntil.Before(signingUntil) || signingFrom.Before(validFrom) || !signingFrom.Before(signingUntil) || row.State != Current && row.State != Next && row.State != RetiredValidationOnly && row.State != Revoked {
		return errors.New("key history interval or state invalid")
	}
	return nil
}

func keySetFromRows(runID string, runStart, runEnd, at time.Time, rows []keyHistoryRow) (KeySet, error) {
	byID := map[string]keyHistoryRow{}
	for _, row := range rows {
		if _, ok := byID[row.LogicalKeyID]; ok && row.State == Current {
			return KeySet{}, errors.New("duplicate release key row")
		}
		if row.State == Current {
			byID[row.LogicalKeyID] = row
		}
	}
	for _, id := range requiredReleaseKeyIDs {
		if _, ok := byID[id]; !ok {
			return KeySet{}, fmt.Errorf("required release key %s missing", id)
		}
	}
	project := func(id, typ, domain string) (ProjectKey, error) {
		row := byID[id]
		key, _, before, after, err := parseP256Row(row)
		if err != nil || !inside(at, before, after) {
			return ProjectKey{}, errors.New("project release key invalid")
		}
		return ProjectKey{id, row.KeyVersionID, row.KeyVersionID, domain, typ, key, before, after, row.State}, nil
	}
	manifest, err := project("release-manifest-signer", ManifestType, "")
	if err != nil {
		return KeySet{}, err
	}
	checkpoint, err := project("transparency-log-signer", CheckpointType, "")
	if err != nil {
		return KeySet{}, err
	}
	logRow := byID["transparency-log-c2sp-note-signer"]
	logKey, _, logBefore, logAfter, err := parseP256Row(logRow)
	if err != nil || !inside(at, logBefore, logAfter) {
		return KeySet{}, errors.New("external log key invalid")
	}
	keys := KeySet{RunID: runID, RunStart: runStart, RunEnd: runEnd, Manifest: manifest, Checkpoint: checkpoint, Log: ExternalLogKey{logRow.LogicalKeyID, logRow.KeyVersionID, logRow.KeyVersionID, "bg-open-wallet.test/release-transparency/" + runID + "/checkpoint", logKey, logBefore, logAfter, logRow.State}, Witnesses: map[string]WitnessKeyPair{}}
	for _, domain := range allowedDomains {
		p, err := project("witness-"+domain, WitnessType, domain)
		if err != nil {
			return KeySet{}, err
		}
		row := byID["witness-"+domain+"-c2sp"]
		ed, before, after, err := parseEdRow(row)
		if err != nil || !inside(at, before, after) {
			return KeySet{}, errors.New("external witness key invalid")
		}
		keys.Witnesses[domain] = WitnessKeyPair{p, ExternalWitnessKey{row.LogicalKeyID, row.KeyVersionID, row.KeyVersionID, "bg-open-wallet.test/release-transparency/" + runID + "/witness/" + domain, domain, ed, before, after, row.State}}
	}
	return keys, nil
}

func mustHex(value string) []byte { decoded, _ := hex.DecodeString(value); return decoded }
func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return sort.StringsAreSorted(a) && len(uniqueStrings(a)) == len(a)
}
func uniqueStrings(values []string) map[string]bool {
	result := map[string]bool{}
	for _, v := range values {
		result[v] = true
	}
	return result
}
func canonicalPublicBytes(value any) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(value)
	if err != nil {
		return nil, err
	}
	return bytes.Clone(der), nil
}
