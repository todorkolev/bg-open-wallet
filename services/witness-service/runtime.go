package witness

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	releasewire "bg.openwallet/services/transparency-service/wire"
)

const (
	maximumCapsuleBytes   = 1 << 20
	maximumHistoryBytes   = 8 << 20
	maximumHistoryEntries = 2880
	maximumProofHashes    = 64
	// The base64url fields need 4 bytes of JSON text for every 3 binary bytes.
	// Budget up to 8 MiB for projection JWS strings and the remainder for JSON framing and proof hashes.
	maximumRequestBytes = 16 << 20
)

var (
	errTrustNotConfigured = errors.New("witness trust pins are not configured")
	errArchiveUnavailable = errors.New("witness archive unavailable")
)

type RuntimeVerifier struct {
	Archive   *Archive
	Now       func() time.Time
	trustPins map[string]string
	mu        sync.Mutex
}

// ParseTrustPins reads a JSON object mapping canonical run IDs to bootstrap SPKI SHA-256 pins.
func ParseTrustPins(encoded string) (map[string]string, error) {
	if encoded == "" {
		return nil, nil
	}
	var pins map[string]string
	if releasewire.RejectDuplicateMembers([]byte(encoded)) != nil || json.Unmarshal([]byte(encoded), &pins) != nil || pins == nil {
		return nil, errors.New("invalid witness trust pin configuration")
	}
	for runID, pin := range pins {
		if validateRunID(runID) != nil || releasewire.RequireDigest(pin) != nil {
			return nil, errors.New("invalid run ID or bootstrap SPKI pin in witness configuration")
		}
	}
	return pins, nil
}

func NewRuntimeVerifier(archive *Archive, now func() time.Time, trustPins map[string]string) *RuntimeVerifier {
	pins := make(map[string]string, len(trustPins))
	for runID, pin := range trustPins {
		pins[runID] = pin
	}
	return &RuntimeVerifier{Archive: archive, Now: now, trustPins: pins}
}

func (r *RuntimeVerifier) VerifyAndArchive(input VerifyInput) (Verification, error) {
	return r.verifyAndArchive(context.Background(), input)
}

func (r *RuntimeVerifier) verifyAndArchive(ctx context.Context, input VerifyInput) (Verification, error) {
	if r == nil || r.Archive == nil || r.Now == nil {
		return Verification{}, errArchiveUnavailable
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return Verification{}, err
	}
	if len(input.CapsuleBytes) == 0 || len(input.CapsuleBytes) > maximumCapsuleBytes {
		return Verification{}, errors.New("capsule size outside contract")
	}
	var capsule trustCapsule
	if err := decodeExactJCS(input.CapsuleBytes, &capsule); err != nil {
		return Verification{}, err
	}
	if validateRunID(capsule.RunID) != nil {
		return Verification{}, errors.New("invalid witness run ID")
	}
	if len(r.trustPins) == 0 {
		return Verification{}, errTrustNotConfigured
	}
	pin, ok := r.trustPins[capsule.RunID]
	if !ok || releasewire.RequireDigest(pin) != nil || input.ExpectedBootstrapSPKI != pin {
		return Verification{}, errors.New("bootstrap SPKI assertion does not match the configured run pin")
	}
	input.ExpectedBootstrapSPKI = pin
	origin := "bg-open-wallet.test/release-transparency/" + capsule.RunID
	previous, expectedTreeSize, err := r.Archive.VerificationPredecessor(origin, digest(input.ManifestBytes))
	if err != nil {
		return Verification{}, fmt.Errorf("%w: %w", errArchiveUnavailable, err)
	}
	input.Previous = previous
	verified, err := verify(input, func(head TreeHead) error {
		return r.Archive.checkArchivedHead(head, r.Now().UTC())
	})
	if err != nil {
		return Verification{}, err
	}
	if expectedTreeSize != 0 && verified.Head.Size != expectedTreeSize {
		return Verification{}, fmt.Errorf("%w: manifest already archived at tree size %d", errObservationConflict, expectedTreeSize)
	}
	// A non-zero expectedTreeSize means this exact manifest digest is already
	// archived at this tree size: the retry is idempotent and keeps returning the
	// archived result even after the skew window closes. Every first observation
	// must assert a durable_at close to the witness clock so a caller cannot
	// backdate (or future-date) it into the manifest's 15-minute quorum deadline.
	// The check runs after verify so authenticated split views are still
	// detected and journaled regardless of the asserted durable_at.
	if expectedTreeSize == 0 {
		if err := checkDurableAtSkew(input.DurableAt, r.Now().UTC()); err != nil {
			return Verification{}, err
		}
	}
	var envelope bundle
	if err := decodeExactJCS(input.BundleBytes, &envelope); err != nil {
		return Verification{}, err
	}
	note, err := releasewire.StrictRawURLDecode(envelope.CheckpointNote, MaximumCheckpointData)
	if err != nil {
		return Verification{}, err
	}
	var previousHead *TreeHead
	if input.Previous != nil {
		previousHead = &input.Previous.Head
	}
	if err := ctx.Err(); err != nil {
		return Verification{}, err
	}
	observation := Observation{Head: verified.Head, ManifestDigest: verified.ManifestDigest, NoteDigest: digest(note), Accepted: verified.Accepted, Previous: previousHead, ConsistencyPath: input.ConsistencyPath}
	if err := r.Archive.Observe(observation, r.Now().UTC()); err != nil {
		if errors.Is(err, errObservationConflict) && !errors.Is(err, errArchiveUnavailable) {
			return Verification{}, err
		}
		return Verification{}, fmt.Errorf("%w: %w", errArchiveUnavailable, err)
	}
	return verified, nil
}

type VerifyHTTPRequest struct {
	ManifestBase64URL     string            `json:"manifest_base64url"`
	BundleBase64URL       string            `json:"bundle_base64url"`
	CapsuleBase64URL      string            `json:"capsule_base64url"`
	ExpectedBootstrapSPKI string            `json:"expected_bootstrap_spki_sha256"`
	ProjectionHistory     map[string]string `json:"projection_history"`
	ConsistencyPath       []string          `json:"consistency_path"`
	DurableAt             string            `json:"durable_at"`
}

type VerifyHTTPResponse struct {
	ManifestDigest string `json:"manifest_digest"`
	PreviousDigest string `json:"previous_digest"`
	Sequence       uint64 `json:"sequence"`
}

func NewRuntimeHandler(runtime *RuntimeVerifier) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/verify-and-archive", func(response http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost || request.Header.Get("Content-Type") != "application/json" {
			http.Error(response, "request rejected", http.StatusBadRequest)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(response, request.Body, maximumRequestBytes))
		if err != nil {
			http.Error(response, "request rejected", http.StatusBadRequest)
			return
		}
		var wire VerifyHTTPRequest
		if releasewire.DecodeExactJSON(body, &wire) != nil {
			http.Error(response, "request rejected", http.StatusBadRequest)
			return
		}
		manifest, err1 := releasewire.StrictRawURLDecode(wire.ManifestBase64URL, MaximumManifestBytes)
		bundleBytes, err2 := releasewire.StrictRawURLDecode(wire.BundleBase64URL, MaximumBundleBytes)
		capsule, err3 := releasewire.StrictRawURLDecode(wire.CapsuleBase64URL, maximumCapsuleBytes)
		durableAt, err4 := parseTime(wire.DurableAt)
		if err1 != nil || err2 != nil || err3 != nil || len(manifest) == 0 || len(bundleBytes) == 0 || len(capsule) == 0 || err4 != nil || releasewire.RequireDigest(wire.ExpectedBootstrapSPKI) != nil {
			http.Error(response, "request rejected", http.StatusBadRequest)
			return
		}
		if len(wire.ProjectionHistory) > maximumHistoryEntries || len(wire.ConsistencyPath) > maximumProofHashes {
			http.Error(response, "request rejected", http.StatusBadRequest)
			return
		}
		history := make(map[string][]byte, len(wire.ProjectionHistory))
		historyBytes := 0
		for key, value := range wire.ProjectionHistory {
			historyBytes += len(value)
			if historyBytes > maximumHistoryBytes || len(value) > maximumProjectionBytes || releasewire.RequireDigest(key) != nil || digest([]byte(value)) != key {
				http.Error(response, "request rejected", http.StatusBadRequest)
				return
			}
			history[key] = []byte(value)
		}
		path, err := decodeHashPath(wire.ConsistencyPath)
		if err != nil {
			http.Error(response, "request rejected", http.StatusBadRequest)
			return
		}
		verified, err := runtime.verifyAndArchive(request.Context(), VerifyInput{ManifestBytes: manifest, BundleBytes: bundleBytes, CapsuleBytes: capsule, ExpectedBootstrapSPKI: wire.ExpectedBootstrapSPKI, ProjectionHistory: history, ConsistencyPath: path, DurableAt: durableAt})
		if err != nil {
			switch {
			case errors.Is(err, errTrustNotConfigured), errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
				http.Error(response, "witness unavailable", http.StatusServiceUnavailable)
			case errors.Is(err, errArchiveUnavailable):
				http.Error(response, "archive unavailable", http.StatusInternalServerError)
			case errors.Is(err, errConsistencyProofInvalid):
				http.Error(response, errConsistencyProofInvalid.Error(), http.StatusBadRequest)
			case errors.Is(err, errObservationConflict), errors.Is(err, errReleasePredecessorConflict):
				http.Error(response, "checkpoint conflict", http.StatusConflict)
			default:
				http.Error(response, "request rejected", http.StatusBadRequest)
			}
			return
		}
		response.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(response).Encode(VerifyHTTPResponse{verified.ManifestDigest, verified.PreviousDigest, verified.Sequence})
	})
	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if strings.Contains(request.URL.Path, "//") {
			http.NotFound(response, request)
			return
		}
		mux.ServeHTTP(response, request)
	})
}
