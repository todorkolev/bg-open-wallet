package witness

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

type RuntimeVerifier struct {
	Archive *Archive
	Now     func() time.Time
	mu      sync.Mutex
}

func (r *RuntimeVerifier) VerifyAndArchive(input VerifyInput) (Verification, error) {
	if r == nil || r.Archive == nil || r.Now == nil {
		return Verification{}, errors.New("runtime verifier archive and clock are required")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	var capsule trustCapsule
	if err := decodeExactJCS(input.CapsuleBytes, &capsule); err != nil {
		return Verification{}, err
	}
	origin := "bg-open-wallet.test/release-transparency/" + capsule.RunID
	previous, err := r.Archive.VerificationPredecessor(origin, digest(input.ManifestBytes))
	if err != nil {
		return Verification{}, err
	}
	input.Previous = previous
	verified, err := Verify(input)
	if err != nil {
		return Verification{}, err
	}
	var envelope bundle
	if err := decodeExactJCS(input.BundleBytes, &envelope); err != nil {
		return Verification{}, err
	}
	note, err := strictRawURLDecode(envelope.CheckpointNote, MaximumCheckpointData)
	if err != nil {
		return Verification{}, err
	}
	var previousHead *TreeHead
	if input.Previous != nil {
		previousHead = &input.Previous.Head
	}
	observation := Observation{Head: verified.Head, ManifestDigest: verified.ManifestDigest, NoteDigest: digest(note), Accepted: verified.Accepted, Previous: previousHead, ConsistencyPath: input.ConsistencyPath}
	if err := r.Archive.Observe(observation, r.Now().UTC()); err != nil {
		return Verification{}, err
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
		reader := http.MaxBytesReader(response, request.Body, MaximumBundleBytes+2*MaximumCheckpointData)
		decoder := json.NewDecoder(reader)
		decoder.DisallowUnknownFields()
		var wire VerifyHTTPRequest
		if decoder.Decode(&wire) != nil || decoder.Decode(new(any)) != io.EOF {
			http.Error(response, "request rejected", http.StatusBadRequest)
			return
		}
		manifest, err1 := strictRawURLDecode(wire.ManifestBase64URL, MaximumManifestBytes)
		bundleBytes, err2 := strictRawURLDecode(wire.BundleBase64URL, MaximumBundleBytes)
		capsule, err3 := strictRawURLDecode(wire.CapsuleBase64URL, 1048576)
		durableAt, err4 := parseTime(wire.DurableAt)
		if err1 != nil || err2 != nil || err3 != nil || err4 != nil || requireDigest(wire.ExpectedBootstrapSPKI) != nil {
			http.Error(response, "verification rejected", http.StatusUnprocessableEntity)
			return
		}
		history := make(map[string][]byte, len(wire.ProjectionHistory))
		for key, value := range wire.ProjectionHistory {
			if requireDigest(key) != nil || digest([]byte(value)) != key {
				http.Error(response, "verification rejected", http.StatusUnprocessableEntity)
				return
			}
			history[key] = []byte(value)
		}
		path, err := decodeHashPath(wire.ConsistencyPath)
		if err != nil {
			http.Error(response, "verification rejected", http.StatusUnprocessableEntity)
			return
		}
		verified, err := runtime.VerifyAndArchive(VerifyInput{ManifestBytes: manifest, BundleBytes: bundleBytes, CapsuleBytes: capsule, ExpectedBootstrapSPKI: wire.ExpectedBootstrapSPKI, ProjectionHistory: history, ConsistencyPath: path, DurableAt: durableAt})
		if err != nil {
			http.Error(response, "verification rejected", http.StatusUnprocessableEntity)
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
