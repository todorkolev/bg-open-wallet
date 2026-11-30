package transparency

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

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

type PublishHTTPRequest struct {
	ManifestBase64URL     string            `json:"manifest_base64url"`
	BundleBase64URL       string            `json:"bundle_base64url"`
	CapsuleBase64URL      string            `json:"capsule_base64url"`
	ExpectedBootstrapSPKI string            `json:"expected_bootstrap_spki_sha256"`
	ProjectionHistory     map[string]string `json:"projection_history"`
	ConsistencyPath       []string          `json:"consistency_path"`
}

func NewRuntimeHandler(publisher *Publisher) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/release", func(response http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost || request.Header.Get("Content-Type") != "application/json" {
			http.Error(response, "request rejected", http.StatusBadRequest)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(response, request.Body, maximumRequestBytes))
		if err != nil || releasewire.RejectDuplicateMembers(body) != nil {
			http.Error(response, "request rejected", http.StatusBadRequest)
			return
		}
		decoder := json.NewDecoder(bytes.NewReader(body))
		decoder.DisallowUnknownFields()
		var wire PublishHTTPRequest
		if decoder.Decode(&wire) != nil || decoder.Decode(new(any)) != io.EOF {
			http.Error(response, "request rejected", http.StatusBadRequest)
			return
		}
		manifest, e1 := releasewire.StrictRawURLDecode(wire.ManifestBase64URL, MaximumManifestBytes)
		bundle, e2 := releasewire.StrictRawURLDecode(wire.BundleBase64URL, MaximumBundleBytes)
		capsule, e3 := releasewire.StrictRawURLDecode(wire.CapsuleBase64URL, maximumCapsuleBytes)
		if e1 != nil || e2 != nil || e3 != nil || len(manifest) == 0 || len(bundle) == 0 || len(capsule) == 0 || releasewire.RequireDigest(wire.ExpectedBootstrapSPKI) != nil {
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
			if historyBytes > maximumHistoryBytes || len(value) > MaximumManifestBytes || releasewire.RequireDigest(key) != nil || digest([]byte(value)) != key {
				http.Error(response, "request rejected", http.StatusBadRequest)
				return
			}
			history[key] = []byte(value)
		}
		for _, hash := range wire.ConsistencyPath {
			if releasewire.RequireDigest(hash) != nil {
				http.Error(response, "request rejected", http.StatusBadRequest)
				return
			}
		}
		head, err := publisher.PublishContext(request.Context(), PublishRequest{Manifest: manifest, Bundle: bundle, Capsule: capsule, ExpectedBootstrapSPKI: wire.ExpectedBootstrapSPKI, ProjectionHistory: history, ConsistencyPath: wire.ConsistencyPath})
		if err != nil {
			switch {
			case errors.Is(err, ErrReleaseRejected):
				http.Error(response, "request rejected", http.StatusBadRequest)
			case errors.Is(err, ErrCASConflict):
				http.Error(response, "release conflict", http.StatusConflict)
			case errors.Is(err, ErrWitnessUnavailable), errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
				http.Error(response, "witness unavailable", http.StatusBadGateway)
			default:
				http.Error(response, "publication unavailable", http.StatusInternalServerError)
			}
			return
		}
		response.Header().Set("Content-Type", "application/json")
		response.Header().Set("ETag", strconv.Quote(head.ManifestDigest))
		_ = json.NewEncoder(response).Encode(head)
	})
	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if strings.Contains(request.URL.Path, "//") {
			http.NotFound(response, request)
			return
		}
		mux.ServeHTTP(response, request)
	})
}
