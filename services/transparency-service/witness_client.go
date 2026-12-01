package transparency

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	releasewire "bg.openwallet/services/transparency-service/wire"
)

type WitnessClient struct {
	endpoint string
	client   *http.Client
}

func NewWitnessClient(endpoint string, client *http.Client) (*WitnessClient, error) {
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed.Scheme != "http" && parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || client == nil {
		return nil, errors.New("exact witness endpoint and HTTP client are required")
	}
	if parsed.Scheme == "http" && !isLoopbackHost(parsed.Hostname()) && os.Getenv("BGOW_ALLOW_INSECURE_HTTP") != "true" {
		return nil, errors.New("non-loopback http:// witness endpoint requires BGOW_ALLOW_INSECURE_HTTP=true")
	}
	parsed.Path = strings.TrimRight(parsed.Path, "/")
	return &WitnessClient{endpoint: parsed.String(), client: client}, nil
}

type witnessVerifyRequest struct {
	ManifestBase64URL     string            `json:"manifest_base64url"`
	BundleBase64URL       string            `json:"bundle_base64url"`
	CapsuleBase64URL      string            `json:"capsule_base64url"`
	ExpectedBootstrapSPKI string            `json:"expected_bootstrap_spki_sha256"`
	ProjectionHistory     map[string]string `json:"projection_history"`
	ConsistencyPath       []string          `json:"consistency_path"`
	DurableAt             string            `json:"durable_at"`
}

func (c *WitnessClient) Verify(ctx context.Context, manifest, bundle, capsule []byte, expectedPin string, history map[string][]byte, consistencyPath []string, durableAt time.Time) (VerifiedBundle, error) {
	projectionHistory := make(map[string]string, len(history))
	for key, value := range history {
		projectionHistory[key] = string(value)
	}
	wire := witnessVerifyRequest{base64.RawURLEncoding.EncodeToString(manifest), base64.RawURLEncoding.EncodeToString(bundle), base64.RawURLEncoding.EncodeToString(capsule), expectedPin, projectionHistory, consistencyPath, durableAt.UTC().Format("2006-01-02T15:04:05Z")}
	body, err := json.Marshal(wire)
	if err != nil {
		return VerifiedBundle{}, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint+"/verify-and-archive", bytes.NewReader(body))
	if err != nil {
		return VerifiedBundle{}, err
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := c.client.Do(request)
	if err != nil {
		return VerifiedBundle{}, fmt.Errorf("%w: %w", ErrWitnessUnavailable, err)
	}
	defer response.Body.Close()
	switch response.StatusCode {
	case http.StatusOK:
	case http.StatusBadRequest, http.StatusUnprocessableEntity:
		return VerifiedBundle{}, ErrReleaseRejected
	case http.StatusConflict:
		return VerifiedBundle{}, ErrCASConflict
	default:
		return VerifiedBundle{}, fmt.Errorf("%w: HTTP %d", ErrWitnessUnavailable, response.StatusCode)
	}
	encoded, err := io.ReadAll(io.LimitReader(response.Body, 4097))
	if err != nil {
		return VerifiedBundle{}, fmt.Errorf("%w: %w", ErrWitnessUnavailable, err)
	}
	if len(encoded) > 4096 {
		return VerifiedBundle{}, fmt.Errorf("%w: response exceeds size limit", ErrWitnessUnavailable)
	}
	var result VerifiedBundle
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&result) != nil || decoder.Decode(new(any)) != io.EOF {
		return VerifiedBundle{}, fmt.Errorf("%w: response schema invalid", ErrWitnessUnavailable)
	}
	if releasewire.RequireDigest(result.ManifestDigest) != nil || releasewire.RequireDigest(result.PreviousDigest) != nil {
		return VerifiedBundle{}, fmt.Errorf("%w: response digest invalid", ErrWitnessUnavailable)
	}
	return result, nil
}
