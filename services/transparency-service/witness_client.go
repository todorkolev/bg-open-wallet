package transparency

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"time"
)

type WitnessClient struct {
	endpoint string
	client   *http.Client
}

func NewWitnessClient(endpoint string, client *http.Client) (*WitnessClient, error) {
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed.Scheme != "http" && parsed.Scheme != "https" || parsed.Host == "" || parsed.RawQuery != "" || parsed.Fragment != "" || client == nil {
		return nil, errors.New("exact witness endpoint and HTTP client are required")
	}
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

func (c *WitnessClient) Verify(manifest, bundle, capsule []byte, expectedPin string, history map[string][]byte, consistencyPath []string, durableAt time.Time) (VerifiedBundle, error) {
	projectionHistory := make(map[string]string, len(history))
	for key, value := range history {
		projectionHistory[key] = string(value)
	}
	wire := witnessVerifyRequest{base64.RawURLEncoding.EncodeToString(manifest), base64.RawURLEncoding.EncodeToString(bundle), base64.RawURLEncoding.EncodeToString(capsule), expectedPin, projectionHistory, consistencyPath, durableAt.UTC().Format("2006-01-02T15:04:05Z")}
	body, err := json.Marshal(wire)
	if err != nil {
		return VerifiedBundle{}, err
	}
	request, err := http.NewRequest(http.MethodPost, c.endpoint+"/verify-and-archive", bytes.NewReader(body))
	if err != nil {
		return VerifiedBundle{}, err
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := c.client.Do(request)
	if err != nil {
		return VerifiedBundle{}, err
	}
	defer response.Body.Close()
	limited := io.LimitReader(response.Body, 4097)
	encoded, err := io.ReadAll(limited)
	if err != nil {
		return VerifiedBundle{}, err
	}
	if response.StatusCode != http.StatusOK || len(encoded) > 4096 {
		return VerifiedBundle{}, errors.New("witness rejected release evidence")
	}
	var result VerifiedBundle
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&result) != nil || decoder.Decode(new(any)) != io.EOF {
		return VerifiedBundle{}, errors.New("witness response schema invalid")
	}
	if requireDigest(result.ManifestDigest) != nil || requireDigest(result.PreviousDigest) != nil {
		return VerifiedBundle{}, errors.New("witness response digest invalid")
	}
	return result, nil
}
