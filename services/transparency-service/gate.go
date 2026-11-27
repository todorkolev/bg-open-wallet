package transparency

import (
	"errors"
	"fmt"

	releasewire "bg.openwallet/services/transparency-service/wire"
)

const ReleaseEventType = "release"

var ErrEventDisabled = errors.New("event type is executable-disabled")

type ReleaseCommitment struct {
	ManifestDigest    string
	ProvenanceURI     string
	ProvenanceDigest  string
	PolicyVersion     string
	IssuerOrServiceID string
}

type ReleaseSink interface {
	CommitRelease(ReleaseCommitment) error
}

// Submit checks the closed event allowlist before the preparation callback is
// invoked. Identity-adjacent callers therefore cannot call, queue, retry,
// precompute, or allocate a stable identifier through this API.
func Submit(eventType string, prepare func() (ReleaseCommitment, error), sink ReleaseSink) error {
	if eventType != ReleaseEventType {
		return fmt.Errorf("%w: %s", ErrEventDisabled, eventType)
	}
	if prepare == nil || sink == nil {
		return errors.New("release preparation and sink are required")
	}
	commitment, err := prepare()
	if err != nil {
		return err
	}
	if err := releasewire.RequireDigest(commitment.ManifestDigest); err != nil {
		return fmt.Errorf("manifest digest: %w", err)
	}
	if commitment.ProvenanceURI == "" || commitment.PolicyVersion == "" || commitment.IssuerOrServiceID == "" {
		return errors.New("release commitment fields are incomplete")
	}
	if err := releasewire.RequireDigest(commitment.ProvenanceDigest); err != nil {
		return fmt.Errorf("provenance digest: %w", err)
	}
	return sink.CommitRelease(commitment)
}

func Retry(eventType string, prepare func() (ReleaseCommitment, error), sink ReleaseSink) error {
	return Submit(eventType, prepare, sink)
}
