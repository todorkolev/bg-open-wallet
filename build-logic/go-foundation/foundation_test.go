package foundation

import (
	"encoding/hex"
	"testing"
)

func TestToolchainVersion(t *testing.T) {
	t.Parallel()
	if GoVersion != "1.26.4" {
		t.Fatalf("unexpected Go version %q", GoVersion)
	}
}

func TestDigestOracle(t *testing.T) {
	t.Parallel()
	digest := Digest("bgow-build-foundation-v1")
	actual := hex.EncodeToString(digest[:])
	const expected = "f38f2be4aa9fce8fda98edc8e02d8696dcba803886e4345c032342413f9948bf"
	if actual != expected {
		t.Fatalf("digest mismatch: got %s want %s", actual, expected)
	}
}
