// Package foundation exposes deterministic checks for the empty Go workspace.
package foundation

import "crypto/sha256"

const (
	// GoVersion is the exact compiler used by the B10 build image.
	GoVersion = "1.26.4"
)

// Digest returns the SHA-256 digest of value.
func Digest(value string) [sha256.Size]byte {
	return sha256.Sum256([]byte(value))
}
