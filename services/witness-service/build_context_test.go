package witness

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// The witness image builds with a component-local Docker context.
//go:generate cp ../transparency-service/go.mod build-context/transparency-service/go.mod
//go:generate cp ../transparency-service/wire/wire.go build-context/transparency-service/wire/wire.go

func TestStandaloneBuildContextMatchesTransparencyWire(t *testing.T) {
	for _, name := range []string{"go.mod", "wire/wire.go"} {
		source, err := os.ReadFile(filepath.Join("../transparency-service", name))
		if err != nil {
			t.Fatal(err)
		}
		staged, err := os.ReadFile(filepath.Join("build-context/transparency-service", name))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(source, staged) {
			t.Errorf("standalone build input %s differs from its source; run go generate", name)
		}
	}
}
