package wire

import (
	"encoding/json"
	"testing"
)

func TestDecodeJCSPreservesNumberScan(t *testing.T) {
	data := []byte(`{"number":1e400}`)
	var target struct {
		Number json.Number `json:"number"`
	}
	if err := DecodeJCS(data, &target, DecodeOptions{DisallowUnknownFields: true}); err != nil {
		t.Fatal(err)
	}
	if target.Number.String() != "1e400" {
		t.Fatalf("number changed to %q", target.Number)
	}
	if err := DecodeJCS(data, &target, DecodeOptions{ScanFloat64First: true}); err == nil {
		t.Fatal("publication member scan accepted a number outside the float64 range")
	}
}

func TestDecodeJCSKeepsMemberAndDocumentErrorOrder(t *testing.T) {
	data := []byte(`{"same":1,"same":2} {}`)
	var target map[string]any
	for _, test := range []struct {
		options DecodeOptions
		want    string
	}{
		{DecodeOptions{ScanFloat64First: true}, "duplicate or invalid JSON member"},
		{DecodeOptions{}, "trailing JSON value"},
	} {
		if err := DecodeJCS(data, &target, test.options); err == nil || err.Error() != test.want {
			t.Fatalf("expected %q, got %v", test.want, err)
		}
	}
}
