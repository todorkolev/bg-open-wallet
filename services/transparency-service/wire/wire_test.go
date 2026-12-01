package wire

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestDecodeJCSRejectsOutOfRangeNumbers(t *testing.T) {
	data := []byte(`{"number":1e400}`)
	var target struct {
		Number json.Number `json:"number"`
	}
	if err := DecodeJCS(data, &target, DecodeOptions{DisallowUnknownFields: true}); err == nil {
		t.Fatal("DecodeJCS accepted a number outside the IEEE 754 float64 range")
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

func TestValidateJCSRejectsNonCanonicalNumbers(t *testing.T) {
	for _, input := range []string{
		`{"a":1.0}`,
		`{"a":1e2}`,
		`{"a":-0}`,
		`{"a":-0.0}`,
		`{"a":1.00}`,
		`{"a":1E+21}`,
		`{"a":1e+07}`,
		`{"a":1e-07}`,
		`{"a":0.0000001}`,
		`{"a":1e400}`,
	} {
		if err := ValidateJCS([]byte(input)); err == nil {
			t.Errorf("ValidateJCS accepted non-canonical number %s", input)
		}
		var target map[string]any
		if err := DecodeJCS([]byte(input), &target, DecodeOptions{}); err == nil {
			t.Errorf("DecodeJCS accepted non-canonical number %s", input)
		}
	}
}

func TestValidateJCSAcceptsCanonicalNumbers(t *testing.T) {
	for _, input := range []string{
		`{"a":0}`,
		`{"a":1}`,
		`{"a":100}`,
		`{"a":-1.5}`,
		`{"a":0.000001}`,
		`{"a":1e-7}`,
		`{"a":100000000000000000000}`,
		`{"a":1e+21}`,
	} {
		if err := ValidateJCS([]byte(input)); err != nil {
			t.Errorf("ValidateJCS rejected canonical input %s: %v", input, err)
		}
	}
}

func TestJCSUTF16KeyOrdering(t *testing.T) {
	// RFC 8785 §3.2.3: U+1F600 (UTF-16: D83D DE00) MUST sort BEFORE U+E000 (UTF-16: E000),
	// even though in UTF-8 U+E000 (EE 80 80) < U+1F600 (F0 9F 98 80).
	canonical := []byte("{\"\U0001F600\":1,\"\uE000\":2}")
	utf8Order := []byte("{\"\uE000\":2,\"\U0001F600\":1}")

	if err := ValidateJCS(canonical); err != nil {
		t.Fatalf("ValidateJCS rejected valid UTF-16 key order: %v", err)
	}
	if err := ValidateJCS(utf8Order); err == nil {
		t.Fatal("ValidateJCS accepted UTF-8 key order that violates RFC 8785 UTF-16 order")
	}
	marshaled, err := MarshalJCS(map[string]any{
		"\uE000":     2,
		"\U0001F600": 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(marshaled, canonical) {
		t.Fatalf("MarshalJCS emitted %q, want %q", marshaled, canonical)
	}
}

func TestDecodeExactJSONRejectsCaseMismatch(t *testing.T) {
	var target struct {
		Manifest string `json:"manifest_base64url"`
	}
	if err := DecodeExactJSON([]byte(`{"manifest_base64url":"abc"}`), &target); err != nil || target.Manifest != "abc" {
		t.Fatalf("expected exact key match to succeed: target=%+v err=%v", target, err)
	}
	for _, bad := range []string{
		`{"MANIFEST_BASE64URL":"abc"}`,
		`{"manifest_base64url":"abc","MANIFEST_BASE64URL":"evil"}`,
		`{"manifest_base64url":"abc","unknown":1}`,
	} {
		var dst struct {
			Manifest string `json:"manifest_base64url"`
		}
		if err := DecodeExactJSON([]byte(bad), &dst); err == nil {
			t.Errorf("DecodeExactJSON accepted invalid payload %s", bad)
		}
	}
}
