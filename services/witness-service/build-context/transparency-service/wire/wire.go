// Package wire implements the byte encodings shared by publication and witness verification.
package wire

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
)

// MarshalJCS encodes a Go value in the release wire format.
func MarshalJCS(value any) ([]byte, error) {
	initial, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(initial))
	decoder.UseNumber()
	var generic any
	if err := decoder.Decode(&generic); err != nil {
		return nil, err
	}
	return encodeCanonical(generic)
}

// DecodeOptions controls the JSON checks performed for a wire object.
type DecodeOptions struct {
	DisallowUnknownFields bool

	// ScanFloat64First preserves the publication decoder's member scan.
	// Its tokens must fit in float64, and member errors precede document errors.
	ScanFloat64First bool
}

// DecodeJCS checks the exact release wire bytes before decoding into target.
func DecodeJCS(data []byte, target any, options DecodeOptions) error {
	value, err := validateJCSValue(data, options.ScanFloat64First)
	if err != nil {
		return err
	}
	if options.DisallowUnknownFields {
		if err := validateExactKeys(value, reflect.TypeOf(target)); err != nil {
			return err
		}
		decoder := json.NewDecoder(bytes.NewReader(data))
		decoder.DisallowUnknownFields()
		return decoder.Decode(target)
	}
	return json.Unmarshal(data, target)
}

// ValidateJCS checks the exact release wire bytes without decoding a typed object.
func ValidateJCS(data []byte) error {
	_, err := validateJCSValue(data, false)
	return err
}

func validateJCSValue(data []byte, scanFloat64First bool) (any, error) {
	if scanFloat64First {
		if err := rejectDuplicateMembers(json.NewDecoder(bytes.NewReader(data))); err != nil {
			return nil, err
		}
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, err
	}
	if decoder.Decode(new(any)) == nil {
		return nil, errors.New("trailing JSON value")
	}
	if !scanFloat64First {
		if err := RejectDuplicateMembers(data); err != nil {
			return nil, err
		}
	}
	canonical, err := encodeCanonical(value)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(canonical, data) {
		return nil, errors.New("JSON is not exact canonical encoding")
	}
	return value, nil
}

var (
	rawMessageType  = reflect.TypeOf(json.RawMessage(nil))
	unmarshalerType = reflect.TypeOf((*json.Unmarshaler)(nil)).Elem()
)

func validateExactKeys(raw any, targetType reflect.Type) error {
	if raw == nil || targetType == nil {
		return nil
	}
	for targetType.Kind() == reflect.Pointer {
		targetType = targetType.Elem()
	}
	if targetType == rawMessageType || targetType.Kind() == reflect.Interface {
		return nil
	}
	if targetType.Implements(unmarshalerType) || reflect.PointerTo(targetType).Implements(unmarshalerType) {
		return nil
	}
	switch targetType.Kind() {
	case reflect.Struct:
		obj, ok := raw.(map[string]any)
		if !ok {
			return nil
		}
		fields := map[string]reflect.Type{}
		collectStructFields(targetType, fields)
		for key, child := range obj {
			fieldType, exists := fields[key]
			if !exists {
				return errors.New("unknown or case-mismatched JSON member")
			}
			if err := validateExactKeys(child, fieldType); err != nil {
				return err
			}
		}
	case reflect.Slice, reflect.Array:
		arr, ok := raw.([]any)
		if !ok {
			return nil
		}
		for _, elem := range arr {
			if err := validateExactKeys(elem, targetType.Elem()); err != nil {
				return err
			}
		}
	case reflect.Map:
		obj, ok := raw.(map[string]any)
		if !ok {
			return nil
		}
		for _, child := range obj {
			if err := validateExactKeys(child, targetType.Elem()); err != nil {
				return err
			}
		}
	}
	return nil
}

func collectStructFields(root reflect.Type, out map[string]reflect.Type) {
	queue := []reflect.Type{root}
	for len(queue) > 0 {
		structType := queue[0]
		queue = queue[1:]
		for i := 0; i < structType.NumField(); i++ {
			field := structType.Field(i)
			tag := field.Tag.Get("json")
			if tag == "-" {
				continue
			}
			name, _, _ := strings.Cut(tag, ",")
			if field.Anonymous && name == "" {
				ft := field.Type
				for ft.Kind() == reflect.Pointer {
					ft = ft.Elem()
				}
				if ft.Kind() == reflect.Struct {
					queue = append(queue, ft)
					continue
				}
			}
			if field.PkgPath != "" {
				continue
			}
			if name == "" {
				name = field.Name
			}
			if _, exists := out[name]; !exists {
				out[name] = field.Type
			}
		}
	}
}

func encodeCanonical(value any) ([]byte, error) {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buffer.Bytes(), []byte{'\n'}), nil
}

// RejectDuplicateMembers checks object members using lossless JSON number tokens.
func RejectDuplicateMembers(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	return rejectDuplicateMembers(decoder)
}

func rejectDuplicateMembers(decoder *json.Decoder) error {
	var walk func() error
	walk = func() error {
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		delim, ok := token.(json.Delim)
		if !ok {
			return nil
		}
		switch delim {
		case '{':
			seen := map[string]bool{}
			for decoder.More() {
				nameToken, err := decoder.Token()
				if err != nil {
					return err
				}
				name, ok := nameToken.(string)
				if !ok || seen[name] {
					return errors.New("duplicate or invalid JSON member")
				}
				seen[name] = true
				if err := walk(); err != nil {
					return err
				}
			}
			_, err = decoder.Token()
			return err
		case '[':
			for decoder.More() {
				if err := walk(); err != nil {
					return err
				}
			}
			_, err = decoder.Token()
			return err
		default:
			return errors.New("invalid JSON delimiter")
		}
	}
	return walk()
}

// RequireDigest checks for a lowercase hexadecimal SHA-256 digest.
func RequireDigest(value string) error {
	if len(value) != 64 || strings.ToLower(value) != value {
		return errors.New("digest must be lowercase SHA-256 hex")
	}
	decoded, err := hex.DecodeString(value)
	if err != nil || len(decoded) != 32 {
		return errors.New("digest must be lowercase SHA-256 hex")
	}
	return nil
}

// StrictRawURLDecode decodes canonical unpadded base64url up to maximum bytes.
func StrictRawURLDecode(value string, maximum int) ([]byte, error) {
	if len(value) > base64.RawURLEncoding.EncodedLen(maximum) || strings.Contains(value, "=") {
		return nil, errors.New("base64url exceeds bound or contains padding")
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(value)
	if err != nil || len(decoded) > maximum || base64.RawURLEncoding.EncodeToString(decoded) != value {
		return nil, errors.New("non-canonical base64url")
	}
	return decoded, nil
}
