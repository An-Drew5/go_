package vuln

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	ecosystemMaxLength = 32
	nameMaxLength      = 512
	versionMaxLength   = 256
)

var allowedEcosystems = map[string]struct{}{
	"Go":        {},
	"npm":       {},
	"PyPI":      {},
	"crates.io": {},
	"Maven":     {},
}

// ValidateRequest trims the request fields and rejects missing, oversized, or
// control-character-containing values.
func ValidateRequest(request Request) (Request, error) {
	request.Ecosystem = strings.TrimSpace(request.Ecosystem)
	request.Name = strings.TrimSpace(request.Name)
	request.Version = strings.TrimSpace(request.Version)

	if err := validateRequiredAndLength("ecosystem", request.Ecosystem, ecosystemMaxLength); err != nil {
		return Request{}, err
	}
	if _, ok := allowedEcosystems[request.Ecosystem]; !ok {
		return Request{}, &ValidationError{
			Field:   "ecosystem",
			Message: "unsupported ecosystem",
			Err:     ErrUnsupportedEcosystem,
		}
	}
	if err := validateRequiredAndLength("name", request.Name, nameMaxLength); err != nil {
		return Request{}, err
	}
	if err := validateRequiredAndLength("version", request.Version, versionMaxLength); err != nil {
		return Request{}, err
	}

	return request, nil
}

func validateRequiredAndLength(field, value string, maxLength int) error {
	if value == "" {
		return &ValidationError{
			Field:   field,
			Message: "must not be empty",
			Err:     ErrInvalidRequest,
		}
	}
	if utf8.RuneCountInString(value) > maxLength {
		return &ValidationError{
			Field:   field,
			Message: "exceeds maximum length",
			Err:     ErrInvalidRequest,
		}
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return &ValidationError{
				Field:   field,
				Message: "must not contain control characters",
				Err:     ErrInvalidRequest,
			}
		}
	}
	return nil
}
