package vuln

import "errors"

// ErrInvalidRequest identifies a request that failed validation.
var ErrInvalidRequest = errors.New("invalid vulnerability request")

// ErrUnsupportedEcosystem identifies an ecosystem outside the service allowlist.
var ErrUnsupportedEcosystem = errors.New("unsupported ecosystem")

// ErrUnexpectedResponse identifies an upstream response that cannot be used.
var ErrUnexpectedResponse = errors.New("unexpected upstream response")

// ValidationError describes a request field that failed validation.
//
// Unwrap lets callers use errors.Is and errors.As while preserving the
// top-level validation category.
type ValidationError struct {
	Field   string
	Message string
	Err     error
}

// Error implements the error interface.
func (e *ValidationError) Error() string {
	return e.Field + ": " + e.Message
}

// Unwrap exposes the validation category or a more specific sentinel.
func (e *ValidationError) Unwrap() error {
	if e.Err != nil {
		return e.Err
	}
	return ErrInvalidRequest
}
