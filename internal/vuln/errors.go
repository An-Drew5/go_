package vuln

import "errors"

// ErrInvalidRequest identifies a request that failed validation.
var ErrInvalidRequest = errors.New("invalid vulnerability request")

// ErrUnsupportedEcosystem identifies an ecosystem outside the service allowlist.
var ErrUnsupportedEcosystem = errors.New("unsupported ecosystem")

// ErrUnexpectedResponse identifies an upstream response that cannot be used.
var ErrUnexpectedResponse = errors.New("unexpected upstream response")

// TimeoutError identifies a network timeout from the upstream OSV service.
type TimeoutError struct {
	Err error
}

// Error implements the error interface.
func (e *TimeoutError) Error() string {
	return "upstream timeout"
}

// Unwrap preserves the underlying network error for errors.Is/errors.As.
func (e *TimeoutError) Unwrap() error {
	return e.Err
}

// RateLimitError identifies HTTP 429 from the upstream service.
type RateLimitError struct {
	RetryAfterSeconds int
}

// Error implements the error interface.
func (e *RateLimitError) Error() string {
	return "upstream rate limited"
}

// ServerError identifies a retryable upstream 5xx response.
type ServerError struct {
	StatusCode int
}

// Error implements the error interface.
func (e *ServerError) Error() string {
	return "upstream server error"
}

// NetworkError identifies an unreachable upstream service.
type NetworkError struct {
	Err error
}

// Error implements the error interface.
func (e *NetworkError) Error() string {
	return "upstream unreachable"
}

// Unwrap preserves the underlying network error.
func (e *NetworkError) Unwrap() error {
	return e.Err
}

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
