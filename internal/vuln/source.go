package vuln

import "context"

// Source defines the upstream lookup used by the service.
//
// The interface keeps HTTP and pagination details behind a small boundary,
// allowing the rest of the service to use fakes in tests.
type Source interface {
	Query(ctx context.Context, request Request) (Result, error)
}
