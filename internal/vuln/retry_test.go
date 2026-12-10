package vuln

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

type fakeSource struct {
	mu      sync.Mutex
	results []error
	calls   int
}

func (source *fakeSource) Query(context.Context, Request) (Result, error) {
	source.mu.Lock()
	defer source.mu.Unlock()
	index := source.calls
	source.calls++
	if index >= len(source.results) {
		return Result{Vulnerabilities: []Vulnerability{}}, nil
	}
	if source.results[index] == nil {
		return Result{Vulnerabilities: []Vulnerability{}}, nil
	}
	return Result{}, source.results[index]
}

func TestRetryingSourceFailsTwiceThenSucceeds(t *testing.T) {
	t.Parallel()

	fake := &fakeSource{results: []error{
		&TimeoutError{Err: context.DeadlineExceeded},
		&ServerError{StatusCode: http.StatusBadGateway},
		nil,
	}}
	delays := make([]time.Duration, 0)
	retrying := NewRetryingSource(fake, 3, time.Millisecond, time.Second, func(_ context.Context, delay time.Duration) error {
		delays = append(delays, delay)
		return nil
	})

	result, err := retrying.Query(context.Background(), Request{})
	if err != nil {
		t.Fatalf("Query() unexpected error: %v", err)
	}
	if len(result.Vulnerabilities) != 0 {
		t.Fatalf("Query() returned %d vulnerabilities, want 0", len(result.Vulnerabilities))
	}
	if fake.calls != 3 {
		t.Fatalf("calls = %d, want 3", fake.calls)
	}
	if len(delays) != 2 {
		t.Fatalf("sleep calls = %d, want 2", len(delays))
	}
}

func TestRetryingSourceAlwaysFails(t *testing.T) {
	t.Parallel()

	fake := &fakeSource{results: []error{&ServerError{StatusCode: 503}, &ServerError{StatusCode: 503}, &ServerError{StatusCode: 503}}}
	retrying := NewRetryingSource(fake, 3, time.Millisecond, time.Second, func(context.Context, time.Duration) error {
		return nil
	})

	_, err := retrying.Query(context.Background(), Request{})
	var serverErr *ServerError
	if !errors.As(err, &serverErr) {
		t.Fatalf("Query() error = %T, want *ServerError", err)
	}
	if fake.calls != 3 {
		t.Fatalf("calls = %d, want 3", fake.calls)
	}
}

func TestRetryingSourceHonorsRetryAfter(t *testing.T) {
	t.Parallel()

	fake := &fakeSource{results: []error{&RateLimitError{RetryAfterSeconds: 2}, nil}}
	var delay time.Duration
	retrying := NewRetryingSource(fake, 2, time.Millisecond, 2*time.Second, func(_ context.Context, got time.Duration) error {
		delay = got
		return nil
	})

	_, err := retrying.Query(context.Background(), Request{})
	if err != nil {
		t.Fatalf("Query() unexpected error: %v", err)
	}
	if delay != 2*time.Second {
		t.Fatalf("retry delay = %v, want 2s", delay)
	}
}

func TestRetryingSourceReturnsExcessiveRetryAfter(t *testing.T) {
	t.Parallel()

	fake := &fakeSource{results: []error{&RateLimitError{RetryAfterSeconds: 5}, nil}}
	retrying := NewRetryingSource(fake, 2, time.Millisecond, 2*time.Second, func(context.Context, time.Duration) error {
		t.Fatal("sleep must not be called when Retry-After exceeds the maximum")
		return nil
	})

	_, err := retrying.Query(context.Background(), Request{})
	var rateLimitErr *RateLimitError
	if !errors.As(err, &rateLimitErr) {
		t.Fatalf("Query() error = %T, want *RateLimitError", err)
	}
	if rateLimitErr.RetryAfterSeconds != 5 {
		t.Fatalf("RetryAfterSeconds = %d, want 5", rateLimitErr.RetryAfterSeconds)
	}
	if fake.calls != 1 {
		t.Fatalf("calls = %d, want 1", fake.calls)
	}
}

func TestRetryingSourceLargeMaxAttemptsKeepsBackoffBounded(t *testing.T) {
	t.Parallel()

	failures := make([]error, 70)
	for i := range failures {
		failures[i] = &TimeoutError{Err: context.DeadlineExceeded}
	}
	fake := &fakeSource{results: append(failures, nil)}
	delays := make([]time.Duration, 0, len(failures))
	retrying := NewRetryingSource(fake, 1000, time.Millisecond, 2*time.Second, func(_ context.Context, delay time.Duration) error {
		delays = append(delays, delay)
		return nil
	})

	if _, err := retrying.Query(context.Background(), Request{}); err != nil {
		t.Fatalf("Query() unexpected error: %v", err)
	}
	if len(delays) != len(failures) {
		t.Fatalf("sleep calls = %d, want %d", len(delays), len(failures))
	}
	for i, delay := range delays {
		if delay <= 0 || delay > 2*time.Second {
			t.Fatalf("delay %d = %v, want a positive delay no greater than 2s", i, delay)
		}
	}
}

func TestRetryingSourceCancelledContext(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	fake := &fakeSource{results: []error{&TimeoutError{Err: context.Canceled}}}
	retrying := NewRetryingSource(fake, 3, time.Millisecond, time.Second, func(context.Context, time.Duration) error {
		t.Fatal("sleep must not be called for a cancelled context")
		return nil
	})

	_, err := retrying.Query(ctx, Request{})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Query() error = %v, want context.Canceled", err)
	}
	if fake.calls != 0 {
		t.Fatalf("calls = %d, want 0", fake.calls)
	}
}

func TestRetryingSourceDoesNotRetryUnexpectedResponse(t *testing.T) {
	t.Parallel()

	fake := &fakeSource{results: []error{&unexpectedTestError{}}}
	retrying := NewRetryingSource(fake, 3, time.Millisecond, time.Second, func(context.Context, time.Duration) error {
		t.Fatal("sleep must not be called for a non-retryable error")
		return nil
	})

	_, err := retrying.Query(context.Background(), Request{})
	if err == nil {
		t.Fatal("Query() error = nil, want an error")
	}
	if fake.calls != 1 {
		t.Fatalf("calls = %d, want 1", fake.calls)
	}
}

type unexpectedTestError struct{}

func (*unexpectedTestError) Error() string {
	return "unexpected upstream response"
}

func (e *unexpectedTestError) Unwrap() error {
	return ErrUnexpectedResponse
}

func TestOSVSourceStatusClassification(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		statusCode int
		retryAfter string
		want       error
	}{
		{name: "rate limited", statusCode: http.StatusTooManyRequests, retryAfter: "12", want: &RateLimitError{}},
		{name: "server error", statusCode: http.StatusServiceUnavailable, want: &ServerError{}},
		{name: "bad request", statusCode: http.StatusBadRequest, want: ErrUnexpectedResponse},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tt.retryAfter != "" {
					w.Header().Set("Retry-After", tt.retryAfter)
				}
				w.WriteHeader(tt.statusCode)
				_, _ = w.Write([]byte(`{"error":"do not expose"}`))
			}))
			defer server.Close()

			source, err := NewOSVSource(server.URL, server.Client())
			if err != nil {
				t.Fatalf("NewOSVSource() error = %v", err)
			}
			_, err = source.Query(context.Background(), Request{Ecosystem: "npm", Name: "lodash", Version: "1"})
			if err == nil {
				t.Fatal("Query() error = nil, want an error")
			}
			switch want := tt.want.(type) {
			case *RateLimitError:
				var got *RateLimitError
				if !errors.As(err, &got) {
					t.Fatalf("Query() error = %T, want *RateLimitError", err)
				}
				if got.RetryAfterSeconds != 12 {
					t.Fatalf("RetryAfterSeconds = %d, want 12", got.RetryAfterSeconds)
				}
			case *ServerError:
				var got *ServerError
				if !errors.As(err, &got) {
					t.Fatalf("Query() error = %T, want *ServerError", err)
				}
			default:
				if !errors.Is(err, want) {
					t.Fatalf("Query() error = %v, want %v", err, want)
				}
			}
		})
	}
}
