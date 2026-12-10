package vuln

import (
	"context"
	"errors"
	"math/rand"
	"time"
)

// SleepFunc allows callers and tests to replace retry sleeps.
// The context check is important so a cancelled request does not continue
// waiting in a retry backoff.
type SleepFunc func(ctx context.Context, delay time.Duration) error

// RetryingSource adds bounded retries to another Source.
type RetryingSource struct {
	next          Source
	maxAttempts   int
	initialDelay  time.Duration
	maxRetryAfter time.Duration
	sleep         SleepFunc
}

// NewRetryingSource creates a source that retries only timeout, 429, and 5xx failures.
func NewRetryingSource(next Source, maxAttempts int, initialDelay, maxRetryAfter time.Duration, sleep SleepFunc) *RetryingSource {
	if maxAttempts < 1 {
		maxAttempts = 1
	}
	if initialDelay <= 0 {
		initialDelay = 100 * time.Millisecond
	}
	if maxRetryAfter <= 0 {
		maxRetryAfter = 30 * time.Second
	}
	if sleep == nil {
		// Sleep is injected for tests; this default keeps production callers simple.
		sleep = sleepWithContext
	}
	return &RetryingSource{
		next:          next,
		maxAttempts:   maxAttempts,
		initialDelay:  initialDelay,
		maxRetryAfter: maxRetryAfter,
		sleep:         sleep,
	}
}

// Query performs the upstream lookup with bounded retries.
func (source *RetryingSource) Query(ctx context.Context, request Request) (Result, error) {
	for attempt := 1; attempt <= source.maxAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return Result{}, err
		}

		result, err := source.next.Query(ctx, request)
		if err == nil {
			return result, nil
		}
		if ctx.Err() != nil {
			return Result{}, ctx.Err()
		}
		if attempt == source.maxAttempts {
			return Result{}, err
		}

		var rateLimitErr *RateLimitError
		if errors.As(err, &rateLimitErr) && rateLimitErr.RetryAfterSeconds > 0 &&
			int64(rateLimitErr.RetryAfterSeconds) > int64(source.maxRetryAfter/time.Second) {
			// Returning the original hint avoids retrying earlier than OSV permits.
			return Result{}, err
		}

		delay, retryable := retryDelay(err, source.initialDelay, source.maxRetryAfter, attempt)
		if !retryable {
			return Result{}, err
		}
		if delay > source.maxRetryAfter {
			delay = source.maxRetryAfter
		}
		if err := source.sleep(ctx, delay); err != nil {
			if ctx.Err() != nil {
				return Result{}, ctx.Err()
			}
			return Result{}, err
		}
	}

	return Result{}, errors.New("retry attempts exhausted")
}

// retryDelay classifies retryable errors and calculates a bounded backoff delay.
func retryDelay(err error, initialDelay, maxDelay time.Duration, attempt int) (time.Duration, bool) {
	backoff := exponentialBackoff(initialDelay, maxDelay, attempt)

	var timeoutErr *TimeoutError
	if errors.As(err, &timeoutErr) {
		return addJitter(backoff, maxDelay), true
	}

	var rateLimitErr *RateLimitError
	if errors.As(err, &rateLimitErr) {
		if rateLimitErr.RetryAfterSeconds > 0 {
			if int64(rateLimitErr.RetryAfterSeconds) > int64(maxDelay/time.Second) {
				return maxDelay, true
			}
			return time.Duration(rateLimitErr.RetryAfterSeconds) * time.Second, true
		}
		return addJitter(backoff, maxDelay), true
	}

	var serverErr *ServerError
	if errors.As(err, &serverErr) {
		return addJitter(backoff, maxDelay), true
	}
	return 0, false
}

// exponentialBackoff doubles a delay without exceeding the configured maximum.
func exponentialBackoff(initialDelay, maxDelay time.Duration, attempt int) time.Duration {
	if initialDelay > maxDelay {
		return maxDelay
	}
	delay := initialDelay
	for remaining := attempt - 1; remaining > 0 && delay < maxDelay; remaining-- {
		if delay > maxDelay/2 {
			return maxDelay
		}
		delay *= 2
	}
	return delay
}

// addJitter varies a bounded delay without exceeding maxDelay.
func addJitter(delay, maxDelay time.Duration) time.Duration {
	if delay > maxDelay/5*4 {
		return maxDelay
	}
	// Add 25 percent jitter on each side to avoid synchronized retry bursts.
	jitterFactor := 0.75 + rand.Float64()*0.5
	jittered := float64(delay) * jitterFactor
	if jittered >= float64(maxDelay) {
		return maxDelay
	}
	return time.Duration(jittered)
}

// sleepWithContext waits for a delay unless ctx is cancelled first.
func sleepWithContext(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
