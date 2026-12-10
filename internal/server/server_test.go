package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/An-Drew5/go_/internal/vuln"
)

type fakeSource struct {
	result vuln.Result
	err    error
}

func (source *fakeSource) Query(context.Context, vuln.Request) (vuln.Result, error) {
	return source.result, source.err
}

type deadlineRecordingSource struct {
	deadline     time.Time
	queryStarted time.Time
	hasDeadline  bool
}

func (source *deadlineRecordingSource) Query(ctx context.Context, _ vuln.Request) (vuln.Result, error) {
	source.deadline, source.hasDeadline = ctx.Deadline()
	source.queryStarted = time.Now()
	return vuln.Result{Vulnerabilities: []vuln.Vulnerability{}}, nil
}

func TestLookupAddsOverallRequestDeadline(t *testing.T) {
	source := &deadlineRecordingSource{}
	timeout := 100 * time.Millisecond
	handler := NewHandler(source, slog.New(slog.NewTextHandler(testWriter{}, nil)), timeout)
	request := httptest.NewRequest(http.MethodGet, "/v1/vulns?ecosystem=npm&name=lodash&version=1", nil)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", recorder.Code)
	}
	if !source.hasDeadline {
		t.Fatal("lookup context has no overall deadline")
	}
	remaining := source.deadline.Sub(source.queryStarted)
	if remaining <= 0 || remaining > timeout {
		t.Fatalf("remaining request deadline = %v, want (0, %v]", remaining, timeout)
	}
}

func TestLookupStatusMapping(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		query      string
		source     vuln.Source
		wantStatus int
		wantCode   string
	}{
		{name: "success", query: "?ecosystem=npm&name=lodash&version=4.17.20", source: &fakeSource{result: vuln.Result{Vulnerabilities: []vuln.Vulnerability{}}}, wantStatus: 200},
		{name: "missing input", query: "", source: &fakeSource{}, wantStatus: 400, wantCode: "INVALID_INPUT"},
		{name: "unsupported ecosystem", query: "?ecosystem=RubyGems&name=rails&version=1", source: &fakeSource{}, wantStatus: 400, wantCode: "INVALID_INPUT"},
		{name: "timeout", query: "?ecosystem=npm&name=lodash&version=1", source: &fakeSource{err: &vuln.TimeoutError{}}, wantStatus: 504, wantCode: "UPSTREAM_TIMEOUT"},
		{name: "cancelled", query: "?ecosystem=npm&name=lodash&version=1", source: &fakeSource{err: context.Canceled}, wantStatus: 504, wantCode: "UPSTREAM_TIMEOUT"},
		{name: "rate limited", query: "?ecosystem=npm&name=lodash&version=1", source: &fakeSource{err: &vuln.RateLimitError{RetryAfterSeconds: 12}}, wantStatus: 502, wantCode: "UPSTREAM_ERROR"},
		{name: "server error", query: "?ecosystem=npm&name=lodash&version=1", source: &fakeSource{err: &vuln.ServerError{StatusCode: 503}}, wantStatus: 502, wantCode: "UPSTREAM_ERROR"},
		{name: "network error", query: "?ecosystem=npm&name=lodash&version=1", source: &fakeSource{err: &vuln.NetworkError{}}, wantStatus: 502, wantCode: "UPSTREAM_ERROR"},
		{name: "unexpected response", query: "?ecosystem=npm&name=lodash&version=1", source: &fakeSource{err: vuln.ErrUnexpectedResponse}, wantStatus: 502, wantCode: "UPSTREAM_ERROR"},
		{name: "internal error", query: "?ecosystem=npm&name=lodash&version=1", source: &fakeSource{err: errors.New("private detail")}, wantStatus: 500, wantCode: "INTERNAL_ERROR"},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			handler := NewHandler(tt.source, slog.New(slog.NewTextHandler(testWriter{}, nil)), defaultRequestTimeout)
			request := httptest.NewRequest(http.MethodGet, "/v1/vulns"+tt.query, nil)
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, request)

			if recorder.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d; body=%s", recorder.Code, tt.wantStatus, recorder.Body.String())
			}
			if tt.wantStatus == 200 {
				var response vuln.Response
				if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
					t.Fatalf("decode success response: %v", err)
				}
				if response.VulnerabilityCount != 0 {
					t.Fatalf("vulnerability_count = %d, want 0", response.VulnerabilityCount)
				}
				return
			}

			var response struct {
				Error struct {
					Code              string `json:"code"`
					Message           string `json:"message"`
					RetryAfterSeconds *int   `json:"retry_after_seconds"`
				} `json:"error"`
			}
			if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
				t.Fatalf("decode error response: %v", err)
			}
			if response.Error.Code != tt.wantCode {
				t.Fatalf("error code = %q, want %q", response.Error.Code, tt.wantCode)
			}
			if (tt.name == "missing input" && response.Error.Message != "ecosystem: must not be empty") ||
				(tt.name == "unsupported ecosystem" && response.Error.Message != "ecosystem: unsupported ecosystem") {
				t.Fatalf("error message = %q, want the invalid field and reason", response.Error.Message)
			}
			if tt.name == "rate limited" && (response.Error.RetryAfterSeconds == nil || *response.Error.RetryAfterSeconds != 12) {
				t.Fatalf("retry_after_seconds missing or incorrect: %v", response.Error.RetryAfterSeconds)
			}
			if tt.name == "rate limited" && recorder.Header().Get("Retry-After") != "12" {
				t.Fatalf("Retry-After header = %q, want 12", recorder.Header().Get("Retry-After"))
			}
		})
	}
}

type testWriter struct{}

func (testWriter) Write(p []byte) (int, error) { return len(p), nil }

func TestMethodNotAllowedAndHealthReady(t *testing.T) {
	t.Parallel()

	handler := NewHandler(&fakeSource{}, slog.New(slog.NewTextHandler(testWriter{}, nil)), defaultRequestTimeout)

	for _, path := range []string{"/v1/vulns", "/healthz", "/readyz"} {
		request := httptest.NewRequest(http.MethodPost, path, nil)
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, request)
		if recorder.Code != http.StatusMethodNotAllowed {
			t.Fatalf("POST %s status = %d, want 405", path, recorder.Code)
		}
	}

	request := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("health status = %d, want 200", recorder.Code)
	}

	request = httptest.NewRequest(http.MethodGet, "/readyz", nil)
	recorder = httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("ready status = %d, want 200", recorder.Code)
	}

	handler.BeginShutdown()
	recorder = httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if recorder.Code != http.StatusServiceUnavailable {
		t.Fatalf("ready after shutdown status = %d, want 503", recorder.Code)
	}
}

func TestRequestIDValidation(t *testing.T) {
	tests := []struct {
		name      string
		input     string
		wantInput bool
	}{
		{name: "valid", input: "client.request_42-a", wantInput: true},
		{name: "too long", input: strings.Repeat("a", 65)},
		{name: "invalid character", input: "bad/request"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			handler := NewHandler(&fakeSource{}, nil, defaultRequestTimeout)
			request := httptest.NewRequest(http.MethodGet, "/healthz", nil)
			request.Header.Set("X-Request-ID", tt.input)
			recorder := httptest.NewRecorder()

			handler.ServeHTTP(recorder, request)

			got := recorder.Header().Get("X-Request-ID")
			matches, err := regexp.MatchString(`^[A-Za-z0-9._-]{1,64}$`, got)
			if err != nil {
				t.Fatalf("compile request ID pattern: %v", err)
			}
			if !matches {
				t.Fatalf("X-Request-ID = %q, does not match allowed pattern", got)
			}
			if tt.wantInput && got != tt.input {
				t.Fatalf("X-Request-ID = %q, want %q", got, tt.input)
			}
			if !tt.wantInput && got == tt.input {
				t.Fatalf("invalid client X-Request-ID %q was accepted", got)
			}
		})
	}
}

func TestPanicRecoveryLogsPanicAndStackWithoutExposingClient(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	panickingHandler := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic("private panic detail")
	})
	handler := NewHandler(nil, logger, defaultRequestTimeout).requestID(panicRecovery(panickingHandler, logger), logger)
	request := httptest.NewRequest(http.MethodGet, "/panic", nil)
	request.Header.Set("X-Request-ID", "panic-test")
	recorder := httptest.NewRecorder()

	handler.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", recorder.Code)
	}
	if strings.Contains(recorder.Body.String(), "private panic detail") {
		t.Fatal("panic details were exposed to the client")
	}
	for _, want := range []string{"panic-test", "private panic detail", "stack", "goroutine"} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("panic log %q does not contain %q", logs.String(), want)
		}
	}
}

func TestPanicRecoveryRethrowsAbortHandler(t *testing.T) {
	handler := panicRecovery(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic(http.ErrAbortHandler)
	}), nil)

	defer func() {
		if recovered := recover(); recovered != http.ErrAbortHandler {
			t.Fatalf("panic = %v, want http.ErrAbortHandler", recovered)
		}
	}()
	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
}

func TestConfigDefaultsAndValidation(t *testing.T) {
	t.Setenv("PORT", "")
	t.Setenv("OSV_BASE_URL", "")
	t.Setenv("UPSTREAM_TIMEOUT", "")
	t.Setenv("REQUEST_TIMEOUT", "")
	t.Setenv("CACHE_TTL", "")
	t.Setenv("CACHE_MAX_ENTRIES", "")
	t.Setenv("LOG_LEVEL", "")
	t.Setenv("SHUTDOWN_DELAY", "")
	t.Setenv("SHUTDOWN_TIMEOUT", "")

	config, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig() error = %v", err)
	}
	if config.Port != 8080 || config.OSVBaseURL != "https://api.osv.dev" {
		t.Fatalf("unexpected defaults: %#v", config)
	}
	if config.UpstreamTimeout != 10*time.Second {
		t.Fatalf("upstream timeout = %v", config.UpstreamTimeout)
	}
	if config.RequestTimeout != defaultRequestTimeout {
		t.Fatalf("request timeout = %v, want %v", config.RequestTimeout, defaultRequestTimeout)
	}
	if config.ShutdownDelay != 5*time.Second {
		t.Fatalf("shutdown delay = %v, want 5s", config.ShutdownDelay)
	}
	if config.WriteTimeout <= config.RequestTimeout {
		t.Fatalf("write timeout = %v, must exceed request timeout %v", config.WriteTimeout, config.RequestTimeout)
	}
	if config.WriteTimeout != config.RequestTimeout+writeTimeoutGracePeriod {
		t.Fatalf("write timeout = %v, want request timeout plus %v", config.WriteTimeout, writeTimeoutGracePeriod)
	}

	t.Setenv("REQUEST_TIMEOUT", "45s")
	custom, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig() with custom request timeout error = %v", err)
	}
	if custom.WriteTimeout != 50*time.Second {
		t.Fatalf("custom write timeout = %v, want 50s", custom.WriteTimeout)
	}
	t.Setenv("SHUTDOWN_DELAY", "not-a-duration")
	if _, err := LoadConfig(); err == nil {
		t.Fatal("LoadConfig() error = nil, want invalid SHUTDOWN_DELAY error")
	}
	t.Setenv("SHUTDOWN_DELAY", "")
	t.Setenv("REQUEST_TIMEOUT", "not-a-duration")
	if _, err := LoadConfig(); err == nil {
		t.Fatal("LoadConfig() error = nil, want invalid REQUEST_TIMEOUT error")
	}
	t.Setenv("REQUEST_TIMEOUT", "")
	t.Setenv("PORT", "not-a-port")
	if _, err := LoadConfig(); err == nil {
		t.Fatal("LoadConfig() error = nil, want invalid PORT error")
	}
}
