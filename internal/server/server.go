package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"runtime/debug"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/An-Drew5/go_/internal/vuln"
)

var requestIDPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// Handler serves pkgvuln endpoints and exposes shutdown state for readiness.
type Handler struct {
	source         vuln.Source
	logger         *slog.Logger
	requestTimeout time.Duration
	shuttingDown   atomic.Bool
	clock          func() time.Time
}

// NewHandler creates an HTTP handler around a vulnerability source.
func NewHandler(source vuln.Source, logger *slog.Logger, requestTimeout time.Duration) *Handler {
	if requestTimeout <= 0 {
		requestTimeout = defaultRequestTimeout
	}
	return &Handler{source: source, logger: logger, requestTimeout: requestTimeout, clock: time.Now}
}

// BeginShutdown marks the service unready.
func (handler *Handler) BeginShutdown() {
	handler.shuttingDown.Store(true)
}

// ServeHTTP registers endpoints using Go 1.22 method patterns.
func (handler *Handler) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	handler.Handler().ServeHTTP(writer, request)
}

// Handler returns the mux with HTTP API routes and middleware.
func (handler *Handler) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/vulns", handler.lookup)
	mux.HandleFunc("GET /healthz", handler.health)
	mux.HandleFunc("GET /readyz", handler.ready)

	// Middleware wrappers execute from the outside inward.
	return handler.requestID(
		handler.logRequests(
			panicRecovery(methodGuard(mux, handler.writeError), handler.logger),
		),
		handler.logger,
	)
}

func methodGuard(next http.Handler, writeError func(http.ResponseWriter, int, string, string, int)) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/v1/vulns", "/healthz", "/readyz":
			if request.Method != http.MethodGet {
				writeError(writer, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "method not allowed", 0)
				return
			}
		}
		next.ServeHTTP(writer, request)
	})
}

func (handler *Handler) lookup(writer http.ResponseWriter, request *http.Request) {
	requestValue := vuln.Request{
		Ecosystem: request.URL.Query().Get("ecosystem"),
		Name:      request.URL.Query().Get("name"),
		Version:   request.URL.Query().Get("version"),
	}
	validated, err := vuln.ValidateRequest(requestValue)
	if err != nil {
		message := "ecosystem, name, and version must be valid"
		var validationErr *vuln.ValidationError
		if errors.As(err, &validationErr) && validationErr.Field != "" {
			message = validationErr.Error()
		}
		handler.writeError(writer, http.StatusBadRequest, "INVALID_INPUT", message, 0)
		return
	}

	// A single request deadline bounds the complete retry and pagination sequence.
	ctx, cancel := context.WithTimeout(request.Context(), handler.requestTimeout)
	defer cancel()
	result, err := handler.source.Query(ctx, validated)
	if err != nil {
		handler.mapUpstreamError(writer, err)
		return
	}

	response := vuln.Response{
		Query:              validated,
		VulnerabilityCount: len(result.Vulnerabilities),
		Vulnerabilities:    result.Vulnerabilities,
		Source:             "osv.dev",
		Cached:             result.Cached,
		QueriedAt:          handler.clock().UTC().Truncate(time.Second),
	}
	handler.writeJSON(writer, http.StatusOK, response)
}

func (handler *Handler) health(writer http.ResponseWriter, _ *http.Request) {
	writer.WriteHeader(http.StatusOK)
}

func (handler *Handler) ready(writer http.ResponseWriter, _ *http.Request) {
	if handler.shuttingDown.Load() {
		writer.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	writer.WriteHeader(http.StatusOK)
}

func (handler *Handler) mapUpstreamError(writer http.ResponseWriter, err error) {
	var timeoutErr *vuln.TimeoutError
	var rateLimitErr *vuln.RateLimitError
	var serverErr *vuln.ServerError
	var networkErr *vuln.NetworkError

	switch {
	case errors.As(err, &timeoutErr), errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		handler.writeError(writer, http.StatusGatewayTimeout, "UPSTREAM_TIMEOUT", "The vulnerability service timed out", 0)
	case errors.As(err, &rateLimitErr):
		handler.writeError(writer, http.StatusBadGateway, "UPSTREAM_ERROR", "The vulnerability service is unavailable", rateLimitErr.RetryAfterSeconds)
	case errors.As(err, &serverErr), errors.As(err, &networkErr):
		handler.writeError(writer, http.StatusBadGateway, "UPSTREAM_ERROR", "The vulnerability service is unavailable", 0)
	case errors.Is(err, vuln.ErrUnexpectedResponse):
		handler.writeError(writer, http.StatusBadGateway, "UPSTREAM_ERROR", "The vulnerability service returned an unexpected response", 0)
	default:
		handler.writeError(writer, http.StatusInternalServerError, "INTERNAL_ERROR", "An unexpected error occurred", 0)
	}
}

func (handler *Handler) writeError(writer http.ResponseWriter, status int, code, message string, retryAfter int) {
	errorBody := map[string]any{
		"code":    code,
		"message": message,
	}
	if retryAfter > 0 {
		errorBody["retry_after_seconds"] = retryAfter
		// Keep the standard header and JSON hint consistent for rate-limited callers.
		writer.Header().Set("Retry-After", strconv.Itoa(retryAfter))
	}
	body := map[string]any{
		"error": errorBody,
	}
	handler.writeJSON(writer, status, body)
}

func (handler *Handler) writeJSON(writer http.ResponseWriter, status int, body any) {
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(status)
	if err := json.NewEncoder(writer).Encode(body); err != nil && handler.logger != nil {
		handler.logger.Error("failed to encode response", "error", err)
	}
}

func (handler *Handler) requestID(next http.Handler, logger *slog.Logger) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requestID := request.Header.Get("X-Request-ID")
		if !requestIDPattern.MatchString(requestID) {
			// Only echo bounded, log-safe client IDs; replace malformed values.
			requestID = newRequestID()
		}
		writer.Header().Set("X-Request-ID", requestID)
		ctx := context.WithValue(request.Context(), requestIDContextKey{}, requestID)
		next.ServeHTTP(writer, request.WithContext(ctx))
	})
}

type requestIDContextKey struct{}

func newRequestID() string {
	var bytes [16]byte
	if _, err := rand.Read(bytes[:]); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(bytes[:])
}

func (handler *Handler) logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		start := time.Now()
		recorder := &statusRecorder{ResponseWriter: writer, status: http.StatusOK}
		next.ServeHTTP(recorder, request)
		requestID, _ := request.Context().Value(requestIDContextKey{}).(string)
		if handler.logger != nil {
			handler.logger.Info("request",
				"request_id", requestID,
				"method", request.Method,
				"path", request.URL.Path,
				"status", recorder.status,
				"duration_ms", time.Since(start).Milliseconds(),
			)
		}
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (recorder *statusRecorder) WriteHeader(status int) {
	recorder.status = status
	recorder.ResponseWriter.WriteHeader(status)
}

func panicRecovery(next http.Handler, logger *slog.Logger) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		defer func() {
			if recovered := recover(); recovered != nil {
				if recovered == http.ErrAbortHandler {
					panic(recovered)
				}
				if logger != nil {
					logger.Error("panic recovered",
						"request_id", request.Context().Value(requestIDContextKey{}),
						"panic", recovered,
						"stack", string(debug.Stack()),
					)
				}
				// Keep panic details in logs only; clients receive a generic error.
				writer.Header().Set("Content-Type", "application/json")
				writer.WriteHeader(http.StatusInternalServerError)
				_, _ = writer.Write([]byte(`{"error":{"code":"INTERNAL_ERROR","message":"An unexpected error occurred"}}`))
			}
		}()
		next.ServeHTTP(writer, request)
	})
}
