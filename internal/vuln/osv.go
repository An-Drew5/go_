package vuln

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	defaultOSVBaseURL = "https://api.osv.dev"
	maxResponseBytes  = 4 << 20
	maxOSVPages       = 100
)

// OSVSource queries OSV.dev using an injected HTTP client.
//
// context.Context is the first parameter so cancellation and deadlines from
// the HTTP request propagate through the upstream call.
type OSVSource struct {
	baseURL    string
	httpClient *http.Client
}

// NewOSVSource creates an OSV source. An empty base URL uses the public OSV API.
func NewOSVSource(baseURL string, httpClient *http.Client) (*OSVSource, error) {
	if httpClient == nil {
		return nil, fmt.Errorf("OSV HTTP client must not be nil")
	}
	if baseURL == "" {
		baseURL = defaultOSVBaseURL
	}

	parsed, err := url.Parse(baseURL)
	if err != nil {
		return nil, fmt.Errorf("parse OSV base URL: %w", err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil, fmt.Errorf("OSV base URL must use http or https")
	}
	if parsed.Host == "" {
		return nil, fmt.Errorf("OSV base URL must include a host")
	}

	return &OSVSource{
		baseURL:    strings.TrimRight(parsed.String(), "/"),
		httpClient: httpClient,
	}, nil
}

type osvQuery struct {
	Package   osvPackage `json:"package"`
	Version   string     `json:"version"`
	PageToken string     `json:"page_token,omitempty"`
}

type osvPackage struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem"`
}

type osvQueryResponse struct {
	Vulns         []osvVulnerability `json:"vulns"`
	NextPageToken string             `json:"next_page_token"`
}

type osvVulnerability struct {
	ID       string        `json:"id"`
	Aliases  []string      `json:"aliases"`
	Summary  string        `json:"summary"`
	Severity []osvSeverity `json:"severity"`
	Affected []osvAffected `json:"affected"`
}

type osvSeverity struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

type osvAffected struct {
	Ranges []osvRange `json:"ranges"`
}

type osvRange struct {
	Events []osvEvent `json:"events"`
}

type osvEvent struct {
	Fixed string `json:"fixed"`
}

// Query sends one package-version query and follows OSV pagination.
func (source *OSVSource) Query(ctx context.Context, request Request) (Result, error) {
	pageToken := ""
	all := make([]Vulnerability, 0)

	for page := 0; page < maxOSVPages; page++ {
		body, err := json.Marshal(osvQuery{
			Package: osvPackage{
				Name:      request.Name,
				Ecosystem: request.Ecosystem,
			},
			Version:   request.Version,
			PageToken: pageToken,
		})
		if err != nil {
			return Result{}, fmt.Errorf("encode OSV request: %w", err)
		}

		endpoint := source.baseURL + "/v1/query"
		// OSV's query endpoint is read-only, so retrying its POST does not repeat a mutation.
		httpRequest, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
		if err != nil {
			return Result{}, fmt.Errorf("create OSV request: %w", err)
		}
		httpRequest.Header.Set("Content-Type", "application/json")

		response, err := source.httpClient.Do(httpRequest)
		if err != nil {
			if ctx.Err() != nil {
				return Result{}, ctx.Err()
			}
			var networkErr net.Error
			if errors.As(err, &networkErr) && networkErr.Timeout() {
				return Result{}, &TimeoutError{Err: err}
			}
			return Result{}, &NetworkError{Err: err}
		}

		if response.StatusCode != http.StatusOK {
			statusCode := response.StatusCode
			if err := response.Body.Close(); err != nil {
				return Result{}, fmt.Errorf("close OSV error response: %w", err)
			}
			switch {
			case statusCode == http.StatusTooManyRequests:
				retryAfter := parseRetryAfter(response.Header.Get("Retry-After"), time.Now())
				return Result{}, &RateLimitError{RetryAfterSeconds: retryAfter}
			case statusCode >= 500 && statusCode <= 599:
				return Result{}, &ServerError{StatusCode: statusCode}
			default:
				return Result{}, fmt.Errorf("%w: status %d", ErrUnexpectedResponse, statusCode)
			}
		}

		// LimitReader prevents an unexpectedly large upstream body from exhausting memory.
		limited := io.LimitReader(response.Body, maxResponseBytes+1)
		decoded, readErr := io.ReadAll(limited)
		closeErr := response.Body.Close()
		if readErr != nil {
			return Result{}, fmt.Errorf("read OSV response: %w", readErr)
		}
		if closeErr != nil {
			return Result{}, fmt.Errorf("close OSV response: %w", closeErr)
		}
		if len(decoded) > maxResponseBytes {
			return Result{}, fmt.Errorf("OSV response exceeds %d bytes", maxResponseBytes)
		}

		var osvResponse osvQueryResponse
		if err := json.Unmarshal(decoded, &osvResponse); err != nil {
			return Result{}, fmt.Errorf("%w: malformed JSON", ErrUnexpectedResponse)
		}

		all = append(all, mapOSVVulnerabilities(osvResponse.Vulns)...)
		if osvResponse.NextPageToken == "" {
			return Result{Vulnerabilities: all}, nil
		}
		pageToken = osvResponse.NextPageToken
	}

	return Result{}, fmt.Errorf("%w: pagination exceeded %d pages", ErrUnexpectedResponse, maxOSVPages)
}

// parseRetryAfter parses either a delay in seconds or an HTTP date.
func parseRetryAfter(value string, now time.Time) int {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0
	}
	if seconds, err := strconv.Atoi(value); err == nil && seconds >= 0 {
		return seconds
	}
	if retryTime, err := http.ParseTime(value); err == nil {
		seconds := int(retryTime.Sub(now).Seconds())
		if seconds > 0 {
			return seconds
		}
	}
	return 0
}

// mapOSVVulnerabilities converts OSV records to the service response shape.
func mapOSVVulnerabilities(vulnerabilities []osvVulnerability) []Vulnerability {
	mapped := make([]Vulnerability, 0, len(vulnerabilities))
	for _, vulnerability := range vulnerabilities {
		severity := ""
		if len(vulnerability.Severity) > 0 {
			if vulnerability.Severity[0].Type != "" {
				severity = vulnerability.Severity[0].Type
			}
			if vulnerability.Severity[0].Score != "" {
				if severity != "" {
					severity += ": "
				}
				severity += vulnerability.Severity[0].Score
			}
		}

		fixedIn := make([]string, 0)
		for _, affected := range vulnerability.Affected {
			for _, affectedRange := range affected.Ranges {
				for _, event := range affectedRange.Events {
					if event.Fixed != "" {
						fixedIn = append(fixedIn, event.Fixed)
					}
				}
			}
		}

		mapped = append(mapped, Vulnerability{
			ID:       vulnerability.ID,
			Aliases:  vulnerability.Aliases,
			Summary:  vulnerability.Summary,
			Severity: severity,
			FixedIn:  fixedIn,
		})
	}
	return mapped
}
