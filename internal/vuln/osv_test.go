package vuln

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestOSVSourceQuery(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		handler      http.HandlerFunc
		wantCount    int
		wantID       string
		wantSeverity string
		wantFixed    string
		wantErr      bool
	}{
		{
			name: "vulnerabilities found",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"vulns":[{"id":"GHSA-test","aliases":["CVE-2026-0001"],"summary":"Test vulnerability","severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N"}],"affected":[{"ranges":[{"events":[{"fixed":"2.0.0"}]}]}]}]}`))
			},
			wantCount:    1,
			wantID:       "GHSA-test",
			wantSeverity: "CVSS_V3: CVSS:3.1/AV:N",
			wantFixed:    "2.0.0",
		},
		{
			name: "empty result",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{}`))
			},
			wantCount: 0,
		},
		{
			name: "malformed JSON",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"vulns":`))
			},
			wantErr: true,
		},
		{
			name: "oversized body",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(strings.Repeat(" ", maxResponseBytes+1)))
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			server := httptest.NewServer(tt.handler)
			defer server.Close()

			source, err := NewOSVSource(server.URL, server.Client())
			if err != nil {
				t.Fatalf("NewOSVSource() error = %v", err)
			}
			result, err := source.Query(context.Background(), Request{
				Ecosystem: "npm",
				Name:      "lodash",
				Version:   "4.17.20",
			})

			if tt.wantErr {
				if err == nil {
					t.Fatal("Query() error = nil, want an error")
				}
				return
			}
			if err != nil {
				t.Fatalf("Query() unexpected error: %v", err)
			}
			if len(result.Vulnerabilities) != tt.wantCount {
				t.Fatalf("Query() count = %d, want %d", len(result.Vulnerabilities), tt.wantCount)
			}
			if tt.wantCount == 0 {
				return
			}

			got := result.Vulnerabilities[0]
			if got.ID != tt.wantID {
				t.Fatalf("Query() ID = %q, want %q", got.ID, tt.wantID)
			}
			if got.Severity != tt.wantSeverity {
				t.Fatalf("Query() severity = %q, want %q", got.Severity, tt.wantSeverity)
			}
			if len(got.FixedIn) != 1 || got.FixedIn[0] != tt.wantFixed {
				t.Fatalf("Query() fixed_in = %v, want [%q]", got.FixedIn, tt.wantFixed)
			}
		})
	}
}

func TestOSVSourcePagination(t *testing.T) {
	t.Parallel()

	requestCount := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestCount++
		if r.Method != http.MethodPost {
			t.Errorf("method = %s, want POST", r.Method)
		}
		if r.URL.Path != "/v1/query" {
			t.Errorf("path = %s, want /v1/query", r.URL.Path)
		}
		if requestCount == 1 {
			_, _ = w.Write([]byte(`{"vulns":[{"id":"ONE"}],"next_page_token":"next"}`))
			return
		}
		_, _ = w.Write([]byte(`{"vulns":[{"id":"TWO"}]}`))
	}))
	defer server.Close()

	source, err := NewOSVSource(server.URL, server.Client())
	if err != nil {
		t.Fatalf("NewOSVSource() error = %v", err)
	}
	result, err := source.Query(context.Background(), Request{
		Ecosystem: "npm",
		Name:      "lodash",
		Version:   "4.17.20",
	})
	if err != nil {
		t.Fatalf("Query() unexpected error: %v", err)
	}
	if requestCount != 2 {
		t.Fatalf("request count = %d, want 2", requestCount)
	}
	if len(result.Vulnerabilities) != 2 {
		t.Fatalf("vulnerability count = %d, want 2", len(result.Vulnerabilities))
	}
}
