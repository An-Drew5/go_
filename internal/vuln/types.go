package vuln

import "time"

// Request identifies the package version to query.
type Request struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version"`
}

// Vulnerability is the service's OSV-independent vulnerability shape.
type Vulnerability struct {
	ID       string   `json:"id"`
	Aliases  []string `json:"aliases"`
	Summary  string   `json:"summary"`
	Severity string   `json:"severity"`
	FixedIn  []string `json:"fixed_in"`
}

// Response is returned for successful vulnerability lookups.
type Response struct {
	Query              Request         `json:"query"`
	VulnerabilityCount int             `json:"vulnerability_count"`
	Vulnerabilities    []Vulnerability `json:"vulnerabilities"`
	Source             string          `json:"source"`
	Cached             bool            `json:"cached"`
	QueriedAt          time.Time       `json:"queried_at"`
}

// Result is the successful data returned by an OSV Source.
type Result struct {
	Vulnerabilities []Vulnerability
	Cached          bool
}
