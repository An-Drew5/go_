# pkgvuln

## What it is

`pkgvuln` is a small Go HTTP service that looks up known vulnerabilities for a package ecosystem, name, and version using OSV.dev. It is being built with AI assistance and will be reviewed by the repository owner before release.

## Status

- [x] Section 0: Project setup
- [x] Section 1: Types and validation
- [x] Section 2: OSV client
- [x] Section 3: Failure handling
- [x] Section 4: Cache
- [x] Section 5: HTTP service
- [x] Section 6: Quality and CI
- [ ] Section 7: Hardening and release (after confirmation)

## Quick start

The service requires Go and Git Bash on Windows.

```bash
go run ./cmd/pkgvuln
```

Once the HTTP server is implemented in Section 5, a lookup can be made with:

```bash
curl "http://localhost:8080/v1/vulns?ecosystem=npm&name=lodash&version=4.17.20"
```

Run tests with:

```bash
go test ./...
```

Linux and macOS users can use the same commands.

## API

The HTTP API uses structured JSON responses.

- `GET /v1/vulns?ecosystem=<e>&name=<n>&version=<v>`
- `GET /healthz`
- `GET /readyz`

Allowed ecosystems: `Go`, `npm`, `PyPI`, `crates.io`, and `Maven`.

Example success:

```json
{"query":{"ecosystem":"npm","name":"lodash","version":"4.17.20"},"vulnerability_count":1,"vulnerabilities":[{"id":"OSV-1","aliases":["CVE-2026-0001"],"summary":"Example","severity":"CVSS_V3","fixed_in":["4.17.21"]}],"source":"osv.dev","cached":false,"queried_at":"2026-12-09T10:00:00Z"}
```

Example error:

```json
{"error":{"code":"INVALID_INPUT","message":"ecosystem, name, and version must be valid"}}
```

| Status | Meaning |
|---:|---|
| 200 | Lookup succeeded, including an empty vulnerability list |
| 400 | Missing or invalid input |
| 405 | Unsupported HTTP method |
| 502 | Upstream rate limit, 5xx, unreachable service, or unexpected response |
| 504 | Upstream timeout or cancellation |
| 500 | Unexpected server error |

## Architecture

Package responsibilities:

```text
HTTP client
    |
    v
internal/server -> internal/cache -> internal/vuln/retry -> internal/vuln/OSV -> OSV.dev
```

Section 2 has added the `internal/vuln.Source` interface and an OSV implementation. OSV responses are mapped to the service's own vulnerability shape, empty `vulns` lists stay successful, and paginated responses are followed until no `next_page_token` remains.

## Configuration

Configuration comes only from environment variables:

| Variable | Default | Meaning |
|---|---:|---|
| `PORT` | `8080` | HTTP listen port |
| `OSV_BASE_URL` | `https://api.osv.dev` | Base URL for OSV API requests |
| `UPSTREAM_TIMEOUT` | `10s` | Timeout for one OSV request |
| `REQUEST_TIMEOUT` | `30s` | Overall deadline for one vulnerability lookup, including retries and pagination |
| `CACHE_TTL` | `5m` | Successful-result cache lifetime |
| `CACHE_MAX_ENTRIES` | `1000` | Maximum cached entries |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn`, or `error` |
| `SHUTDOWN_DELAY` | `5s` | Time to remain unready before graceful shutdown begins |
| `SHUTDOWN_TIMEOUT` | `30s` | Maximum graceful-shutdown wait |

On the first SIGINT or SIGTERM, the service marks itself unready, unregisters the signal handler, and waits for `SHUTDOWN_DELAY` so traffic can drain. A second signal then uses the process default action and forces exit. After the delay, graceful shutdown waits up to `SHUTDOWN_TIMEOUT` for in-flight requests.

## Design decisions

- **Standard library with one concurrency dependency:** The service uses the standard library for HTTP, JSON, logging, and synchronization; `golang.org/x/sync/singleflight` coalesces identical cache misses.
- **Single upstream:** OSV.dev is the only vulnerability data source. `OSV_BASE_URL` allows pointing the client at a compatible endpoint.
- **Bounded lookup and response time:** `REQUEST_TIMEOUT` caps the full lookup, `UPSTREAM_TIMEOUT` caps each OSV HTTP request, and the HTTP write timeout adds a five-second response margin.
- **Structured error responses:** Clients receive stable error codes and safe messages; panic values and stack traces are logged but never sent in responses.
- **Long `Retry-After` values:** If OSV's requested wait exceeds the configured retry maximum, the service returns the rate-limit error immediately with the original retry hint instead of retrying early.
- **Graceful shutdown drain:** The service marks itself unready, waits `SHUTDOWN_DELAY` for traffic to drain, then waits up to `SHUTDOWN_TIMEOUT` for active requests.

## Go concepts used

### Packages and package comments

Every Go package in this project will have a package comment in a source file. The first package comment appears in `cmd/pkgvuln/main.go`.

### Exported identifiers

Exported Go identifiers begin with a capital letter and are documented with a comment that starts with the identifier's name.

### Errors as values and sentinels

Validation failures are ordinary Go values of type `*ValidationError`. They also expose sentinel errors through `Unwrap`, so callers can use `errors.Is` and `errors.As`. See `internal/vuln/errors.go`.

### Struct tags and trimming

JSON struct tags describe the response field names, while `strings.TrimSpace` removes surrounding whitespace before validation. See `internal/vuln/types.go` and `internal/vuln/validate.go`.

### Context and retries

OSV calls pass `context.Context` first so cancellation propagates to HTTP requests. `RetryingSource` retries network timeouts, HTTP 429, and 5xx responses with bounded backoff and an injectable sleep function. See `internal/vuln/retry.go`.

### Cache concurrency

The cache uses `sync.RWMutex` for concurrent-safe reads and writes, and `singleflight` collapses identical concurrent lookups into one upstream call. Entries expire with a TTL and use simple FIFO eviction at the configured entry limit. See `internal/cache/cache.go`.

### HTTP middleware and shutdown

The HTTP package composes routing with request-ID, logging, method, and panic-recovery middleware. `signal.NotifyContext` is used so the server can stop accepting work and wait within a configured shutdown deadline. See `internal/server/server.go` and `cmd/pkgvuln/main.go`.

### Continuous integration

GitHub Actions runs formatting, vet, build, race-enabled coverage tests, and golangci-lint. Dependabot checks Go modules and GitHub Actions weekly.

## Known limitations

- No authentication or persistent database.
- The service does not rate-limit its own callers; it only handles rate limits returned by OSV.
- The in-memory cache is per instance, is not shared across replicas, and is lost on restart.
- OSV.dev is the single upstream; there is no fallback vulnerability source.
- OSV severity is derived from the first confirmed OSV severity entry.
- Container and release hardening are deferred until Section 7.

## Ideas for improvement

Ideas will be added after the implementation is complete.
