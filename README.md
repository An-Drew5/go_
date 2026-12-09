# pkgvuln

## What it is

`pkgvuln` is a small Go HTTP service that looks up known vulnerabilities for a package ecosystem, name, and version using OSV.dev. It is being built with AI assistance and will be reviewed by the repository owner before release.

## Status

- [x] Section 0: Project setup
- [x] Section 1: Types and validation
- [x] Section 2: OSV client
- [x] Section 3: Failure handling
- [x] Section 4: Cache
- [ ] Section 5: HTTP service
- [ ] Section 6: Quality and CI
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

The HTTP API will be implemented in Section 5.

- `GET /v1/vulns?ecosystem=<e>&name=<n>&version=<v>`
- `GET /healthz`
- `GET /readyz`

Allowed ecosystems: `Go`, `npm`, `PyPI`, `crates.io`, and `Maven`.

Status mapping will be finalized in Section 5.

## Architecture

The initial project layout is ready. Package responsibilities will be documented as sections are completed.

```text
HTTP client
    |
    v
internal/server -> internal/vuln -> OSV.dev
                    |
                    v
                internal/cache
```

Section 2 has added the `internal/vuln.Source` interface and an OSV implementation. OSV responses are mapped to the service's own vulnerability shape, empty `vulns` lists stay successful, and paginated responses are followed until no `next_page_token` remains.

## Configuration

Configuration will come from environment variables in Section 5:

| Variable | Default | Meaning |
|---|---:|---|
| `PORT` | `8080` | HTTP listen port |
| `OSV_BASE_URL` | OSV API URL | Base URL for OSV API requests |
| `UPSTREAM_TIMEOUT` | TBD | Timeout for one OSV request |
| `CACHE_TTL` | TBD | Successful-result cache lifetime |
| `CACHE_MAX_ENTRIES` | TBD | Maximum cached entries |
| `LOG_LEVEL` | TBD | Logging level |
| `SHUTDOWN_TIMEOUT` | TBD | Maximum graceful-shutdown wait |

## Design decisions

- **Standard library first:** The project will use the Go standard library unless OSV pagination or concurrency needs make `golang.org/x/sync/singleflight` necessary.
- **Simple setup in Section 0:** The HTTP service is intentionally absent until Section 5, while the module and executable entry point are established.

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

## Known limitations

The HTTP service, validation, OSV integration, cache, and release tooling are not complete yet.

## Ideas for improvement

Ideas will be added after the implementation is complete.
