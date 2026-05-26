# Changelog

## [1.1.0] - 2026-05-27

### Added
- Report-only enforcement mode with `X-Edge-Security-Report` request
  annotations and a dedicated report-only metric.
- Access policy controls for methods, path prefixes, trusted client IP CIDRs,
  and explicit allow/deny lists.
- Route-aware exemptions and requirements for bot detection, rate limiting, and
  auth validation.
- Request body size enforcement through the Proxy-Wasm body callback.
- Configurable response security headers, custom response headers, and optional
  removal of the upstream `Server` header.
- Additional counters for access denials, body denials, and report-only events.

### Fixed
- Auth callout success and fail-open paths now resume paused requests and count
  allowed requests after async validation completes.

## [1.0.0] - 2026-05-27

### Added
- Initial standalone release of the vmod-wasm Edge Security Filter.
- Validated JSON configuration with fail-closed invalid config behavior.
- Bounded per-client rate limiting using shared-data bucket slots.
- Optional external auth callouts with explicit required/optional behavior.
- Bot pattern blocking, trusted-header geo blocking, request enrichment,
  security response headers, and Proxy-Wasm metrics.
