# vmod-wasm Edge Security Filter

A standalone Proxy-Wasm HTTP security filter for
[vmod-wasm](https://github.com/RamazanKara/vmod-wasm) and compatible
Proxy-Wasm hosts.

It is designed for real edge deployments: configuration is validated, invalid
configuration fails closed, rollout can happen in report-only mode, auth
callouts have explicit policy, rate-limit state is bounded, and trusted request
metadata must come from VCL or another trusted ingress layer.

## What To Read First

- If you want to deploy it, start with [Minimal Varnish Integration](#minimal-varnish-integration)
  and then copy from [config/production.example.json](config/production.example.json).
- If you want to understand the policy model, read
  [Configuration](#configuration) and [Policy Order](#policy-order).
- If you are evaluating safety, read [Production Notes](#production-notes) and
  [Auth Semantics](#auth-semantics).

## Features

- Enforce or report-only mode
- Request ID enrichment
- Configurable security and custom response headers
- Access policy for methods, path prefixes, and trusted IPv4 CIDRs
- Configurable User-Agent pattern blocking with path exemptions
- Trusted-header country blocking
- Bounded per-client shared-data rate limiting with path exemptions
- Route-aware external auth requirements and exemptions
- Request body size caps for cached request bodies
- Proxy-Wasm counters for requests, allows, blocks, policy denials, report-only
  hits, rate limits, auth failures, body denials, and config errors
- Fail-open/fail-closed controls where production operators need them

## Release Artifact

GitHub releases publish:

- `edge_security_filter.wasm`
- `vmod-wasm-edge-security-filter-vX.Y.Z.tar.gz`
- `SHA256SUMS`

## Demo

[Watch the v1.1.0 smoke demo](docs/demo.mp4).

The demo shows the release checks that matter for this module: Rust tests,
clippy, Wasm release build, and the Varnish/vmod-wasm smoke test.

## Quick Start

Download `edge_security_filter.wasm` from a GitHub release and place it where
Varnish can read it:

```text
/etc/varnish/wasm/edge_security_filter.wasm
```

Then load it from `vcl_init`, pass request policy in `vcl_recv`, and pass
response-header policy in `vcl_deliver`. The request and response calls are
separate vmod-wasm lifecycles, so response header configuration must be supplied
to `proxy_wasm_on_response_configured(...)`.

## Build

```bash
rustup target add wasm32-unknown-unknown
cargo build --release --target wasm32-unknown-unknown
```

Output:

```text
target/wasm32-unknown-unknown/release/vmod_wasm_edge_security_filter.wasm
```

## Test

```bash
cargo test
cargo clippy --all-targets --target wasm32-unknown-unknown -- -D warnings
```

The repository also includes a Varnish/vmod-wasm smoke test in
`tests/vtc/basic.vtc`. Run it from a vmod-wasm build by providing the VMOD and
Wasm paths:

```bash
varnishtest \
  -Dvmod_wasm=/path/to/libvmod_wasm.so \
  -Dedge_filter=target/wasm32-unknown-unknown/release/vmod_wasm_edge_security_filter.wasm \
  tests/vtc/basic.vtc
```

## Minimal Varnish Integration

```vcl
import wasm;
import std;

sub vcl_init {
    wasm.load("edge", "/etc/varnish/wasm/edge_security_filter.wasm");
    wasm.set_epoch_deadline(100);
    wasm.set_memory_limit(8388608);
    wasm.set_fail_mode("closed");
}

sub vcl_recv {
    unset req.http.X-Edge-Client-IP;
    set req.http.X-Edge-Client-IP = client.ip;

    set req.http.X-Wasm-Action = wasm.proxy_wasm_on_request_configured(
        "edge", "",
        {"{"access":{"enabled":true,"allowed_methods":["GET","HEAD","POST"]},"rate_limit":{"enabled":true,"max_requests":100,"window_seconds":60}}"}
    );

    if (req.http.X-Wasm-Action != "0") {
        return (synth(std.integer(req.http.X-Wasm-Action, 403), "Blocked"));
    }
}

sub vcl_deliver {
    set resp.http.X-Wasm-Edge = wasm.proxy_wasm_on_response_configured(
        "edge", "",
        {"{"headers":{"enabled":true}}"}
    );
}
```

See [examples/varnish.vcl](examples/varnish.vcl) for a fuller VCL.

## Configuration

The filter accepts JSON plugin configuration through
`wasm.proxy_wasm_on_request_configured(module, vm_config, plugin_config)`.
For response headers, pass the `headers` section to
`wasm.proxy_wasm_on_response_configured(...)` in `vcl_deliver` as well. Unknown
fields are rejected.

```json
{
  "mode": "enforce",
  "access": {
    "enabled": true,
    "client_ip_header": "X-Edge-Client-IP",
    "allowed_methods": ["GET", "HEAD", "POST"],
    "blocked_methods": [],
    "allowed_path_prefixes": [],
    "blocked_path_prefixes": ["/internal"],
    "allowed_ip_cidrs": [],
    "blocked_ip_cidrs": []
  },
  "bot": {
    "enabled": true,
    "patterns": ["BadBot", "Scraper"],
    "case_sensitive": false,
    "log_matched_values": false,
    "exempt_path_prefixes": ["/health"]
  },
  "rate_limit": {
    "enabled": true,
    "max_requests": 100,
    "window_seconds": 60,
    "bucket_slots": 4,
    "client_ip_header": "X-Edge-Client-IP",
    "missing_identity": "deny",
    "failure_mode": "closed",
    "key_prefix": "edge",
    "exempt_path_prefixes": ["/assets", "/health"]
  },
  "geo": {
    "enabled": false,
    "country_header": "X-Edge-Country-Code",
    "blocked_countries": [],
    "missing_country": "allow"
  },
  "auth": {
    "enabled": false,
    "required": false,
    "service": "",
    "path": "/validate",
    "token_header": "Authorization",
    "timeout_ms": 5000,
    "failure_mode": "closed",
    "required_path_prefixes": ["/account", "/checkout"],
    "exempt_path_prefixes": ["/public", "/health"]
  },
  "body": {
    "enabled": true,
    "max_request_bytes": 1048576
  },
  "headers": {
    "enabled": true,
    "request_id_header": "X-Request-ID",
    "set_security_headers": true,
    "remove_server_header": false,
    "content_type_options": "nosniff",
    "frame_options": "DENY",
    "referrer_policy": "no-referrer",
    "permissions_policy": "geolocation=()",
    "strict_transport_security": "",
    "content_security_policy": "",
    "custom_response_headers": [
      {
        "name": "X-Edge-Security-Filter",
        "value": "vmod-wasm"
      }
    ]
  }
}
```

## Policy Order

Request policy runs in this order:

1. Config validation state
2. Access policy for method, path, and trusted client IP
3. Bot pattern checks
4. Geo blocking
5. Rate limiting
6. Route-aware auth
7. Request enrichment
8. Request body size check when the host delivers a cached body

In `report_only` mode, would-block decisions append their reason to
`X-Edge-Security-Report` and the request continues. Invalid configuration still
fails closed.

## Enforcement Modes

`"mode":"enforce"` blocks policy violations. `"mode":"report_only"` allows the
request to continue and appends the would-block reason to
`X-Edge-Security-Report`, while incrementing `edge_report_only_total`.

## Production Notes

Treat these as deployment requirements, not suggestions:

- Strip and re-set `X-Edge-Client-IP` in VCL from a trusted source before
  enabling rate limiting or IP CIDR policy.
- Strip and re-set `X-Edge-Country-Code` in VCL from a trusted GeoIP source
  before enabling geo blocking.
- Configure `wasm.set_allowed_upstreams()` when `auth.enabled=true` and token
  validation can dispatch to an auth service.
- Use `wasm.set_fail_mode("closed")` for security-sensitive deployments.
- Keep `auth.failure_mode="closed"` unless you intentionally prefer
  availability over auth enforcement.
- Keep `rate_limit.bucket_slots` small and explicit. It bounds bucket state per
  observed client identity because Proxy-Wasm shared data does not provide TTL.
- `body.max_request_bytes` is capped at 1 MiB because vmod-wasm passes cached
  request bodies to `proxy_on_request_body` up to that host limit.

## Auth Semantics

When `auth.enabled=true`:

- If the request path matches `auth.exempt_path_prefixes`, auth is skipped.
- If `auth.required=false` and the token header is absent, the request
  continues unless the path matches `auth.required_path_prefixes`.
- If auth is required and the token header is absent, the filter returns 401.
- If the auth service returns HTTP 200, the paused request resumes.
- Any non-200 auth response returns 401, or reports and resumes in report-only
  mode.
- Dispatch errors or malformed auth responses follow `auth.failure_mode`.

## Metrics

The filter defines these counters:

- `edge_requests_total`
- `edge_allowed_total`
- `edge_blocked_total`
- `edge_access_denied_total`
- `edge_rate_limited_total`
- `edge_body_denied_total`
- `edge_auth_failures_total`
- `edge_report_only_total`
- `edge_config_errors_total`

With vmod-wasm, expose them through `wasm.get_metrics_json()`.

## Compatibility

This release targets:

- Proxy-Wasm ABI v0.2.x through the Rust `proxy-wasm` SDK
- vmod-wasm 4.3.5 or newer
- Varnish 9.x when deployed with vmod-wasm

## License

BSD-2-Clause.
