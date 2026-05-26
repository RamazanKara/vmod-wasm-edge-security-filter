# vmod-wasm Edge Security Filter

A standalone Proxy-Wasm HTTP security filter for
[vmod-wasm](https://github.com/RamazanKara/vmod-wasm) and compatible
Proxy-Wasm hosts.

It is designed for real edge deployments: configuration is validated, invalid
configuration fails closed, auth callouts have explicit policy, rate-limit
state is bounded by bucket slots, and trusted request metadata is required to
come from VCL or another trusted ingress layer.

## Features

- Request ID enrichment
- Security response headers
- Configurable User-Agent pattern blocking
- Trusted-header country blocking
- Bounded per-client shared-data rate limiting
- Optional external auth service validation
- Proxy-Wasm counters for requests, allows, blocks, rate limits, auth failures,
  and config errors
- Fail-open/fail-closed controls where production operators need them

## Release Artifact

GitHub releases publish:

- `edge_security_filter.wasm`
- `vmod-wasm-edge-security-filter-vX.Y.Z.tar.gz`
- `SHA256SUMS`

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
        {"{"rate_limit":{"enabled":true,"max_requests":100,"window_seconds":60}}"}
    );

    if (req.http.X-Wasm-Action != "0") {
        return (synth(403, "Blocked"));
    }
}

sub vcl_deliver {
    set resp.http.X-Wasm-Edge = wasm.proxy_wasm_on_response("edge");
}
```

See [examples/varnish.vcl](examples/varnish.vcl) for a fuller VCL.

## Configuration

The filter accepts JSON plugin configuration through
`wasm.proxy_wasm_on_request_configured(module, vm_config, plugin_config)`.
Unknown fields are rejected.

```json
{
  "bot": {
    "enabled": true,
    "patterns": ["BadBot", "Scraper"],
    "case_sensitive": false,
    "log_matched_values": false
  },
  "rate_limit": {
    "enabled": true,
    "max_requests": 100,
    "window_seconds": 60,
    "bucket_slots": 4,
    "client_ip_header": "X-Edge-Client-IP",
    "missing_identity": "deny",
    "failure_mode": "closed",
    "key_prefix": "edge"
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
    "failure_mode": "closed"
  },
  "headers": {
    "enabled": true,
    "request_id_header": "X-Request-ID",
    "set_security_headers": true
  }
}
```

## Production Notes

Treat these as deployment requirements, not suggestions:

- Strip and re-set `X-Edge-Client-IP` in VCL from a trusted source before
  enabling rate limiting.
- Strip and re-set `X-Edge-Country-Code` in VCL from a trusted GeoIP source
  before enabling geo blocking.
- Configure `wasm.set_allowed_upstreams()` when `auth.enabled=true`.
- Use `wasm.set_fail_mode("closed")` for security-sensitive deployments.
- Keep `auth.failure_mode="closed"` unless you intentionally prefer availability
  over auth enforcement.
- Keep `rate_limit.bucket_slots` small and explicit. It bounds bucket state per
  observed client identity because Proxy-Wasm shared data does not provide TTL.

## Auth Semantics

When `auth.enabled=true`:

- If `auth.required=false` and the token header is absent, the request continues.
- If `auth.required=true` and the token header is absent, the filter returns 401.
- If the auth service returns HTTP 200, the request continues.
- Any non-200 auth response returns 401.
- Dispatch errors or malformed auth responses follow `auth.failure_mode`.

## Metrics

The filter defines these counters:

- `edge_requests_total`
- `edge_allowed_total`
- `edge_blocked_total`
- `edge_rate_limited_total`
- `edge_auth_failures_total`
- `edge_config_errors_total`

With vmod-wasm, expose them through `wasm.get_metrics_json()`.

## Compatibility

This release targets:

- Proxy-Wasm ABI v0.2.x through the Rust `proxy-wasm` SDK
- vmod-wasm 4.3.5 or newer
- Varnish 9.x when deployed with vmod-wasm

## License

BSD-2-Clause.
