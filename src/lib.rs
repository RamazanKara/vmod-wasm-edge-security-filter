//! vmod-wasm Edge Security Filter.
//!
//! A production-oriented Proxy-Wasm HTTP filter for Varnish/vmod-wasm:
//! request enrichment, security response headers, bot pattern blocking,
//! trusted-header geo blocking, bounded shared-data rate limiting, metrics,
//! and optional external authorization callouts.

mod config;

use config::{FailureMode, FilterConfig, MissingIdentity};
use proxy_wasm::traits::*;
use proxy_wasm::types::*;
use std::rc::Rc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const MODULE_VERSION: &str = env!("CARGO_PKG_VERSION");
const RATE_LIMIT_CAS_RETRIES: usize = 8;

#[derive(Clone, Copy)]
struct MetricIds {
    requests_total: u32,
    allowed_total: u32,
    blocked_total: u32,
    rate_limited_total: u32,
    auth_failures_total: u32,
    config_errors_total: u32,
}

proxy_wasm::main! {{
    proxy_wasm::set_log_level(LogLevel::Info);
    proxy_wasm::set_root_context(|_| -> Box<dyn RootContext> {
        Box::new(EdgeSecurityRoot {
            config: Rc::new(FilterConfig::default()),
            config_error: None,
            metrics: None,
        })
    });
}}

struct EdgeSecurityRoot {
    config: Rc<FilterConfig>,
    config_error: Option<Rc<String>>,
    metrics: Option<MetricIds>,
}

impl Context for EdgeSecurityRoot {}

impl RootContext for EdgeSecurityRoot {
    fn on_vm_start(&mut self, _vm_configuration_size: usize) -> bool {
        log(
            LogLevel::Info,
            &format!(
                "vmod-wasm-edge-security-filter v{} starting",
                MODULE_VERSION
            ),
        );

        self.metrics = Some(MetricIds {
            requests_total: define_counter("edge_requests_total"),
            allowed_total: define_counter("edge_allowed_total"),
            blocked_total: define_counter("edge_blocked_total"),
            rate_limited_total: define_counter("edge_rate_limited_total"),
            auth_failures_total: define_counter("edge_auth_failures_total"),
            config_errors_total: define_counter("edge_config_errors_total"),
        });

        true
    }

    fn on_configure(&mut self, _plugin_configuration_size: usize) -> bool {
        match self.get_plugin_configuration() {
            Some(bytes) => match FilterConfig::from_json(&bytes) {
                Ok(config) => {
                    self.config = Rc::new(config);
                    self.config_error = None;
                    log(LogLevel::Info, "edge-security-filter: config loaded");
                    true
                }
                Err(err) => {
                    log(
                        LogLevel::Critical,
                        &format!("edge-security-filter: invalid config: {err}"),
                    );
                    self.config = Rc::new(FilterConfig::default());
                    self.config_error = Some(Rc::new(err));
                    false
                }
            },
            None => {
                self.config = Rc::new(FilterConfig::default());
                self.config_error = None;
                log(LogLevel::Info, "edge-security-filter: using default config");
                true
            }
        }
    }

    fn get_type(&self) -> Option<ContextType> {
        Some(ContextType::HttpContext)
    }

    fn create_http_context(&self, context_id: u32) -> Option<Box<dyn HttpContext>> {
        Some(Box::new(EdgeSecurityFilter {
            context_id,
            config: Rc::clone(&self.config),
            config_error: self.config_error.as_ref().map(Rc::clone),
            metrics: self.metrics,
        }))
    }
}

struct EdgeSecurityFilter {
    context_id: u32,
    config: Rc<FilterConfig>,
    config_error: Option<Rc<String>>,
    metrics: Option<MetricIds>,
}

impl Context for EdgeSecurityFilter {
    fn on_http_call_response(
        &mut self,
        _token_id: u32,
        _num_headers: usize,
        body_size: usize,
        _num_trailers: usize,
    ) {
        match self.get_http_call_response_header(":status") {
            Some(status) if status == "200" => {
                log(
                    LogLevel::Info,
                    &format!("edge-security-filter: auth OK body_size={body_size}"),
                );
            }
            Some(status) => {
                increment(self.metrics.map(|m| m.auth_failures_total));
                self.block(
                    401,
                    "auth-denied",
                    Some("X-Wasm-Auth"),
                    Some("failed"),
                    b"Authentication required",
                );
                log(
                    LogLevel::Warn,
                    &format!("edge-security-filter: auth denied status={status}"),
                );
            }
            None if self.config.auth.failure_mode == FailureMode::Open => {
                log(
                    LogLevel::Error,
                    "edge-security-filter: auth response missing status, allowing by policy",
                );
            }
            None => {
                increment(self.metrics.map(|m| m.auth_failures_total));
                self.block(
                    503,
                    "auth-malformed",
                    None,
                    None,
                    b"Authentication service returned a malformed response",
                );
            }
        }
    }
}

impl HttpContext for EdgeSecurityFilter {
    fn on_http_request_headers(&mut self, _num_headers: usize, _end_of_stream: bool) -> Action {
        if let Some(err) = self.config_error.as_ref() {
            increment(self.metrics.map(|m| m.config_errors_total));
            log(
                LogLevel::Critical,
                &format!("edge-security-filter: blocking due to invalid config: {err}"),
            );
            self.block(
                503,
                "invalid-config",
                None,
                None,
                b"Invalid edge filter config",
            );
            return Action::Pause;
        }

        increment(self.metrics.map(|m| m.requests_total));

        if self.is_bot() {
            self.block(403, "bot-detected", None, None, b"Forbidden");
            return Action::Pause;
        }

        match self.geo_decision() {
            Decision::Allow => {}
            Decision::Block {
                status,
                reason,
                body,
            } => {
                self.block(status, reason, None, None, body);
                return Action::Pause;
            }
        }

        match self.rate_limit_decision() {
            Decision::Allow => {}
            Decision::Block {
                status,
                reason,
                body,
            } => {
                self.block(status, reason, None, None, body);
                return Action::Pause;
            }
        }

        match self.auth_decision() {
            AuthDecision::Allow => {}
            AuthDecision::Pause => return Action::Pause,
            AuthDecision::Block {
                status,
                reason,
                body,
            } => {
                self.block(status, reason, None, None, body);
                return Action::Pause;
            }
        }

        self.enrich_request();
        increment(self.metrics.map(|m| m.allowed_total));
        Action::Continue
    }

    fn on_http_response_headers(&mut self, _num_headers: usize, _end_of_stream: bool) -> Action {
        if self.config.headers.enabled && self.config.headers.set_security_headers {
            self.set_http_response_header("X-Content-Type-Options", Some("nosniff"));
            self.set_http_response_header("X-Frame-Options", Some("DENY"));
            self.set_http_response_header("Referrer-Policy", Some("no-referrer"));
            self.set_http_response_header("X-Wasm-Edge-Security", Some(MODULE_VERSION));
        }
        Action::Continue
    }
}

enum Decision {
    Allow,
    Block {
        status: u32,
        reason: &'static str,
        body: &'static [u8],
    },
}

enum AuthDecision {
    Allow,
    Pause,
    Block {
        status: u32,
        reason: &'static str,
        body: &'static [u8],
    },
}

impl EdgeSecurityFilter {
    fn is_bot(&self) -> bool {
        if !self.config.bot.enabled || self.config.bot.patterns.is_empty() {
            return false;
        }

        let Some(ua) = self.get_http_request_header("User-Agent") else {
            return false;
        };

        let haystack = if self.config.bot.case_sensitive {
            ua.clone()
        } else {
            ua.to_ascii_lowercase()
        };

        for pattern in &self.config.bot.patterns {
            let needle = if self.config.bot.case_sensitive {
                pattern.clone()
            } else {
                pattern.to_ascii_lowercase()
            };
            if haystack.contains(&needle) {
                if self.config.bot.log_matched_values {
                    log(
                        LogLevel::Warn,
                        &format!("edge-security-filter: blocked bot pattern={pattern} ua={ua}"),
                    );
                } else {
                    log(
                        LogLevel::Warn,
                        &format!("edge-security-filter: blocked bot pattern={pattern}"),
                    );
                }
                return true;
            }
        }

        false
    }

    fn geo_decision(&self) -> Decision {
        if !self.config.geo.enabled {
            return Decision::Allow;
        }

        let country = self
            .get_http_request_header(&self.config.geo.country_header)
            .map(|v| v.to_ascii_uppercase());

        let Some(country) = country else {
            return match self.config.geo.missing_country {
                MissingIdentity::Allow => Decision::Allow,
                MissingIdentity::Deny => Decision::Block {
                    status: 403,
                    reason: "missing-country",
                    body: b"Forbidden",
                },
            };
        };

        if self
            .config
            .geo
            .blocked_countries
            .iter()
            .any(|c| c.eq_ignore_ascii_case(&country))
        {
            log(
                LogLevel::Warn,
                &format!("edge-security-filter: blocked country={country}"),
            );
            return Decision::Block {
                status: 403,
                reason: "geo-blocked",
                body: b"Forbidden",
            };
        }

        Decision::Allow
    }

    fn rate_limit_decision(&self) -> Decision {
        let cfg = &self.config.rate_limit;
        if !cfg.enabled {
            return Decision::Allow;
        }

        let Some(client) = self
            .get_http_request_header(&cfg.client_ip_header)
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty() && v.len() <= 128)
        else {
            return match cfg.missing_identity {
                MissingIdentity::Allow => Decision::Allow,
                MissingIdentity::Deny => Decision::Block {
                    status: 403,
                    reason: "missing-client-identity",
                    body: b"Forbidden",
                },
            };
        };

        match increment_rate_counter(&client, cfg) {
            RateOutcome::Allowed => Decision::Allow,
            RateOutcome::Limited => {
                increment(self.metrics.map(|m| m.rate_limited_total));
                log(
                    LogLevel::Warn,
                    &format!(
                        "edge-security-filter: rate limited client_hash={:016x}",
                        fnv1a64(&client)
                    ),
                );
                Decision::Block {
                    status: 429,
                    reason: "rate-limited",
                    body: b"Too Many Requests",
                }
            }
            RateOutcome::Error if cfg.failure_mode == FailureMode::Open => Decision::Allow,
            RateOutcome::Error => Decision::Block {
                status: 503,
                reason: "rate-limit-store-error",
                body: b"Rate limit unavailable",
            },
        }
    }

    fn auth_decision(&mut self) -> AuthDecision {
        let cfg = &self.config.auth;
        if !cfg.enabled {
            return AuthDecision::Allow;
        }

        let token = self
            .get_http_request_header(&cfg.token_header)
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());

        let Some(token) = token else {
            if cfg.required {
                increment(self.metrics.map(|m| m.auth_failures_total));
                return AuthDecision::Block {
                    status: 401,
                    reason: "missing-auth",
                    body: b"Authentication required",
                };
            }
            return AuthDecision::Allow;
        };

        let headers = vec![
            (":method", "POST"),
            (":path", cfg.path.as_str()),
            (":authority", cfg.service.as_str()),
            (cfg.token_header.as_str(), token.as_str()),
            ("Content-Type", "application/json"),
        ];

        match self.dispatch_http_call(
            &cfg.service,
            headers,
            None,
            Vec::new(),
            Duration::from_millis(cfg.timeout_ms),
        ) {
            Ok(_) => AuthDecision::Pause,
            Err(err) => {
                increment(self.metrics.map(|m| m.auth_failures_total));
                log(
                    LogLevel::Error,
                    &format!("edge-security-filter: auth callout dispatch failed: {err:?}"),
                );
                if cfg.failure_mode == FailureMode::Open {
                    AuthDecision::Allow
                } else {
                    AuthDecision::Block {
                        status: 503,
                        reason: "auth-unavailable",
                        body: b"Authentication service unavailable",
                    }
                }
            }
        }
    }

    fn enrich_request(&mut self) {
        if !self.config.headers.enabled {
            return;
        }

        let now = now_nanos();
        let request_id = format!("{:x}-{:x}", now, self.context_id);
        self.set_http_request_header(&self.config.headers.request_id_header, Some(&request_id));
    }

    fn block(
        &mut self,
        status: u32,
        reason: &'static str,
        extra_name: Option<&'static str>,
        extra_value: Option<&'static str>,
        body: &'static [u8],
    ) {
        increment(self.metrics.map(|m| m.blocked_total));

        let mut headers = vec![("X-Wasm-Block-Reason", reason)];
        if let (Some(name), Some(value)) = (extra_name, extra_value) {
            headers.push((name, value));
        }

        self.send_http_response(status, headers, Some(body));
    }
}

enum RateOutcome {
    Allowed,
    Limited,
    Error,
}

fn increment_rate_counter(client_identity: &str, cfg: &config::RateLimitConfig) -> RateOutcome {
    let now_secs = now_secs();
    let bucket = now_secs / u64::from(cfg.window_seconds);
    let slot = bucket % u64::from(cfg.bucket_slots);
    let client_hash = fnv1a64(client_identity);
    let key = format!("rl:{}:{client_hash:016x}:{slot}", cfg.key_prefix);

    for _ in 0..RATE_LIMIT_CAS_RETRIES {
        let (stored_bucket, current_count, cas) = match proxy_wasm::hostcalls::get_shared_data(&key)
        {
            Ok((Some(bytes), cas)) => {
                let (stored_bucket, count) = parse_rate_value(&bytes).unwrap_or((bucket, 0));
                (stored_bucket, count, cas)
            }
            Ok((None, cas)) => (bucket, 0, cas),
            Err(Status::NotFound) => (bucket, 0, None),
            Err(_) => return RateOutcome::Error,
        };

        let count = if stored_bucket == bucket {
            current_count
        } else {
            0
        };
        let next_count = count.saturating_add(1);
        let value = encode_rate_value(bucket, next_count);

        match proxy_wasm::hostcalls::set_shared_data(&key, Some(&value), cas) {
            Ok(()) if next_count > cfg.max_requests => return RateOutcome::Limited,
            Ok(()) => return RateOutcome::Allowed,
            Err(Status::CasMismatch) => continue,
            Err(_) => return RateOutcome::Error,
        }
    }

    RateOutcome::Error
}

fn encode_rate_value(bucket: u64, count: u32) -> [u8; 12] {
    let mut out = [0u8; 12];
    out[..8].copy_from_slice(&bucket.to_le_bytes());
    out[8..12].copy_from_slice(&count.to_le_bytes());
    out
}

fn parse_rate_value(bytes: &[u8]) -> Option<(u64, u32)> {
    if bytes.len() != 12 {
        return None;
    }
    let mut bucket = [0u8; 8];
    let mut count = [0u8; 4];
    bucket.copy_from_slice(&bytes[..8]);
    count.copy_from_slice(&bytes[8..12]);
    Some((u64::from_le_bytes(bucket), u32::from_le_bytes(count)))
}

fn define_counter(name: &str) -> u32 {
    proxy_wasm::hostcalls::define_metric(MetricType::Counter, name).unwrap_or(0)
}

fn increment(metric: Option<u32>) {
    if let Some(metric) = metric {
        let _ = proxy_wasm::hostcalls::increment_metric(metric, 1);
    }
}

fn log(level: LogLevel, message: &str) {
    let _ = proxy_wasm::hostcalls::log(level, message);
}

fn now_secs() -> u64 {
    proxy_wasm::hostcalls::get_current_time()
        .unwrap_or(SystemTime::UNIX_EPOCH)
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn now_nanos() -> u128 {
    proxy_wasm::hostcalls::get_current_time()
        .unwrap_or(SystemTime::UNIX_EPOCH)
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
}

fn fnv1a64(value: &str) -> u64 {
    let mut hash = 0xcbf29ce484222325u64;
    for byte in value.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rate_value_round_trips() {
        let encoded = encode_rate_value(42, 7);
        assert_eq!(parse_rate_value(&encoded), Some((42, 7)));
    }

    #[test]
    fn malformed_rate_value_is_ignored() {
        assert_eq!(parse_rate_value(&[1, 2, 3]), None);
    }

    #[test]
    fn fnv_hash_is_stable() {
        assert_eq!(fnv1a64("203.0.113.10"), 0xc10f34108fade846);
    }
}
