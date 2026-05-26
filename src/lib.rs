//! vmod-wasm Edge Security Filter.
//!
//! A production-oriented Proxy-Wasm HTTP filter for Varnish/vmod-wasm:
//! request enrichment, security response headers, access policy, bot pattern
//! blocking, trusted-header geo blocking, bounded shared-data rate limiting,
//! request body limits, metrics, report-only rollout, and optional external
//! authorization callouts.

mod config;

use config::{EnforcementMode, FailureMode, FilterConfig, MissingIdentity};
use proxy_wasm::traits::*;
use proxy_wasm::types::*;
use std::rc::Rc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const MODULE_VERSION: &str = env!("CARGO_PKG_VERSION");
const RATE_LIMIT_CAS_RETRIES: usize = 8;
const REPORT_HEADER: &str = "X-Edge-Security-Report";

#[derive(Clone, Copy)]
struct MetricIds {
    requests_total: u32,
    allowed_total: u32,
    blocked_total: u32,
    access_denied_total: u32,
    rate_limited_total: u32,
    body_denied_total: u32,
    auth_failures_total: u32,
    report_only_total: u32,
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
            access_denied_total: define_counter("edge_access_denied_total"),
            rate_limited_total: define_counter("edge_rate_limited_total"),
            body_denied_total: define_counter("edge_body_denied_total"),
            auth_failures_total: define_counter("edge_auth_failures_total"),
            report_only_total: define_counter("edge_report_only_total"),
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
            headers_passed: false,
            body_check_pending: false,
            allowed_recorded: false,
        }))
    }
}

struct EdgeSecurityFilter {
    context_id: u32,
    config: Rc<FilterConfig>,
    config_error: Option<Rc<String>>,
    metrics: Option<MetricIds>,
    headers_passed: bool,
    body_check_pending: bool,
    allowed_recorded: bool,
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
                self.continue_after_auth();
            }
            Some(status) => {
                increment(self.metrics.map(|m| m.auth_failures_total));
                log(
                    LogLevel::Warn,
                    &format!("edge-security-filter: auth denied status={status}"),
                );
                if self.report_or_block(
                    Decision::Block {
                        status: 401,
                        reason: "auth-denied",
                        body: b"Authentication required",
                    },
                    None,
                    Some("X-Wasm-Auth"),
                    Some("failed"),
                ) {
                    return;
                }
                self.continue_after_auth();
            }
            None if self.config.auth.failure_mode == FailureMode::Open => {
                log(
                    LogLevel::Error,
                    "edge-security-filter: auth response missing status, allowing by policy",
                );
                self.continue_after_auth();
            }
            None => {
                increment(self.metrics.map(|m| m.auth_failures_total));
                if self.report_or_block(
                    Decision::Block {
                        status: 503,
                        reason: "auth-malformed",
                        body: b"Authentication service returned a malformed response",
                    },
                    None,
                    None,
                    None,
                ) {
                    return;
                }
                self.continue_after_auth();
            }
        }
    }
}

impl HttpContext for EdgeSecurityFilter {
    fn on_http_request_headers(&mut self, _num_headers: usize, end_of_stream: bool) -> Action {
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
        self.body_check_pending = self.config.body.enabled && !end_of_stream;

        if self.report_or_block(
            self.access_decision(),
            self.metrics.map(|m| m.access_denied_total),
            None,
            None,
        ) {
            return Action::Pause;
        }

        if self.is_bot()
            && self.report_or_block(
                Decision::Block {
                    status: 403,
                    reason: "bot-detected",
                    body: b"Forbidden",
                },
                None,
                None,
                None,
            )
        {
            return Action::Pause;
        }

        if self.report_or_block(self.geo_decision(), None, None, None) {
            return Action::Pause;
        }

        if self.report_or_block(self.rate_limit_decision(), None, None, None) {
            return Action::Pause;
        }

        self.enrich_request();
        self.headers_passed = true;

        match self.auth_decision() {
            AuthDecision::Allow => {}
            AuthDecision::Pause => return Action::Pause,
            AuthDecision::Block {
                status,
                reason,
                body,
            } => {
                if self.report_or_block(
                    Decision::Block {
                        status,
                        reason,
                        body,
                    },
                    None,
                    None,
                    None,
                ) {
                    return Action::Pause;
                }
            }
        }

        self.mark_allowed_if_ready();
        Action::Continue
    }

    fn on_http_request_body(&mut self, body_size: usize, end_of_stream: bool) -> Action {
        if self.config.body.enabled
            && body_size as u64 > u64::from(self.config.body.max_request_bytes)
        {
            increment(self.metrics.map(|m| m.body_denied_total));
            log(
                LogLevel::Warn,
                &format!("edge-security-filter: request body too large bytes={body_size}"),
            );
            if self.report_or_block(
                Decision::Block {
                    status: 413,
                    reason: "body-too-large",
                    body: b"Payload Too Large",
                },
                None,
                None,
                None,
            ) {
                self.body_check_pending = false;
                return Action::Pause;
            }
        }

        if end_of_stream {
            self.body_check_pending = false;
            if self.headers_passed {
                self.mark_allowed_if_ready();
            }
        }

        Action::Continue
    }

    fn on_http_response_headers(&mut self, _num_headers: usize, _end_of_stream: bool) -> Action {
        let cfg = self.config.headers.clone();
        if !cfg.enabled {
            return Action::Continue;
        }

        if cfg.remove_server_header {
            self.set_http_response_header("Server", None);
        }

        if cfg.set_security_headers {
            self.set_response_header_if_configured(
                "X-Content-Type-Options",
                &cfg.content_type_options,
            );
            self.set_response_header_if_configured("X-Frame-Options", &cfg.frame_options);
            self.set_response_header_if_configured("Referrer-Policy", &cfg.referrer_policy);
            self.set_response_header_if_configured("Permissions-Policy", &cfg.permissions_policy);
            self.set_response_header_if_configured(
                "Strict-Transport-Security",
                &cfg.strict_transport_security,
            );
            self.set_response_header_if_configured(
                "Content-Security-Policy",
                &cfg.content_security_policy,
            );
            self.set_http_response_header("X-Wasm-Edge-Security", Some(MODULE_VERSION));
        }

        for header in &cfg.custom_response_headers {
            self.set_http_response_header(&header.name, Some(&header.value));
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
    fn access_decision(&self) -> Decision {
        let cfg = &self.config.access;
        if !cfg.enabled {
            return Decision::Allow;
        }

        if !cfg.blocked_methods.is_empty() || !cfg.allowed_methods.is_empty() {
            let Some(method) = self.request_method() else {
                return Decision::Block {
                    status: 400,
                    reason: "missing-method",
                    body: b"Bad Request",
                };
            };

            if contains_method(&cfg.blocked_methods, &method) {
                log(
                    LogLevel::Warn,
                    &format!("edge-security-filter: blocked method={method}"),
                );
                return Decision::Block {
                    status: 405,
                    reason: "method-blocked",
                    body: b"Method Not Allowed",
                };
            }

            if !cfg.allowed_methods.is_empty() && !contains_method(&cfg.allowed_methods, &method) {
                log(
                    LogLevel::Warn,
                    &format!("edge-security-filter: method not allowed method={method}"),
                );
                return Decision::Block {
                    status: 405,
                    reason: "method-not-allowed",
                    body: b"Method Not Allowed",
                };
            }
        }

        let path = self.request_path();
        if path_matches_any(&path, &cfg.blocked_path_prefixes) {
            log(
                LogLevel::Warn,
                &format!("edge-security-filter: blocked path={path}"),
            );
            return Decision::Block {
                status: 403,
                reason: "path-blocked",
                body: b"Forbidden",
            };
        }

        if !cfg.allowed_path_prefixes.is_empty()
            && !path_matches_any(&path, &cfg.allowed_path_prefixes)
        {
            log(
                LogLevel::Warn,
                &format!("edge-security-filter: path not allowed path={path}"),
            );
            return Decision::Block {
                status: 403,
                reason: "path-not-allowed",
                body: b"Forbidden",
            };
        }

        if !cfg.blocked_ip_cidrs.is_empty() || !cfg.allowed_ip_cidrs.is_empty() {
            let Some(client_ip) = self
                .get_http_request_header(&cfg.client_ip_header)
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
            else {
                return Decision::Block {
                    status: 403,
                    reason: "missing-client-ip",
                    body: b"Forbidden",
                };
            };

            if parse_ipv4(&client_ip).is_none() {
                return Decision::Block {
                    status: 403,
                    reason: "invalid-client-ip",
                    body: b"Forbidden",
                };
            }

            if cfg
                .blocked_ip_cidrs
                .iter()
                .any(|cidr| ipv4_matches_cidr(&client_ip, cidr))
            {
                log(
                    LogLevel::Warn,
                    &format!(
                        "edge-security-filter: blocked client_ip_hash={:016x}",
                        fnv1a64(&client_ip)
                    ),
                );
                return Decision::Block {
                    status: 403,
                    reason: "client-ip-blocked",
                    body: b"Forbidden",
                };
            }

            if !cfg.allowed_ip_cidrs.is_empty()
                && !cfg
                    .allowed_ip_cidrs
                    .iter()
                    .any(|cidr| ipv4_matches_cidr(&client_ip, cidr))
            {
                log(
                    LogLevel::Warn,
                    &format!(
                        "edge-security-filter: client ip not allowed hash={:016x}",
                        fnv1a64(&client_ip)
                    ),
                );
                return Decision::Block {
                    status: 403,
                    reason: "client-ip-not-allowed",
                    body: b"Forbidden",
                };
            }
        }

        Decision::Allow
    }

    fn is_bot(&self) -> bool {
        if !self.config.bot.enabled || self.config.bot.patterns.is_empty() {
            return false;
        }
        if path_matches_any(&self.request_path(), &self.config.bot.exempt_path_prefixes) {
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
        if !cfg.enabled || path_matches_any(&self.request_path(), &cfg.exempt_path_prefixes) {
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
        let cfg = self.config.auth.clone();
        if !cfg.enabled || path_matches_any(&self.request_path(), &cfg.exempt_path_prefixes) {
            return AuthDecision::Allow;
        }

        let token = self
            .get_http_request_header(&cfg.token_header)
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());

        let auth_required =
            cfg.required || path_matches_any(&self.request_path(), &cfg.required_path_prefixes);

        let Some(token) = token else {
            if auth_required {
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
        let header = self.config.headers.request_id_header.clone();
        self.set_http_request_header(&header, Some(&request_id));
    }

    fn continue_after_auth(&mut self) {
        self.mark_allowed_if_ready();
        self.resume_http_request();
    }

    fn mark_allowed_if_ready(&mut self) {
        if self.body_check_pending || self.allowed_recorded {
            return;
        }
        self.allowed_recorded = true;
        increment(self.metrics.map(|m| m.allowed_total));
    }

    fn report_or_block(
        &mut self,
        decision: Decision,
        category_metric: Option<u32>,
        extra_name: Option<&'static str>,
        extra_value: Option<&'static str>,
    ) -> bool {
        let Decision::Block {
            status,
            reason,
            body,
        } = decision
        else {
            return false;
        };

        increment(category_metric);

        if self.config.mode == EnforcementMode::ReportOnly {
            self.report_only(reason);
            return false;
        }

        self.block(status, reason, extra_name, extra_value, body);
        true
    }

    fn report_only(&mut self, reason: &'static str) {
        increment(self.metrics.map(|m| m.report_only_total));

        let value = match self.get_http_request_header(REPORT_HEADER) {
            Some(existing) if !existing.is_empty() => format!("{existing},{reason}"),
            _ => reason.to_string(),
        };
        self.set_http_request_header(REPORT_HEADER, Some(&value));
        log(
            LogLevel::Warn,
            &format!("edge-security-filter: report-only would block reason={reason}"),
        );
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

    fn request_path(&self) -> String {
        self.get_property(vec!["request", "path"])
            .and_then(property_string)
            .filter(|path| !path.is_empty())
            .unwrap_or_else(|| "/".into())
    }

    fn request_method(&self) -> Option<String> {
        self.get_property(vec!["request", "method"])
            .and_then(property_string)
            .filter(|method| !method.is_empty())
    }

    fn set_response_header_if_configured(&self, name: &str, value: &str) {
        if !value.is_empty() {
            self.set_http_response_header(name, Some(value));
        }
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

fn contains_method(methods: &[String], method: &str) -> bool {
    methods
        .iter()
        .any(|candidate| candidate.eq_ignore_ascii_case(method))
}

fn path_matches_any(path: &str, prefixes: &[String]) -> bool {
    prefixes.iter().any(|prefix| path.starts_with(prefix))
}

fn ipv4_matches_cidr(ip: &str, cidr: &str) -> bool {
    let Some(ip) = parse_ipv4(ip) else {
        return false;
    };
    let Some((network, prefix)) = parse_cidr(cidr) else {
        return false;
    };
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(prefix))
    };
    (ip & mask) == (network & mask)
}

fn property_string(bytes: Vec<u8>) -> Option<String> {
    String::from_utf8(bytes).ok()
}

fn parse_cidr(value: &str) -> Option<(u32, u8)> {
    let (ip, prefix) = match value.split_once('/') {
        Some((ip, prefix)) => (ip, prefix.parse::<u8>().ok()?),
        None => (value, 32),
    };
    if prefix > 32 {
        return None;
    }
    Some((parse_ipv4(ip)?, prefix))
}

fn parse_ipv4(value: &str) -> Option<u32> {
    let mut out = 0u32;
    let mut parts = value.split('.');
    for _ in 0..4 {
        let part = parts.next()?;
        if part.is_empty() || part.len() > 3 || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        out = (out << 8) | u32::from(part.parse::<u8>().ok()?);
    }
    if parts.next().is_some() {
        return None;
    }
    Some(out)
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

    #[test]
    fn cidr_matching_handles_prefixes() {
        assert!(ipv4_matches_cidr("203.0.113.10", "203.0.113.0/24"));
        assert!(ipv4_matches_cidr("203.0.113.10", "0.0.0.0/0"));
        assert!(ipv4_matches_cidr("203.0.113.10", "203.0.113.10"));
        assert!(!ipv4_matches_cidr("203.0.113.10", "203.0.114.0/24"));
    }

    #[test]
    fn path_prefix_matching_is_simple_and_predictable() {
        let prefixes = vec!["/api".to_string(), "/admin/".to_string()];
        assert!(path_matches_any("/api/v1", &prefixes));
        assert!(path_matches_any("/admin/users", &prefixes));
        assert!(!path_matches_any("/assets/app.js", &prefixes));
    }
}
