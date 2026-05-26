use serde::Deserialize;

const MAX_LIST_ITEMS: usize = 128;
const MAX_PATTERN_LEN: usize = 128;
const MAX_HEADER_NAME_LEN: usize = 128;
const MAX_RESPONSE_HEADER_VALUE_LEN: usize = 2048;
const MAX_AUTHORITY_LEN: usize = 256;
const MAX_KEY_PREFIX_LEN: usize = 32;
const MAX_BODY_BYTES: u32 = 1_048_576;

#[derive(Deserialize, Clone, Copy, Debug, Default, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum EnforcementMode {
    #[default]
    Enforce,
    ReportOnly,
}

#[derive(Deserialize, Clone, Copy, Debug, Default, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum FailureMode {
    Open,
    #[default]
    Closed,
}

#[derive(Deserialize, Clone, Copy, Debug, Default, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum MissingIdentity {
    Allow,
    #[default]
    Deny,
}

#[derive(Deserialize, Clone, Debug, Default)]
#[serde(default, deny_unknown_fields)]
pub struct BotConfig {
    pub enabled: bool,
    pub patterns: Vec<String>,
    pub case_sensitive: bool,
    pub log_matched_values: bool,
    pub exempt_path_prefixes: Vec<String>,
}

#[derive(Deserialize, Clone, Debug)]
#[serde(default, deny_unknown_fields)]
pub struct AccessConfig {
    pub enabled: bool,
    pub client_ip_header: String,
    pub allowed_methods: Vec<String>,
    pub blocked_methods: Vec<String>,
    pub allowed_path_prefixes: Vec<String>,
    pub blocked_path_prefixes: Vec<String>,
    pub allowed_ip_cidrs: Vec<String>,
    pub blocked_ip_cidrs: Vec<String>,
}

impl Default for AccessConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            client_ip_header: "X-Edge-Client-IP".into(),
            allowed_methods: Vec::new(),
            blocked_methods: Vec::new(),
            allowed_path_prefixes: Vec::new(),
            blocked_path_prefixes: Vec::new(),
            allowed_ip_cidrs: Vec::new(),
            blocked_ip_cidrs: Vec::new(),
        }
    }
}

#[derive(Deserialize, Clone, Debug)]
#[serde(default, deny_unknown_fields)]
pub struct RateLimitConfig {
    pub enabled: bool,
    pub max_requests: u32,
    pub window_seconds: u32,
    pub bucket_slots: u32,
    pub client_ip_header: String,
    pub missing_identity: MissingIdentity,
    pub failure_mode: FailureMode,
    pub key_prefix: String,
    pub exempt_path_prefixes: Vec<String>,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_requests: 100,
            window_seconds: 60,
            bucket_slots: 4,
            client_ip_header: "X-Edge-Client-IP".into(),
            missing_identity: MissingIdentity::Deny,
            failure_mode: FailureMode::Closed,
            key_prefix: "edge".into(),
            exempt_path_prefixes: Vec::new(),
        }
    }
}

#[derive(Deserialize, Clone, Debug)]
#[serde(default, deny_unknown_fields)]
pub struct GeoConfig {
    pub enabled: bool,
    pub country_header: String,
    pub blocked_countries: Vec<String>,
    pub missing_country: MissingIdentity,
}

impl Default for GeoConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            country_header: "X-Edge-Country-Code".into(),
            blocked_countries: Vec::new(),
            missing_country: MissingIdentity::Allow,
        }
    }
}

#[derive(Deserialize, Clone, Debug)]
#[serde(default, deny_unknown_fields)]
pub struct AuthConfig {
    pub enabled: bool,
    pub required: bool,
    pub service: String,
    pub path: String,
    pub token_header: String,
    pub timeout_ms: u64,
    pub failure_mode: FailureMode,
    pub required_path_prefixes: Vec<String>,
    pub exempt_path_prefixes: Vec<String>,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            required: false,
            service: String::new(),
            path: "/validate".into(),
            token_header: "Authorization".into(),
            timeout_ms: 5000,
            failure_mode: FailureMode::Closed,
            required_path_prefixes: Vec::new(),
            exempt_path_prefixes: Vec::new(),
        }
    }
}

#[derive(Deserialize, Clone, Debug)]
#[serde(default, deny_unknown_fields)]
pub struct BodyConfig {
    pub enabled: bool,
    pub max_request_bytes: u32,
}

impl Default for BodyConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_request_bytes: 1_048_576,
        }
    }
}

#[derive(Deserialize, Clone, Debug, Default)]
#[serde(default, deny_unknown_fields)]
pub struct HeaderPair {
    pub name: String,
    pub value: String,
}

#[derive(Deserialize, Clone, Debug)]
#[serde(default, deny_unknown_fields)]
pub struct HeaderConfig {
    pub enabled: bool,
    pub request_id_header: String,
    pub set_security_headers: bool,
    pub remove_server_header: bool,
    pub content_type_options: String,
    pub frame_options: String,
    pub referrer_policy: String,
    pub permissions_policy: String,
    pub strict_transport_security: String,
    pub content_security_policy: String,
    pub custom_response_headers: Vec<HeaderPair>,
}

impl Default for HeaderConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            request_id_header: "X-Request-ID".into(),
            set_security_headers: true,
            remove_server_header: false,
            content_type_options: "nosniff".into(),
            frame_options: "DENY".into(),
            referrer_policy: "no-referrer".into(),
            permissions_policy: String::new(),
            strict_transport_security: String::new(),
            content_security_policy: String::new(),
            custom_response_headers: Vec::new(),
        }
    }
}

#[derive(Deserialize, Clone, Debug, Default)]
#[serde(default, deny_unknown_fields)]
pub struct FilterConfig {
    pub mode: EnforcementMode,
    pub access: AccessConfig,
    pub bot: BotConfig,
    pub rate_limit: RateLimitConfig,
    pub geo: GeoConfig,
    pub auth: AuthConfig,
    pub body: BodyConfig,
    pub headers: HeaderConfig,
}

impl FilterConfig {
    pub fn from_json(data: &[u8]) -> Result<Self, String> {
        if data.is_empty() {
            let config = Self::default();
            config.validate()?;
            return Ok(config);
        }

        let config: Self =
            serde_json_wasm::from_slice(data).map_err(|_| "invalid JSON config".to_string())?;
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> Result<(), String> {
        validate_header_name(&self.access.client_ip_header, "access.client_ip_header")?;
        validate_header_name(
            &self.rate_limit.client_ip_header,
            "rate_limit.client_ip_header",
        )?;
        validate_header_name(&self.geo.country_header, "geo.country_header")?;
        validate_header_name(&self.auth.token_header, "auth.token_header")?;
        validate_header_name(&self.headers.request_id_header, "headers.request_id_header")?;

        validate_list("bot.patterns", &self.bot.patterns, MAX_PATTERN_LEN)?;
        validate_path_prefixes("bot.exempt_path_prefixes", &self.bot.exempt_path_prefixes)?;

        validate_methods("access.allowed_methods", &self.access.allowed_methods)?;
        validate_methods("access.blocked_methods", &self.access.blocked_methods)?;
        validate_path_prefixes(
            "access.allowed_path_prefixes",
            &self.access.allowed_path_prefixes,
        )?;
        validate_path_prefixes(
            "access.blocked_path_prefixes",
            &self.access.blocked_path_prefixes,
        )?;
        validate_cidrs("access.allowed_ip_cidrs", &self.access.allowed_ip_cidrs)?;
        validate_cidrs("access.blocked_ip_cidrs", &self.access.blocked_ip_cidrs)?;

        validate_path_prefixes(
            "rate_limit.exempt_path_prefixes",
            &self.rate_limit.exempt_path_prefixes,
        )?;

        validate_list("geo.blocked_countries", &self.geo.blocked_countries, 8)?;
        for country in &self.geo.blocked_countries {
            if country.len() < 2
                || country.len() > 3
                || !country.bytes().all(|b| b.is_ascii_alphabetic())
            {
                return Err("geo.blocked_countries must contain 2-3 letter country codes".into());
            }
        }

        validate_path_prefixes(
            "auth.required_path_prefixes",
            &self.auth.required_path_prefixes,
        )?;
        validate_path_prefixes("auth.exempt_path_prefixes", &self.auth.exempt_path_prefixes)?;

        if self.rate_limit.enabled {
            if self.rate_limit.max_requests == 0 {
                return Err("rate_limit.max_requests must be > 0".into());
            }
            if self.rate_limit.window_seconds == 0 || self.rate_limit.window_seconds > 86_400 {
                return Err("rate_limit.window_seconds must be between 1 and 86400".into());
            }
            if self.rate_limit.bucket_slots == 0 || self.rate_limit.bucket_slots > 32 {
                return Err("rate_limit.bucket_slots must be between 1 and 32".into());
            }
            if self.rate_limit.key_prefix.is_empty()
                || self.rate_limit.key_prefix.len() > MAX_KEY_PREFIX_LEN
                || !self
                    .rate_limit
                    .key_prefix
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            {
                return Err("rate_limit.key_prefix must be 1-32 chars [A-Za-z0-9_-]".into());
            }
        }

        if self.auth.enabled {
            validate_authority(&self.auth.service, "auth.service")?;
            if !self.auth.path.starts_with('/') || has_ctl_or_space(&self.auth.path) {
                return Err(
                    "auth.path must start with / and must not contain spaces/control bytes".into(),
                );
            }
            if self.auth.timeout_ms == 0 || self.auth.timeout_ms > 30_000 {
                return Err("auth.timeout_ms must be between 1 and 30000".into());
            }
        }

        if self.body.enabled
            && (self.body.max_request_bytes == 0 || self.body.max_request_bytes > MAX_BODY_BYTES)
        {
            return Err("body.max_request_bytes must be between 1 and 1048576".into());
        }

        validate_header_value(
            "headers.content_type_options",
            &self.headers.content_type_options,
        )?;
        validate_header_value("headers.frame_options", &self.headers.frame_options)?;
        validate_header_value("headers.referrer_policy", &self.headers.referrer_policy)?;
        validate_header_value(
            "headers.permissions_policy",
            &self.headers.permissions_policy,
        )?;
        validate_header_value(
            "headers.strict_transport_security",
            &self.headers.strict_transport_security,
        )?;
        validate_header_value(
            "headers.content_security_policy",
            &self.headers.content_security_policy,
        )?;
        if self.headers.custom_response_headers.len() > MAX_LIST_ITEMS {
            return Err("headers.custom_response_headers has too many entries".into());
        }
        for header in &self.headers.custom_response_headers {
            validate_header_name(&header.name, "headers.custom_response_headers.name")?;
            validate_header_value("headers.custom_response_headers.value", &header.value)?;
        }

        Ok(())
    }
}

fn validate_list(name: &str, items: &[String], max_item_len: usize) -> Result<(), String> {
    if items.len() > MAX_LIST_ITEMS {
        return Err(format!("{name} has too many entries"));
    }
    for item in items {
        if item.is_empty() || item.len() > max_item_len || has_ctl(item) {
            return Err(format!("{name} contains an invalid value"));
        }
    }
    Ok(())
}

fn validate_methods(name: &str, items: &[String]) -> Result<(), String> {
    validate_list(name, items, 32)?;
    for method in items {
        if !method.bytes().all(is_token_byte) {
            return Err(format!("{name} must contain HTTP method tokens"));
        }
    }
    Ok(())
}

fn validate_path_prefixes(name: &str, items: &[String]) -> Result<(), String> {
    validate_list(name, items, 256)?;
    for prefix in items {
        if !prefix.starts_with('/') || has_ctl_or_space(prefix) {
            return Err(format!(
                "{name} entries must start with / and contain no spaces"
            ));
        }
    }
    Ok(())
}

fn validate_cidrs(name: &str, items: &[String]) -> Result<(), String> {
    validate_list(name, items, 64)?;
    for item in items {
        if parse_cidr(item).is_none() {
            return Err(format!("{name} must contain IPv4 CIDRs or IPv4 addresses"));
        }
    }
    Ok(())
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

fn validate_header_name(value: &str, name: &str) -> Result<(), String> {
    if value.is_empty() || value.len() > MAX_HEADER_NAME_LEN {
        return Err(format!("{name} must be 1-{MAX_HEADER_NAME_LEN} chars"));
    }
    if !value.bytes().all(is_token_byte) {
        return Err(format!("{name} must be an HTTP token"));
    }
    Ok(())
}

fn validate_header_value(name: &str, value: &str) -> Result<(), String> {
    if value.len() > MAX_RESPONSE_HEADER_VALUE_LEN || has_ctl(value) {
        return Err(format!(
            "{name} must be 0-{MAX_RESPONSE_HEADER_VALUE_LEN} chars without control bytes"
        ));
    }
    Ok(())
}

fn validate_authority(value: &str, name: &str) -> Result<(), String> {
    if value.is_empty() || value.len() > MAX_AUTHORITY_LEN || has_ctl_or_space(value) {
        return Err(format!(
            "{name} must be host:port without spaces/control bytes"
        ));
    }
    if value.contains('/') || value.contains('@') || !value.contains(':') {
        return Err(format!("{name} must be host:port"));
    }
    Ok(())
}

fn has_ctl(value: &str) -> bool {
    value.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn has_ctl_or_space(value: &str) -> bool {
    value.bytes().any(|b| b <= 0x20 || b == 0x7f)
}

fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_is_valid() {
        FilterConfig::default().validate().unwrap();
    }

    #[test]
    fn parses_production_config() {
        let json = br#"{
          "mode":"report_only",
          "access":{
            "enabled":true,
            "allowed_methods":["GET","HEAD","POST"],
            "blocked_path_prefixes":["/admin/private"],
            "allowed_ip_cidrs":["10.0.0.0/8"],
            "blocked_ip_cidrs":["10.0.0.13/32"]
          },
          "bot":{
            "enabled":true,
            "patterns":["BadBot"],
            "case_sensitive":false,
            "exempt_path_prefixes":["/health"]
          },
          "rate_limit":{
            "enabled":true,
            "max_requests":10,
            "window_seconds":60,
            "bucket_slots":4,
            "exempt_path_prefixes":["/assets"]
          },
          "geo":{"enabled":true,"blocked_countries":["CN","RU"]},
          "auth":{
            "enabled":true,
            "required":false,
            "service":"auth.internal:8080",
            "required_path_prefixes":["/account"],
            "exempt_path_prefixes":["/public"]
          },
          "body":{"enabled":true,"max_request_bytes":1048576},
          "headers":{
            "enabled":true,
            "request_id_header":"X-Request-ID",
            "remove_server_header":true,
            "permissions_policy":"geolocation=()",
            "custom_response_headers":[{"name":"X-App-Policy","value":"edge"}]
          }
        }"#;
        let config = FilterConfig::from_json(json).unwrap();
        assert_eq!(config.mode, EnforcementMode::ReportOnly);
        assert!(config.access.enabled);
        assert!(config.bot.enabled);
        assert_eq!(config.rate_limit.max_requests, 10);
        assert!(config
            .auth
            .required_path_prefixes
            .contains(&"/account".into()));
        assert_eq!(config.body.max_request_bytes, 1_048_576);
    }

    #[test]
    fn rejects_invalid_json() {
        assert!(FilterConfig::from_json(b"not json").is_err());
    }

    #[test]
    fn rejects_zero_rate_window() {
        let json = br#"{"rate_limit":{"enabled":true,"window_seconds":0}}"#;
        assert!(FilterConfig::from_json(json).is_err());
    }

    #[test]
    fn rejects_auth_without_host_port() {
        let json = br#"{"auth":{"enabled":true,"service":"https://auth.internal"}}"#;
        assert!(FilterConfig::from_json(json).is_err());
    }

    #[test]
    fn rejects_bad_header_name() {
        let json = br#"{"headers":{"request_id_header":"Bad Header"}}"#;
        assert!(FilterConfig::from_json(json).is_err());
    }

    #[test]
    fn rejects_bad_access_cidr() {
        let json = br#"{"access":{"allowed_ip_cidrs":["10.0.0.1/99"]}}"#;
        assert!(FilterConfig::from_json(json).is_err());
    }

    #[test]
    fn rejects_bad_path_prefix() {
        let json = br#"{"auth":{"required_path_prefixes":["account"]}}"#;
        assert!(FilterConfig::from_json(json).is_err());
    }

    #[test]
    fn rejects_oversized_body_limit() {
        let json = br#"{"body":{"enabled":true,"max_request_bytes":1048577}}"#;
        assert!(FilterConfig::from_json(json).is_err());
    }

    #[test]
    fn rejects_response_header_injection() {
        let json =
            b"{\"headers\":{\"custom_response_headers\":[{\"name\":\"X-Test\",\"value\":\"a\\nb\"}]}}";
        assert!(FilterConfig::from_json(json).is_err());
    }
}
