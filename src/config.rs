use serde::Deserialize;

const MAX_LIST_ITEMS: usize = 128;
const MAX_PATTERN_LEN: usize = 128;
const MAX_HEADER_VALUE_LEN: usize = 256;
const MAX_KEY_PREFIX_LEN: usize = 32;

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
        }
    }
}

#[derive(Deserialize, Clone, Debug)]
#[serde(default, deny_unknown_fields)]
pub struct HeaderConfig {
    pub enabled: bool,
    pub request_id_header: String,
    pub set_security_headers: bool,
}

impl Default for HeaderConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            request_id_header: "X-Request-ID".into(),
            set_security_headers: true,
        }
    }
}

#[derive(Deserialize, Clone, Debug, Default)]
#[serde(default, deny_unknown_fields)]
pub struct FilterConfig {
    pub bot: BotConfig,
    pub rate_limit: RateLimitConfig,
    pub geo: GeoConfig,
    pub auth: AuthConfig,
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
        validate_header_name(
            &self.rate_limit.client_ip_header,
            "rate_limit.client_ip_header",
        )?;
        validate_header_name(&self.geo.country_header, "geo.country_header")?;
        validate_header_name(&self.auth.token_header, "auth.token_header")?;
        validate_header_name(&self.headers.request_id_header, "headers.request_id_header")?;

        validate_list("bot.patterns", &self.bot.patterns, MAX_PATTERN_LEN)?;
        validate_list("geo.blocked_countries", &self.geo.blocked_countries, 8)?;

        for country in &self.geo.blocked_countries {
            if country.len() < 2
                || country.len() > 3
                || !country.bytes().all(|b| b.is_ascii_alphabetic())
            {
                return Err("geo.blocked_countries must contain 2-3 letter country codes".into());
            }
        }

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

fn validate_header_name(value: &str, name: &str) -> Result<(), String> {
    if value.is_empty() || value.len() > MAX_HEADER_VALUE_LEN {
        return Err(format!("{name} must be 1-{MAX_HEADER_VALUE_LEN} chars"));
    }
    if !value.bytes().all(is_token_byte) {
        return Err(format!("{name} must be an HTTP token"));
    }
    Ok(())
}

fn validate_authority(value: &str, name: &str) -> Result<(), String> {
    if value.is_empty() || value.len() > MAX_HEADER_VALUE_LEN || has_ctl_or_space(value) {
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
          "bot":{"enabled":true,"patterns":["BadBot"],"case_sensitive":false},
          "rate_limit":{"enabled":true,"max_requests":10,"window_seconds":60,"bucket_slots":4},
          "geo":{"enabled":true,"blocked_countries":["CN","RU"]},
          "auth":{"enabled":true,"required":true,"service":"auth.internal:8080"},
          "headers":{"enabled":true,"request_id_header":"X-Request-ID"}
        }"#;
        let config = FilterConfig::from_json(json).unwrap();
        assert!(config.bot.enabled);
        assert_eq!(config.rate_limit.max_requests, 10);
        assert!(config.auth.required);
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
}
