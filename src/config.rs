use std::collections::HashMap;
use std::sync::Arc;

use crate::error::{AppError, AppResult};

pub const DEFAULT_HOST: &str = "127.0.0.1";
pub const DEFAULT_PORT: u16 = 3456;

/// Abstraction over environment variables so unit/integration tests run cleanly in parallel
/// without mutating process-global `std::env`.
pub trait EnvProvider: Send + Sync {
    fn get_var(&self, key: &str) -> Option<String>;

    fn get_trimmed(&self, key: &str) -> String {
        self.get_var(key)
            .map(|v| v.trim().to_string())
            .unwrap_or_default()
    }
}

/// Production provider reading live process environment variables.
#[derive(Debug, Default, Clone)]
pub struct SystemEnv;

impl EnvProvider for SystemEnv {
    fn get_var(&self, key: &str) -> Option<String> {
        std::env::var(key).ok()
    }
}

/// Deterministic in-memory provider for isolated unit and integration tests.
#[derive(Debug, Default, Clone)]
pub struct MockEnv {
    vars: HashMap<String, String>,
}

impl MockEnv {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_pairs<I, K, V>(pairs: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        Self {
            vars: pairs
                .into_iter()
                .map(|(k, v)| (k.into(), v.into()))
                .collect(),
        }
    }

    pub fn with_var(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.vars.insert(key.into(), value.into());
        self
    }

    pub fn set(&mut self, key: impl Into<String>, value: impl Into<String>) {
        self.vars.insert(key.into(), value.into());
    }

    pub fn remove(&mut self, key: &str) -> Option<String> {
        self.vars.remove(key)
    }
}

impl EnvProvider for MockEnv {
    fn get_var(&self, key: &str) -> Option<String> {
        self.vars.get(key).cloned()
    }
}

pub fn default_env() -> Arc<dyn EnvProvider> {
    Arc::new(SystemEnv)
}

/// Returns true only for loopback host identifiers (`127.0.0.1`, `localhost`, `::1`, `[::1]`).
pub fn is_loopback_host(host: &str) -> bool {
    matches!(
        host.trim().to_ascii_lowercase().as_str(),
        "127.0.0.1" | "localhost" | "::1" | "[::1]"
    )
}

/// Fail-closed bind guard (FB-C1):
/// - Defaults empty host to `"127.0.0.1"`
/// - Refuses non-loopback bind unless `api_token` is non-empty OR `allow_unauthenticated_lan == true`
pub fn validate_bind_config(
    host: &str,
    api_token: &str,
    allow_unauthenticated_lan: bool,
) -> AppResult<String> {
    let trimmed = host.trim();
    let effective_host = if trimmed.is_empty() {
        DEFAULT_HOST
    } else {
        trimmed
    };
    let has_token = !api_token.trim().is_empty();
    if !is_loopback_host(effective_host) && !has_token && !allow_unauthenticated_lan {
        return Err(AppError::BadRequest(format!(
            "Từ chối lắng nghe trên địa chỉ không phải loopback (\"{}\") khi chưa cấu hình FB_API_TOKEN. Hãy dùng HOST=127.0.0.1 hoặc thiết lập FB_API_TOKEN trong .env.",
            effective_host
        )));
    }
    Ok(effective_host.to_string())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerBindConfig {
    pub host: String,
    pub port: u16,
    pub api_token: String,
}

/// Ergonomic alias for `ServerBindConfig`.
pub type ServerConfig = ServerBindConfig;

impl ServerBindConfig {
    pub fn from_env(env: &dyn EnvProvider) -> AppResult<Self> {
        let raw_host = env.get_trimmed("HOST");
        let api_token = env.get_trimmed("FB_API_TOKEN");
        let allow_lan = env.get_trimmed("FB_ALLOW_UNAUTHENTICATED_LAN") == "true";
        let host = validate_bind_config(&raw_host, &api_token, allow_lan)?;
        let port = env
            .get_trimmed("PORT")
            .parse::<u16>()
            .ok()
            .filter(|&p| p > 0)
            .unwrap_or(DEFAULT_PORT);
        Ok(Self {
            host,
            port,
            api_token,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_host_detection() {
        assert!(is_loopback_host("127.0.0.1"));
        assert!(is_loopback_host("localhost"));
        assert!(is_loopback_host("LOCALHOST"));
        assert!(is_loopback_host("  ::1  "));
        assert!(is_loopback_host("[::1]"));

        assert!(!is_loopback_host(""));
        assert!(!is_loopback_host("0.0.0.0"));
        assert!(!is_loopback_host("::"));
        assert!(!is_loopback_host("192.168.1.10"));
        assert!(!is_loopback_host("127.0.0.2"));
        assert!(!is_loopback_host("localhost.evil.com"));
    }

    #[test]
    fn validate_bind_config_defaults_and_loopback() {
        assert_eq!(
            validate_bind_config("", "", false).expect("empty host defaults to loopback"),
            "127.0.0.1"
        );
        assert_eq!(
            validate_bind_config("   ", "", false).expect("whitespace host defaults to loopback"),
            "127.0.0.1"
        );
        assert_eq!(
            validate_bind_config("localhost", "", false).expect("localhost allowed without token"),
            "localhost"
        );
        assert_eq!(
            validate_bind_config("::1", "", false).expect("ipv6 loopback allowed without token"),
            "::1"
        );
        assert_eq!(
            validate_bind_config("[::1]", "", false)
                .expect("bracketed ipv6 loopback allowed without token"),
            "[::1]"
        );
    }

    #[test]
    fn validate_bind_config_fails_closed_for_non_loopback_without_token() {
        for host in ["0.0.0.0", "::", "192.168.1.50", "myserver.lan"] {
            let err = validate_bind_config(host, "", false)
                .expect_err("non-loopback without token must be rejected");
            assert!(
                matches!(err, AppError::BadRequest(_)),
                "expected BadRequest for {host}"
            );
            assert!(err.to_string().contains("FB_API_TOKEN"));
            assert!(err.to_string().contains(host));

            // Whitespace-only token must still fail closed.
            assert!(validate_bind_config(host, "   \t  ", false).is_err());
        }
    }

    #[test]
    fn validate_bind_config_allows_non_loopback_with_token_or_explicit_opt_in() {
        assert_eq!(
            validate_bind_config("0.0.0.0", "secret-token", false)
                .expect("non-loopback with token should succeed"),
            "0.0.0.0"
        );
        assert_eq!(
            validate_bind_config("192.168.1.50", "", true)
                .expect("non-loopback with allow_unauthenticated_lan should succeed"),
            "192.168.1.50"
        );
    }

    #[test]
    fn server_bind_config_from_env_defaults_and_overrides() {
        let empty = MockEnv::new();
        let cfg = ServerBindConfig::from_env(&empty).expect("empty env uses safe defaults");
        assert_eq!(cfg.host, "127.0.0.1");
        assert_eq!(cfg.port, 3456);
        assert_eq!(cfg.api_token, "");

        let custom = MockEnv::from_pairs([
            ("HOST", " 0.0.0.0 "),
            ("PORT", "8080"),
            ("FB_API_TOKEN", "  my-api-token  "),
        ]);
        let cfg = ServerBindConfig::from_env(&custom).expect("valid non-loopback env");
        assert_eq!(cfg.host, "0.0.0.0");
        assert_eq!(cfg.port, 8080);
        assert_eq!(cfg.api_token, "my-api-token");
    }

    #[test]
    fn server_bind_config_from_env_invalid_ports_fallback_to_default() {
        for raw_port in ["", "0", "-1", "abc", "70000"] {
            let env = MockEnv::new().with_var("PORT", raw_port);
            let cfg = ServerBindConfig::from_env(&env).expect("invalid port falls back cleanly");
            assert_eq!(cfg.port, 3456, "raw_port={raw_port}");
        }
    }

    #[test]
    fn server_bind_config_from_env_strict_lan_opt_in() {
        let blocked = MockEnv::from_pairs([
            ("HOST", "0.0.0.0"),
            ("FB_ALLOW_UNAUTHENTICATED_LAN", "TRUE"),
        ]);
        assert!(ServerBindConfig::from_env(&blocked).is_err());

        let blocked_one =
            MockEnv::from_pairs([("HOST", "0.0.0.0"), ("FB_ALLOW_UNAUTHENTICATED_LAN", "1")]);
        assert!(ServerBindConfig::from_env(&blocked_one).is_err());

        let allowed = MockEnv::from_pairs([
            ("HOST", "0.0.0.0"),
            ("FB_ALLOW_UNAUTHENTICATED_LAN", "true"),
        ]);
        let cfg = ServerBindConfig::from_env(&allowed).expect("explicit true opt-in succeeds");
        assert_eq!(cfg.host, "0.0.0.0");
    }

    #[test]
    fn mock_env_mutation_and_trimming() {
        let mut env = MockEnv::new();
        assert_eq!(env.get_var("MISSING"), None);
        assert_eq!(env.get_trimmed("MISSING"), "");

        env.set("KEY", "  hello  ");
        assert_eq!(env.get_var("KEY").as_deref(), Some("  hello  "));
        assert_eq!(env.get_trimmed("KEY"), "hello");

        assert_eq!(env.remove("KEY").as_deref(), Some("  hello  "));
        assert_eq!(env.get_var("KEY"), None);
    }
}
