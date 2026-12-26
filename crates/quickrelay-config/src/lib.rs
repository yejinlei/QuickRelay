//! # quickrelay-config
//!
//! Static TOML configuration with strict startup validation (including
//! multi-instance `--relay-range` overlap detection) and a non-persistent
//! runtime configuration store for Stage 4 REST dynamic overrides.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::RwLock;

use quickrelay_core::PortPool;
use serde::{Deserialize, Serialize};

/// Top-level static QuickRelay configuration.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuickRelayConfig {
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default)]
    pub turn: TurnConfig,
    #[serde(default)]
    pub tls: TlsConfig,
    #[serde(default)]
    pub auth: AuthFileConfig,
    #[serde(default)]
    pub rest: RestConfig,
    #[serde(default)]
    pub metrics: MetricsConfig,
    #[serde(default)]
    pub webhook: WebhookConfig,
}

/// Optional asynchronous Webhook event bus configuration (inspired by QuickMedia).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebhookConfig {
    /// Enable outbound HTTP POST webhook delivery on lifecycle / drain / quota events.
    #[serde(default)]
    pub enabled: bool,
    /// Target HTTP(S) callback URL.
    #[serde(default)]
    pub url: Option<String>,
    /// Optional shared HMAC-SHA256 signing secret sent in `X-QuickRelay-Signature`.
    #[serde(default)]
    pub secret: Option<String>,
    /// Request timeout in milliseconds (default 3000ms).
    #[serde(default = "default_webhook_timeout_ms")]
    pub timeout_ms: u64,
}

fn default_webhook_timeout_ms() -> u64 {
    3000
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// Unique instance identifier for multi-instance horizontal scaling & metrics.
    #[serde(default = "default_instance_id")]
    pub instance_id: String,
    /// Deployment region label for region-affinity routing (e.g. "cn-beijing", "us-west").
    #[serde(default = "default_region")]
    pub region: String,
    /// Listening IP addresses (coturn: `listening-ip`).
    #[serde(default = "default_listening_ip")]
    pub listening_ip: Vec<IpAddr>,
    /// Listening STUN/TURN UDP & TCP port (coturn: `listening-port`).
    #[serde(default = "default_listening_port")]
    pub listening_port: u16,
    /// Number of worker threads; 0 = auto (physical cores).
    #[serde(default)]
    pub num_workers: usize,
    /// Per-worker UDP SO_RCVBUF size in bytes.
    #[serde(default = "default_udp_rbuf_size")]
    pub udp_rbuf_size: usize,
    /// Log level filter (e.g. "info", "debug").
    #[serde(default = "default_log_level")]
    pub log_level: String,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            instance_id: default_instance_id(),
            region: default_region(),
            listening_ip: default_listening_ip(),
            listening_port: default_listening_port(),
            num_workers: 0,
            udp_rbuf_size: default_udp_rbuf_size(),
            log_level: default_log_level(),
        }
    }
}

fn default_region() -> String {
    "default".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TurnConfig {
    /// Relay IP address bound locally (coturn: `relay-ip`).
    #[serde(default = "default_relay_ip")]
    pub relay_ip: IpAddr,
    /// Public IP advertised in XOR-RELAYED-ADDRESS behind 1:1 NAT/EIP.
    /// When unset, `relay_ip` is advertised.
    #[serde(default)]
    pub relay_advertise_ip: Option<IpAddr>,
    /// Minimum relay UDP port (coturn: `min-port`).
    #[serde(default = "default_min_port")]
    pub min_port: u16,
    /// Maximum relay UDP port (coturn: `max-port`).
    #[serde(default = "default_max_port")]
    pub max_port: u16,
    /// Known peer instance relay ranges for startup overlap detection (architecture.md §7.4).
    #[serde(default)]
    pub peer_relay_ranges: Vec<(u16, u16)>,
    /// Maximum concurrent allocations for this instance (default 5,000 per architecture.md §7.1).
    #[serde(default = "default_max_alloc")]
    pub max_allocations: usize,
    /// Per-user allocation quota (coturn: `user-quota`).
    #[serde(default = "default_user_quota")]
    pub max_allocations_per_user: usize,
    /// Per-allocation bandwidth limit in bytes/sec (0 = unlimited; coturn: `max-bps`).
    #[serde(default)]
    pub max_bps: u64,
    /// Per-user **aggregate** bandwidth limit in bytes/sec (0 = unlimited).
    /// Enforced on top of `max_bps`. Critical for N:N mesh where one participant
    /// opens N-1 relays: without this cap a single user could consume the relay
    /// pool bandwidth that 50 1:1 pairs would collectively use.
    #[serde(default)]
    pub max_bps_per_user_total: u64,
    /// Optional peer instance for `300 Try Alternate` overload/drain redirect.
    #[serde(default)]
    pub alternate_server: Option<SocketAddr>,
    /// Allow UDP relay forwarding (runtime toggleable).
    #[serde(default = "default_true")]
    pub allow_udp_relay: bool,
    /// Allow TCP relay/control forwarding (runtime toggleable).
    #[serde(default = "default_true")]
    pub allow_tcp_relay: bool,
}

impl Default for TurnConfig {
    fn default() -> Self {
        Self {
            relay_ip: default_relay_ip(),
            relay_advertise_ip: None,
            min_port: default_min_port(),
            max_port: default_max_port(),
            peer_relay_ranges: Vec::new(),
            max_allocations: default_max_alloc(),
            max_allocations_per_user: default_user_quota(),
            max_bps: 0,
            max_bps_per_user_total: 0,
            alternate_server: None,
            allow_udp_relay: true,
            allow_tcp_relay: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    #[serde(default)]
    pub enabled: bool,
    /// TLS listening port (coturn: `tls-listening-port`).
    #[serde(default = "default_tls_port")]
    pub tls_listening_port: u16,
    /// Minimum TLS version: `"1.3"` (default) or `"1.2"`.
    #[serde(default = "default_tls_min_version")]
    pub tls_min_version: String,
    #[serde(default)]
    pub cert_path: Option<String>,
    #[serde(default)]
    pub key_path: Option<String>,
}

impl Default for TlsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            tls_listening_port: default_tls_port(),
            tls_min_version: default_tls_min_version(),
            cert_path: None,
            key_path: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthFileConfig {
    /// STUN/TURN realm (coturn: `realm`).
    #[serde(default = "default_realm")]
    pub realm: String,
    /// Auth namespace for multi-instance key isolation (architecture.md §7.4).
    #[serde(default = "default_namespace")]
    pub auth_namespace: String,
    /// Shared secret for WebRTC ephemeral credentials (coturn: `static-auth-secret`).
    #[serde(default)]
    pub static_auth_secret: Option<String>,
    /// Static `user:password` pairs (coturn: `user`).
    #[serde(default)]
    pub users: Vec<String>,
    /// Nonce TTL in seconds.
    #[serde(default = "default_nonce_ttl")]
    pub nonce_ttl_secs: u64,
}

impl Default for AuthFileConfig {
    fn default() -> Self {
        Self {
            realm: default_realm(),
            auth_namespace: default_namespace(),
            static_auth_secret: None,
            users: Vec::new(),
            nonce_ttl_secs: default_nonce_ttl(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestConfig {
    /// Disabled by default (architecture.md §9).
    #[serde(default)]
    pub enabled: bool,
    /// Default loopback `127.0.0.1:8081` (architecture.md §9).
    #[serde(default = "default_rest_bind")]
    pub bind_addr: SocketAddr,
    /// Optional Bearer token for REST auth.
    #[serde(default)]
    pub bearer_token: Option<String>,
    /// Optional HMAC-SHA256 signing secret for REST auth.
    #[serde(default)]
    pub hmac_secret: Option<String>,
    /// Maximum allowed clock skew in seconds for HMAC request timestamps.
    #[serde(default = "default_hmac_skew")]
    pub hmac_max_skew_secs: u64,
    /// Shared secret for minting ephemeral TURN credentials
    /// (`POST /api/v1/credentials`). Defaults to the value of
    /// `[auth] static_auth_secret` when unset, so only one secret is configured.
    #[serde(default)]
    pub ephemeral_secret: Option<String>,
    /// Realm echoed to clients in a minted credential's `REALM` attribute.
    /// Defaults to `[auth] realm`.
    #[serde(default)]
    pub realm: Option<String>,
}

impl Default for RestConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            bind_addr: default_rest_bind(),
            bearer_token: None,
            hmac_secret: None,
            hmac_max_skew_secs: default_hmac_skew(),
            ephemeral_secret: None,
            realm: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MetricsConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_metrics_bind")]
    pub bind_addr: SocketAddr,
}

impl Default for MetricsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            bind_addr: default_metrics_bind(),
        }
    }
}

impl QuickRelayConfig {
    /// Parse from TOML string and run strict startup validation.
    pub fn from_toml_str(s: &str) -> Result<Self, String> {
        let cfg: Self = toml::from_str(s).map_err(|e| format!("TOML parse error: {e}"))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Strict startup validation (YEJ-147 & architecture.md §7.4).
    pub fn validate(&self) -> Result<(), String> {
        if self.server.instance_id.trim().is_empty() {
            return Err("server.instance_id must not be empty".into());
        }
        if self.server.listening_ip.is_empty() {
            return Err("server.listening_ip must contain at least one address".into());
        }
        if self.server.listening_port == 0 {
            return Err("server.listening_port must be in 1..=65535".into());
        }
        if self.turn.min_port == 0 || self.turn.min_port > self.turn.max_port {
            return Err(format!(
                "invalid turn relay port range: {}..={}",
                self.turn.min_port, self.turn.max_port
            ));
        }
        // Multi-instance relay-range overlap check (architecture.md §7.4).
        let mine = (self.turn.min_port, self.turn.max_port);
        for &peer in &self.turn.peer_relay_ranges {
            if PortPool::ranges_overlap(mine, peer) {
                return Err(format!(
                    "turn relay range {}..={} overlaps with peer range {}..={}",
                    mine.0, mine.1, peer.0, peer.1
                ));
            }
        }
        if self.turn.max_allocations == 0 {
            return Err("turn.max_allocations must be > 0".into());
        }
        if self.tls.enabled {
            if self.tls.tls_listening_port == 0 {
                return Err("tls.tls_listening_port must be > 0 when tls.enabled = true".into());
            }
            if self.tls.tls_min_version != "1.2" && self.tls.tls_min_version != "1.3" {
                return Err(format!(
                    "unsupported tls.tls_min_version: {}",
                    self.tls.tls_min_version
                ));
            }
            if self.tls.cert_path.is_none() || self.tls.key_path.is_none() {
                return Err("tls.cert_path and tls.key_path are required when tls.enabled = true".into());
            }
        }
        if self.auth.realm.trim().is_empty() {
            return Err("auth.realm must not be empty".into());
        }
        if self.rest.enabled
            && self.rest.bearer_token.is_none()
            && self.rest.hmac_secret.is_none()
        {
            return Err("rest.enabled = true requires bearer_token and/or hmac_secret".into());
        }
        Ok(())
    }
}

/// Non-persistent runtime configuration overrides (architecture.md §9 / YEJ-153).
/// All changes live strictly in memory and revert to startup values on restart.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RuntimeOverrides {
    pub max_bps: u64,
    pub allow_udp_relay: bool,
    pub allow_tcp_relay: bool,
    pub log_level: String,
    pub metrics_enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuntimeConfigError {
    /// 400 Bad Request (unknown key or invalid value).
    InvalidInput(String),
    /// 409 Conflict (e.g., attempting to DELETE/rollback a credential key).
    Conflict(String),
}

pub struct RuntimeConfigStore {
    startup: RuntimeOverrides,
    current: RwLock<RuntimeOverrides>,
}

impl RuntimeConfigStore {
    pub fn from_config(cfg: &QuickRelayConfig) -> Self {
        let startup = RuntimeOverrides {
            max_bps: cfg.turn.max_bps,
            allow_udp_relay: cfg.turn.allow_udp_relay,
            allow_tcp_relay: cfg.turn.allow_tcp_relay,
            log_level: cfg.server.log_level.clone(),
            metrics_enabled: cfg.metrics.enabled,
        };
        Self {
            current: RwLock::new(startup.clone()),
            startup,
        }
    }

    pub fn snapshot(&self) -> RuntimeOverrides {
        self.current.read().unwrap().clone()
    }

    pub fn startup_snapshot(&self) -> &RuntimeOverrides {
        &self.startup
    }

    /// Patch a single runtime key in memory (never written to disk).
    pub fn patch_key(&self, key: &str, value: &str) -> Result<RuntimeOverrides, RuntimeConfigError> {
        let mut cur = self.current.write().unwrap();
        match key {
            "max_bps" => {
                let v: u64 = value
                    .parse()
                    .map_err(|_| RuntimeConfigError::InvalidInput("max_bps must be u64".into()))?;
                cur.max_bps = v;
            }
            "allow_udp_relay" => {
                let v: bool = value.parse().map_err(|_| {
                    RuntimeConfigError::InvalidInput("allow_udp_relay must be bool".into())
                })?;
                cur.allow_udp_relay = v;
            }
            "allow_tcp_relay" => {
                let v: bool = value.parse().map_err(|_| {
                    RuntimeConfigError::InvalidInput("allow_tcp_relay must be bool".into())
                })?;
                cur.allow_tcp_relay = v;
            }
            "log_level" => {
                if !matches!(value, "trace" | "debug" | "info" | "warn" | "error") {
                    return Err(RuntimeConfigError::InvalidInput(
                        "invalid log_level".into(),
                    ));
                }
                cur.log_level = value.to_owned();
            }
            "metrics_enabled" => {
                let v: bool = value.parse().map_err(|_| {
                    RuntimeConfigError::InvalidInput("metrics_enabled must be bool".into())
                })?;
                cur.metrics_enabled = v;
            }
            _ => {
                return Err(RuntimeConfigError::InvalidInput(format!(
                    "key '{key}' is not runtime-mutable"
                )));
            }
        }
        Ok(cur.clone())
    }

    /// Roll back a single key to its startup value (`DELETE /api/v1/config/{key}`).
    /// Credential keys return `409 Conflict` per architecture.md §9.4.
    pub fn rollback_key(&self, key: &str) -> Result<RuntimeOverrides, RuntimeConfigError> {
        if matches!(
            key,
            "temp_credentials" | "static_auth_secret" | "users" | "bearer_token" | "hmac_secret"
        ) {
            return Err(RuntimeConfigError::Conflict(format!(
                "credential key '{key}' cannot be rolled back via DELETE"
            )));
        }
        let mut cur = self.current.write().unwrap();
        match key {
            "max_bps" => cur.max_bps = self.startup.max_bps,
            "allow_udp_relay" => cur.allow_udp_relay = self.startup.allow_udp_relay,
            "allow_tcp_relay" => cur.allow_tcp_relay = self.startup.allow_tcp_relay,
            "log_level" => cur.log_level = self.startup.log_level.clone(),
            "metrics_enabled" => cur.metrics_enabled = self.startup.metrics_enabled,
            _ => {
                return Err(RuntimeConfigError::InvalidInput(format!(
                    "unknown key '{key}'"
                )));
            }
        }
        Ok(cur.clone())
    }
}

fn default_instance_id() -> String {
    "quickrelay-0".into()
}
fn default_listening_ip() -> Vec<IpAddr> {
    vec![IpAddr::V4(Ipv4Addr::UNSPECIFIED)]
}
fn default_listening_port() -> u16 {
    3478
}
fn default_udp_rbuf_size() -> usize {
    4 * 1024 * 1024
}
fn default_log_level() -> String {
    "info".into()
}
fn default_relay_ip() -> IpAddr {
    IpAddr::V4(Ipv4Addr::LOCALHOST)
}
fn default_min_port() -> u16 {
    49152
}
fn default_max_port() -> u16 {
    65535
}
fn default_max_alloc() -> usize {
    5_000
}
fn default_user_quota() -> usize {
    64
}
fn default_true() -> bool {
    true
}
fn default_tls_port() -> u16 {
    5349
}
fn default_tls_min_version() -> String {
    "1.3".into()
}
fn default_realm() -> String {
    "quickrelay".into()
}
fn default_namespace() -> String {
    "default".into()
}
fn default_nonce_ttl() -> u64 {
    600
}
fn default_rest_bind() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8081)
}
fn default_hmac_skew() -> u64 {
    30
}
fn default_metrics_bind() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9090)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_is_valid() {
        QuickRelayConfig::default().validate().unwrap();
    }

    #[test]
    fn rejects_invalid_configs() {
        // 1. Unknown field
        assert!(QuickRelayConfig::from_toml_str("[server]\nunknown_key = 1\n").is_err());
        // 2. Port 0
        assert!(QuickRelayConfig::from_toml_str("[server]\nlistening_port = 0\n").is_err());
        // 3. Invalid relay range
        assert!(QuickRelayConfig::from_toml_str("[turn]\nmin_port = 60000\nmax_port = 50000\n").is_err());
        // 4. Overlapping peer relay range (multi-instance conflict)
        assert!(QuickRelayConfig::from_toml_str(
            "[turn]\nmin_port = 50000\nmax_port = 55000\npeer_relay_ranges = [[54000, 60000]]\n"
        )
        .is_err());
        // 5. TLS enabled without cert/key
        assert!(QuickRelayConfig::from_toml_str("[tls]\nenabled = true\n").is_err());
        // 6. REST enabled without auth
        assert!(QuickRelayConfig::from_toml_str("[rest]\nenabled = true\n").is_err());
    }

    #[test]
    fn runtime_patch_rollback_and_409_on_credentials() {
        let cfg = QuickRelayConfig::default();
        let store = RuntimeConfigStore::from_config(&cfg);
        assert_eq!(store.snapshot().max_bps, 0);

        store.patch_key("max_bps", "1500000").unwrap();
        assert_eq!(store.snapshot().max_bps, 1_500_000);

        store.rollback_key("max_bps").unwrap();
        assert_eq!(store.snapshot().max_bps, 0);

        assert!(matches!(
            store.rollback_key("temp_credentials"),
            Err(RuntimeConfigError::Conflict(_))
        ));
    }
}
