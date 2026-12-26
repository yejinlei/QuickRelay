//! Cluster topology DSL.
//!
//! The topology is TOML (consistent with QuickRelay + QuickMeet, both TOML-based).
//! A topology names a cluster, enumerates nodes with their roles, and carries the
//! component-level settings used to render per-role configs.

use std::collections::HashMap;
use std::path::Path;

use anyhow::{Context, Result};
use serde::Deserialize;

/// A deployed cluster description.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct Topology {
    /// Cluster name — used in unit names and state paths.
    pub name: String,
    /// Nodes to render, with the roles each node carries.
    pub nodes: Vec<Node>,
    /// QuickRelay role settings (applies to every node carrying that role).
    pub quickrelay: QuickRelaySpec,
    /// QuickMeet role settings (applies to every node carrying that role).
    pub quickmeet: QuickMeetSpec,
    /// Prometheus observability role settings (at most one node).
    pub prometheus: PrometheusSpec,
    /// Grafana observability role settings (at most one node).
    pub grafana: GrafanaSpec,
    /// Per-node port overrides: `node_id -> { role -> listening_port }`.
    /// Lets two quickrelay instances on the same host differ in port.
    #[serde(default)]
    pub port_overrides: HashMap<String, HashMap<String, u16>>,
    /// Skip starting systemd units (render artifacts only).
    #[serde(default)]
    pub no_start: bool,
}

// Manual Default: `Node` deliberately has no Default (it requires roles), so
// the struct-level default is hand-written rather than derived.
#[allow(clippy::derivable_impls)]
impl Default for Topology {
    fn default() -> Self {
        Self {
            name: String::new(),
            nodes: Vec::new(),
            quickrelay: QuickRelaySpec::default(),
            quickmeet: QuickMeetSpec::default(),
            prometheus: PrometheusSpec::default(),
            grafana: GrafanaSpec::default(),
            port_overrides: HashMap::new(),
            no_start: false,
        }
    }
}

/// One host in the cluster.
#[derive(Debug, Clone, Deserialize)]
pub struct Node {
    /// Stable identifier, e.g. `node-1`.
    pub id: String,
    /// SSH host (reserved for future remote deploy; local render ignores it).
    #[serde(default = "default_host")]
    #[allow(dead_code)]
    pub host: String,
    /// SSH user (reserved for future remote deploy).
    #[serde(default = "default_user")]
    #[allow(dead_code)]
    pub user: String,
    /// Roles carried: `quickrelay`, `quickmeet`, `prometheus`, and/or `grafana`.
    pub roles: Vec<String>,
}

fn default_host() -> String {
    "127.0.0.1".into()
}
fn default_user() -> String {
    "root".into()
}

impl Node {
    pub fn has_role(&self, role: &str) -> bool {
        self.roles.iter().any(|r| r == role)
    }
}

/// QuickRelay role configuration.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct QuickRelaySpec {
    pub instance_id: String,
    #[serde(default = "default_region")]
    pub region: String,
    pub listening_port: u16,
    pub relay_ip: String,
    pub relay_advertise_ip: Option<String>,
    pub relay_range: Range,
    pub num_workers: usize,
    pub log_level: String,
    pub auth_realm: String,
    pub auth_namespace: String,
    pub static_auth_secret: Option<String>,
    pub rest_enabled: bool,
    pub rest_bind: String,
    pub rest_bearer_token: Option<String>,
    pub metrics_enabled: bool,
    pub metrics_bind: String,
    pub max_allocations: usize,
    /// Cluster peer address for 300 Try Alternate: `host:port`.
    pub alternate_server: Option<String>,
    /// Allow TCP media relay.
    pub allow_tcp_relay: bool,
    /// Optional Webhook callback URL for lifecycle / drain / quota events.
    pub webhook_url: Option<String>,
}

fn default_region() -> String {
    "default".into()
}

impl Default for QuickRelaySpec {
    fn default() -> Self {
        Self {
            instance_id: "quickrelay".into(),
            region: default_region(),
            listening_port: 3478,
            relay_ip: "127.0.0.1".into(),
            relay_advertise_ip: None,
            relay_range: Range::default(),
            num_workers: 0,
            log_level: "info".into(),
            auth_realm: "quickrelay".into(),
            auth_namespace: "default".into(),
            static_auth_secret: None,
            rest_enabled: true,
            rest_bind: "127.0.0.1:9090".into(),
            rest_bearer_token: None,
            metrics_enabled: true,
            metrics_bind: "127.0.0.1:9091".into(),
            max_allocations: 10_000,
            alternate_server: None,
            allow_tcp_relay: false,
            webhook_url: None,
        }
    }
}

/// QuickMeet role configuration.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct QuickMeetSpec {
    pub bind_host: String,
    /// Allowed network CIDRs. QuickMeet `validate()` requires non-empty.
    pub cidrs: Vec<String>,
    pub signaling_port: u16,
    /// QuickMeet `media.port` (media service listen port).
    pub media_port: u16,
    /// Shared secret for ephemeral TURN credential issuance (`ice.static_auth_secret`).
    pub quickrelay_secret: Option<String>,
    /// TURN/STUN server URLs passed through to `ice.turn_urls`/`ice.stun_urls`.
    pub stun_urls: Vec<String>,
    pub turn_urls: Vec<String>,
    /// TURN credential TTL (secs) for ephemeral credentials.
    pub turn_ttl: u64,
    /// Whether to build with the real webrtc-rs SFU (interop).
    pub interop: bool,
}

impl Default for QuickMeetSpec {
    fn default() -> Self {
        Self {
            bind_host: "127.0.0.1".into(),
            cidrs: vec!["127.0.0.1/32".to_string(), "192.168.0.0/24".to_string()],
            signaling_port: 8081,
            media_port: 8080,
            quickrelay_secret: None,
            stun_urls: Vec::new(),
            turn_urls: Vec::new(),
            turn_ttl: 600,
            interop: false,
        }
    }
}

/// Prometheus observability role configuration.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct PrometheusSpec {
    /// Prometheus HTTP listen address (web UI + `/-/healthy`).
    pub bind: String,
    /// Where to persist TSDB blocks (inside `ReadWritePaths`).
    pub storage_path: String,
    /// How long to keep raw samples.
    pub retention: String,
    /// Scrape cadence for the QuickRelay job.
    pub scrape_interval: String,
    /// Targets to scrape: `host:port` of each QuickRelay metrics bind.
    pub quickrelay_targets: Vec<String>,
}

impl Default for PrometheusSpec {
    fn default() -> Self {
        Self {
            bind: "127.0.0.1:9095".into(),
            storage_path: "/var/lib/quickstack/prometheus".into(),
            retention: "15d".into(),
            scrape_interval: "15s".into(),
            quickrelay_targets: Vec::new(),
        }
    }
}

/// Grafana observability role configuration.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct GrafanaSpec {
    /// Grafana HTTP listen address (web UI + `/api/health`).
    pub bind: String,
    /// Config file (defaults to `conf/defaults.ini`).
    pub config: String,
    /// Provisioned Prometheus datasource name and host:port.
    pub datasource_name: String,
    pub datasource_url: String,
    /// Admin password for the freshly provisioned admin account.
    pub admin_password: String,
}

impl Default for GrafanaSpec {
    fn default() -> Self {
        Self {
            bind: "127.0.0.1:3000".into(),
            config: "/opt/grafana/etc/defaults.ini".into(),
            datasource_name: "QuickRelay Prometheus".into(),
            datasource_url: "http://127.0.0.1:9095".into(),
            admin_password: "admin".into(),
        }
    }
}

/// Inclusive UDP relay port range.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct Range {
    pub lo: Option<u16>,
    pub hi: Option<u16>,
}

impl Default for Range {
    fn default() -> Self {
        Self { lo: Some(49152), hi: Some(57000) }
    }
}

impl Range {
    /// Render as an exclusive upper bound (TOML `max_port` must be > hi).
    pub fn max_port_plus_one(&self) -> u16 {
        self.hi.unwrap_or(57000).saturating_add(1)
    }
}

/// Load a topology from a TOML file.
pub fn load(path: &Path) -> Result<Topology> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("read topology {}", path.display()))?;
    let topo: Topology = toml::from_str(&raw).with_context(|| "parse topology TOML")?;
    topo.validate()?;
    Ok(topo)
}

impl Topology {
    /// Structural validation before rendering.
    pub fn validate(&self) -> Result<()> {
        if self.name.trim().is_empty() {
            anyhow::bail!("topology.name is required");
        }
        if self.nodes.is_empty() {
            anyhow::bail!("topology.nodes is empty");
        }
        let mut seen = std::collections::HashSet::new();
        for n in &self.nodes {
            if n.id.trim().is_empty() {
                anyhow::bail!("node.id is required");
            }
            if !seen.insert(&n.id) {
                anyhow::bail!("duplicate node id: {}", n.id);
            }
            if n.roles.is_empty() {
                anyhow::bail!("node {} has no roles", n.id);
            }
            for r in &n.roles {
                if r != "quickrelay" && r != "quickmeet" && r != "prometheus" && r != "grafana" {
                    anyhow::bail!("node {} has unknown role '{r}'", n.id);
                }
            }
        }

        // Observability roles are singletons: at most one node per role, since
        // their rendered config is a single host-local file (not per-node).
        for role in ["prometheus", "grafana"] {
            let carriers = self.nodes.iter().filter(|n| n.has_role(role)).count();
            if carriers > 1 {
                anyhow::bail!("role '{role}' may appear on at most one node (found {carriers})");
            }
        }
        if let (Some(lo), Some(hi)) = (self.quickrelay.relay_range.lo, self.quickrelay.relay_range.hi) {
            if lo > hi {
                anyhow::bail!("relay_range.lo > relay_range.hi");
            }
        }
        Ok(())
    }

    /// Resolve the listening port for `(node, role)` with overrides applied.
    pub fn port_for(&self, node_id: &str, role: &str, default: u16) -> u16 {
        self.port_overrides
            .get(node_id)
            .and_then(|m| m.get(role))
            .copied()
            .unwrap_or(default)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn load_minimal_topology() {
        let raw = r#"
            name = "smoke"
            [[nodes]]
            id = "node-1"
            roles = ["quickrelay", "quickmeet"]
        "#;
        let mut tmp = std::env::temp_dir();
        tmp.push("qs-topology.toml");
        std::fs::write(&tmp, raw).unwrap();
        let t = load(&tmp).unwrap();
        let _ = std::fs::remove_file(&tmp);
        assert_eq!(t.name, "smoke");
        assert_eq!(t.nodes.len(), 1);
        assert!(t.nodes[0].has_role("quickrelay"));
    }

    #[test]
    fn rejects_unknown_role() {
        let raw = "name = \"x\"\n[[nodes]]\nid = \"n\"\nroles = [\"bogus\"]\n";
        let mut tmp = std::env::temp_dir();
        tmp.push("qs-bad.toml");
        std::fs::write(&tmp, raw).unwrap();
        assert!(load(&tmp).is_err());
        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn accepts_observability_roles() {
        let raw = "name = \"x\"\n[[nodes]]\nid = \"n\"\nroles = [\"prometheus\", \"grafana\"]\n";
        let t: Topology = toml::from_str(raw).unwrap();
        assert!(t.validate().is_ok());
    }

    #[test]
    fn rejects_prometheus_on_two_nodes() {
        let raw = r#"
            name = "x"
            [[nodes]]
            id = "n1"
            roles = ["prometheus"]
            [[nodes]]
            id = "n2"
            roles = ["prometheus"]
        "#;
        let t: Topology = toml::from_str(raw).unwrap();
        assert!(t.validate().is_err());
    }

    #[test]
    fn allows_prometheus_and_grafana_on_separate_nodes() {
        let raw = r#"
            name = "x"
            [[nodes]]
            id = "n1"
            roles = ["prometheus"]
            [[nodes]]
            id = "n2"
            roles = ["grafana"]
        "#;
        let t: Topology = toml::from_str(raw).unwrap();
        assert!(t.validate().is_ok());
    }

    #[test]
    fn port_override_applies() {
        let raw = r#"
            name = "x"
            [[nodes]]
            id = "n1"
            roles = ["quickrelay"]
            [port_overrides.n1]
            quickrelay = 3479
        "#;
        let t: Topology = toml::from_str(raw).unwrap();
        assert_eq!(t.port_for("n1", "quickrelay", 3478), 3479);
        assert_eq!(t.port_for("n2", "quickrelay", 3478), 3478);
    }
}
