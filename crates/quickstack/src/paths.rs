//! Filesystem layout constants for the orchestrator.

use std::path::PathBuf;

/// Root of installed artifacts: `/opt/quickstack`.
pub fn root() -> PathBuf {
    std::env::var("QUICKSTACK_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/opt/quickstack"))
}

/// Versioned component store: `<root>/components/<name>/<version>/bin/<binary>`.
pub fn component_dir(name: &str, version: &str) -> PathBuf {
    root().join("components").join(name).join(version)
}

/// Symlink farm to the current version of each component.
pub fn current_dir() -> PathBuf {
    root().join("current")
}

/// QuickRelay generated config file path.
pub fn quickrelay_config() -> PathBuf {
    PathBuf::from("/opt/quickrelay/etc/config.toml")
}

/// QuickMeet generated config directory path (load_from takes a directory).
pub fn quickmeet_config_dir() -> PathBuf {
    PathBuf::from("/opt/quickmeet/etc")
}

/// Prometheus generated config file path.
pub fn prometheus_config() -> PathBuf {
    PathBuf::from("/opt/quickstack/etc/prometheus.yml")
}

/// Grafana generated config file path.
pub fn grafana_config() -> PathBuf {
    PathBuf::from("/opt/grafana/etc/defaults.ini")
}

/// Grafana provisioning directory (datasource + dashboard).
pub fn grafana_provisioning_dir() -> PathBuf {
    PathBuf::from("/opt/grafana/etc/provisioning")
}

/// Directory for shipped dashboards (copied from quickstack assets).
pub fn grafana_dashboard_dir() -> PathBuf {
    PathBuf::from("/opt/grafana/etc/dashboards")
}

/// Directory for Grafana data/log (inside `ReadWritePaths`).
pub fn grafana_data_dir() -> PathBuf {
    PathBuf::from("/var/lib/quickstack/grafana")
}

/// State directory for cluster metadata (idempotency).
///
/// Defaults to `~/.quickstack/cluster`, overridable with `QUICKSTACK_HOME`
/// (useful for tests and for relocating state off the operator's home).
pub fn state_dir() -> PathBuf {
    let base = std::env::var("QUICKSTACK_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            dirs::home_dir()
                .unwrap_or_else(|| PathBuf::from("/root"))
                .join(".quickstack")
        });
    base.join("cluster")
}

/// systemd unit directory.
pub fn systemd_dir() -> PathBuf {
    PathBuf::from("/etc/systemd/system")
}

/// Unit name for a component role.
pub fn unit_name(cluster: &str, node: &str, role: &str) -> String {
    format!("quickstack-{cluster}-{node}-{role}.service")
}

/// Render a path for embedding into generated artifacts (configs / units).
///
/// QuickStack runs on the operator's machine (possibly Windows) but emits
/// artifacts for Linux targets, so `\` separators are normalized to `/`.
pub fn unix(p: &std::path::Path) -> String {
    p.to_string_lossy().replace('\\', "/")
}
