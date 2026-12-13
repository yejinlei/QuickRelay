//! Deployment state — the idempotency core.
//!
//! Every cluster records what it deployed to `~/.quickstack/cluster/<name>/state.json`.
//! Re-running `deploy` only reconciles deltas instead of rebuilding.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::paths;

/// Persisted deployment record for one cluster.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ClusterState {
    pub cluster: String,
    /// ISO-8601 UTC timestamp of the last successful deploy.
    pub deployed_at: String,
    pub units: Vec<UnitRecord>,
}

/// One rendered + (optionally) started unit.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct UnitRecord {
    pub unit: String,
    pub node: String,
    pub role: String,
    pub binary: String,
    pub config: String,
    pub port: u16,
    pub started: bool,
    pub healthy: bool,
}

impl ClusterState {
    /// Find the state file for a cluster name.
    pub fn path(cluster: &str) -> PathBuf {
        paths::state_dir().join(cluster).join("state.json")
    }

    /// Load an existing state, or `None` if not yet deployed.
    pub fn load(cluster: &str) -> Result<Option<ClusterState>> {
        let p = Self::path(cluster);
        if !p.exists() {
            return Ok(None);
        }
        let raw = fs::read_to_string(&p).with_context(|| format!("read {}", p.display()))?;
        let s: ClusterState = serde_json::from_str(&raw).with_context(|| "parse state")?;
        Ok(Some(s))
    }

    /// Persist the state atomically (write tmp then rename).
    pub fn save(&self) -> Result<PathBuf> {
        let dir = paths::state_dir().join(&self.cluster);
        fs::create_dir_all(&dir)
            .with_context(|| format!("create {}", dir.display()))?;
        let p = Self::path(&self.cluster);
        let tmp = dir.join("state.json.tmp");
        let raw = serde_json::to_string_pretty(self)?;
        fs::write(&tmp, raw.as_bytes())?;
        fs::rename(&tmp, &p).with_context(|| format!("rename {} -> {}", tmp.display(), p.display()))?;
        Ok(p)
    }

    /// Delete the state directory for a cluster.
    pub fn remove(cluster: &str) -> Result<()> {
        let dir = paths::state_dir().join(cluster);
        if dir.exists() {
            fs::remove_dir_all(&dir).with_context(|| format!("remove {}", dir.display()))?;
        }
        Ok(())
    }

    /// Whether a given unit was already deployed.
    #[cfg(test)]
    pub fn has_unit(&self, unit: &str) -> bool {
        self.units.iter().any(|u| u.unit == unit)
    }
}

/// List deployed cluster names.
pub fn list_clusters() -> Result<Vec<String>> {
    let root = paths::state_dir();
    if !root.exists() {
        return Ok(Vec::new());
    }
    let mut names: Vec<String> = fs::read_dir(&root)?
        .filter_map(|e| e.ok())
        .filter(|e| e.path().is_dir())
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| root.join(n).join("state.json").exists())
        .collect();
    names.sort();
    Ok(names)
}

/// Resolve a cluster name: use the provided one, or the unique deployed cluster.
pub fn resolve_cluster(name: Option<&str>) -> Result<String> {
    if let Some(n) = name {
        if !n.is_empty() {
            return Ok(n.to_string());
        }
    }
    let clusters = list_clusters()?;
    match clusters.as_slice() {
        [single] => Ok(single.clone()),
        [] => anyhow::bail!("no cluster deployed; specify a name or run `cluster deploy` first"),
        _ => anyhow::bail!(
            "multiple clusters deployed ({}); specify one with `--name`",
            clusters.join(", ")
        ),
    }
}

/// Ensure a path's parent directory exists.
pub fn ensure_parent(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.exists() {
            fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_roundtrip() {
        let s = ClusterState {
            cluster: "t".into(),
            deployed_at: "now".into(),
            units: vec![UnitRecord {
                unit: "u".into(),
                node: "n".into(),
                role: "quickrelay".into(),
                binary: "b".into(),
                config: "c".into(),
                port: 3478,
                started: true,
                healthy: true,
            }],
        };
        let raw = serde_json::to_string(&s).unwrap();
        let back: ClusterState = serde_json::from_str(&raw).unwrap();
        assert_eq!(back.cluster, "t");
        assert!(back.has_unit("u"));
        assert!(!back.has_unit("v"));
    }
}
