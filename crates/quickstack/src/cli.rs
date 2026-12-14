//! CLI definition for QuickStack.

use clap::{Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(
    name = "quickstack",
    version,
    about = "One-click orchestrator for QuickRelay + QuickMeet (TiUP-style two-step install)"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Check prerequisites (curl, systemd, root, port availability).
    Doctor,
    /// Step 1: install the QuickStack orchestrator itself.
    Install,
    /// Step 2a: manage component binaries (quickrelay, quickmeet, prometheus, grafana).
    #[command(subcommand)]
    Component(ComponentCommand),
    /// Step 2b: deploy a cluster from a topology file.
    #[command(subcommand)]
    Cluster(ClusterCommand),
}

#[derive(Debug, Subcommand)]
pub enum ComponentCommand {
    /// Install a component binary into the versioned store.
    Install {
        /// Component name: `quickrelay`, `quickmeet`, `prometheus`, `grafana`, or `all`.
        name: String,
        /// Version tag, e.g. `v0.4.0`. Omit to install the latest release.
        #[arg(value_name = "VERSION")]
        version: Option<String>,
        /// Copy from a local file instead of downloading (offline / dev).
        #[arg(long)]
        file: Option<std::path::PathBuf>,
        /// Download URL. Falls back to the built-in release source.
        #[arg(long)]
        url: Option<String>,
        /// Expected SHA-256 hex digest. Strongly recommended.
        #[arg(long)]
        sha256: Option<String>,
    },
    /// List installed component versions.
    List,
}

#[derive(Debug, Subcommand)]
pub enum ClusterCommand {
    /// Render configs + systemd units from a topology and start the cluster.
    Deploy {
        /// Topology file (YAML/TOML).
        #[arg(short, long, default_value = "topology.yaml")]
        file: std::path::PathBuf,
        /// Render artifacts to stdout without writing files or starting units.
        #[arg(long)]
        dry_run: bool,
    },
    /// Show deployed cluster state.
    Status {
        /// Cluster name (defaults to the only deployed cluster).
        name: Option<String>,
    },
    /// Remove configs, units, and state for a cluster.
    Destroy {
        /// Cluster name (defaults to the only deployed cluster).
        name: Option<String>,
    },
}
