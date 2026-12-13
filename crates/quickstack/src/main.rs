//! # QuickStack — TiUP-style one-click orchestrator
//!
//! Two-step install (mirrors TiUP):
//!   1. `quickstack install`      — install the orchestrator binary itself.
//!   2. `quickstack component install <name> <version>` — install a component
//!      (quickrelay / quickmeet) into a versioned store.
//!   3. `quickstack cluster deploy -f topology.yaml` — render configs +
//!      systemd units from a topology and bring the cluster up.
//!
//! QuickStack does NOT link against QuickRelay or QuickMeet crates. It only
//! orchestrates their prebuilt binaries, keeping the two workspaces decoupled.

mod cli;
mod component;
mod deploy;
mod paths;
mod render;
mod state;
mod topology;

use anyhow::Result;
use clap::Parser;

fn main() -> Result<()> {
    let cmd = cli::Cli::parse();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    match cmd.command {
        cli::Command::Doctor => {
            deploy::doctor()?;
        }
        cli::Command::Install => {
            deploy::install_self()?;
        }
        cli::Command::Component(sub) => match sub {
            cli::ComponentCommand::Install {
                name,
                version,
                file,
                url,
                sha256,
            } => component::install(
                &name,
                version.as_deref().unwrap_or(""),
                file.as_deref(),
                url.as_deref(),
                sha256.as_deref(),
            )?,
            cli::ComponentCommand::List => component::list()?,
        },
        cli::Command::Cluster(sub) => match sub {
            cli::ClusterCommand::Deploy { file, dry_run } => {
                deploy::cluster_deploy(&file, dry_run)?
            }
            cli::ClusterCommand::Status { name } => deploy::cluster_status(name.as_deref())?,
            cli::ClusterCommand::Destroy { name } => deploy::cluster_destroy(name.as_deref())?,
        },
    }
    Ok(())
}
