//! Step 2b: cluster lifecycle (deploy / status / destroy) + doctor / install.

use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};

use crate::paths;
use crate::render;
use crate::state::{ClusterState, UnitRecord, resolve_cluster};
use crate::topology::{Node, Topology};


/// Prerequisite check.
pub fn doctor() -> Result<()> {
    println!("QuickStack doctor");
    let mut ok = true;

    let has_curl = which("curl").is_some();
    println!("  curl    : {}", if has_curl { "ok" } else { "missing" });
    if !has_curl {
        ok = false;
    }

    #[cfg(unix)]
    let is_root = get_euid() == Some(0);
    #[cfg(not(unix))]
    let is_root = true;
    println!("  root    : {}", if is_root { "ok" } else { "not root (unit install needs root)" });

    let has_systemd = Path::new("/etc/systemd").exists();
    println!("  systemd : {}", if has_systemd { "ok" } else { "not found" });

    let ready = fs::read_dir(paths::systemd_dir()).is_ok();
    println!("  unit dir: {}", if ready { "writable" } else { "not accessible" });

    if !ok {
        anyhow::bail!("doctor found problems; fix before deploying");
    }
    Ok(())
}

/// Best-effort effective UID via `id -u` (avoids a libc dependency).
#[cfg(unix)]
fn get_euid() -> Option<u32> {
    let out = std::process::Command::new("id").arg("-u").output().ok()?;
    String::from_utf8_lossy(&out.stdout).trim().parse().ok()
}

/// Step 1: install the QuickStack orchestrator. In practice `install.sh` places
/// the binary; this command verifies the running binary is sane.
pub fn install_self() -> Result<()> {
    let exe = std::env::current_exe()?.file_name().unwrap_or_default().to_string_lossy().to_string();
    if !exe.starts_with("quickstack") {
        anyhow::bail!("expected to run the quickstack binary, found '{exe}'");
    }
    println!("quickstack orchestrator is installed at {}", std::env::current_exe()?.display());
    println!("  root : {}", paths::root().display());
    println!("  state: {}", paths::state_dir().display());
    println!("done. Next: `quickstack component install quickrelay <version>`");
    Ok(())
}

/// Render all artifacts for a cluster and (optionally) start the units.
pub fn cluster_deploy(topology_file: &Path, dry_run: bool) -> Result<()> {
    let topo = crate::topology::load(topology_file)?;
    if dry_run {
        return dry_run_deploy(&topo);
    }

    let mut state = match ClusterState::load(&topo.name)? {
        Some(existing) => existing,
        None => ClusterState { cluster: topo.name.clone(), deployed_at: String::new(), units: Vec::new() },
    };

    for node in &topo.nodes {
        if node.has_role("quickrelay") {
            let cfg = render::render_quickrelay_config(&topo, node)?;
            write_artifact(&cfg.path, &cfg.contents, dry_run)?;
        }
        if node.has_role("quickmeet") {
            for art in render::render_quickmeet_config(&topo, node)? {
                write_artifact(&art.path, &art.contents, dry_run)?;
            }
        }
        if node.has_role("prometheus") {
            let cfg = render::render_prometheus_config(&topo, node)?;
            write_artifact(&cfg.path, &cfg.contents, dry_run)?;
        }
        if node.has_role("grafana") {
            for art in render::render_grafana_config(&topo, node)? {
                write_artifact(&art.path, &art.contents, dry_run)?;
            }
            // Ship the bundled QuickRelay dashboard into the dashboards dir.
            let dash = paths::grafana_dashboard_dir().join("quickrelay-dashboard.json");
            write_artifact(&dash, render::QUICKRELAY_DASHBOARD_JSON, dry_run)?;
        }
    }

    let mut seen_units = std::collections::HashSet::new();
    for node in &topo.nodes {
        for role in &node.roles {
            let unit = paths::unit_name(&topo.name, &node.id, role);
            if !seen_units.insert(unit.clone()) {
                continue;
            }
            let art = render::render_systemd_unit(&topo, node, role)?;
            write_artifact(&art.path, &art.contents, dry_run)?;

            let started = if !topo.no_start {
                enable_and_start(&unit)?
            } else {
                false
            };
            let healthy = if started {
                probe_health(&topo, node, role)?
            } else {
                false
            };

            // Replace or append the unit record (idempotent reconciliation).
            let record = UnitRecord {
                unit: unit.clone(),
                node: node.id.clone(),
                role: role.to_string(),
                binary: paths::unix(&paths::current_dir().join(role)),
                config: match role.as_str() {
                    "quickrelay" => paths::unix(&paths::quickrelay_config()),
                    "quickmeet" => paths::unix(&paths::quickmeet_config_dir()),
                    "prometheus" => paths::unix(&paths::prometheus_config()),
                    "grafana" => paths::unix(&paths::grafana_config()),
                    _ => String::new(),
                },
                port: render::render_port(&topo, node, role),
                started,
                healthy,
            };
            if let Some(pos) = state.units.iter().position(|u| u.unit == unit) {
                state.units[pos] = record;
            } else {
                state.units.push(record);
            }
        }
    }

    state.deployed_at = now_iso();
    let path = state.save()?;
    println!("\ncluster '{}' deployed; state -> {}", topo.name, path.display());
    Ok(())
}

/// Render everything to stdout, write nothing, start nothing.
fn dry_run_deploy(topo: &Topology) -> Result<()> {
    println!("dry run: cluster '{}', {} node(s)", topo.name, topo.nodes.len());
    for node in &topo.nodes {
        if node.has_role("quickrelay") {
            let cfg = render::render_quickrelay_config(topo, node)?;
            println!("\n=== {} ===\n{}", paths::unix(&cfg.path), cfg.contents);
        }
        if node.has_role("quickmeet") {
            for art in render::render_quickmeet_config(topo, node)? {
                println!("\n=== {} ===\n{}", paths::unix(&art.path), art.contents);
            }
        }
        if node.has_role("prometheus") {
            let cfg = render::render_prometheus_config(topo, node)?;
            println!("\n=== {} ===\n{}", paths::unix(&cfg.path), cfg.contents);
        }
        if node.has_role("grafana") {
            for art in render::render_grafana_config(topo, node)? {
                println!("\n=== {} ===\n{}", paths::unix(&art.path), art.contents);
            }
            println!("\n=== {} ===\n(bundled dashboard, {} bytes)",
                paths::unix(&paths::grafana_dashboard_dir().join("quickrelay-dashboard.json")),
                render::QUICKRELAY_DASHBOARD_JSON.len());
        }
        for role in &node.roles {
            let art = render::render_systemd_unit(topo, node, role)?;
            println!("\n=== {} ===\n{}", paths::unix(&art.path), art.contents);
        }
    }
    Ok(())
}

/// Show deployed cluster state.
pub fn cluster_status(name: Option<&str>) -> Result<()> {
    let cluster = resolve_cluster(name)?;
    let state = ClusterState::load(&cluster)?
        .ok_or_else(|| anyhow::anyhow!("cluster '{cluster}' has no state; not deployed"))?;
    println!("cluster : {}", state.cluster);
    println!("deployed: {}", state.deployed_at);
    println!("{:<46} {:<12} {:<12} {:<10} {:<8} healthy", "unit", "node", "role", "port", "started");
    for u in &state.units {
        println!("{:<46} {:<12} {:<12} {:<10} {:<8} {}", u.unit, u.node, u.role, u.port, u.started, u.healthy);
    }
    Ok(())
}

/// Remove artifacts and state for a cluster.
pub fn cluster_destroy(name: Option<&str>) -> Result<()> {
    let cluster = resolve_cluster(name)?;
    let state = ClusterState::load(&cluster)?
        .ok_or_else(|| anyhow::anyhow!("cluster '{cluster}' has no state; nothing to destroy"))?;

    for u in &state.units {
        disable_and_stop(&u.unit)?;
        let unit_path = paths::systemd_dir().join(&u.unit);
        if unit_path.exists() {
            fs::remove_file(&unit_path).ok();
        }
    }
    // Reload systemd so removed units are dropped.
    reload_daemon();
    ClusterState::remove(&cluster)?;
    println!("cluster '{cluster}' destroyed ({} unit(s) removed)", state.units.len());
    Ok(())
}

fn write_artifact(path: &Path, contents: &str, dry_run: bool) -> Result<()> {
    if dry_run {
        return Ok(());
    }
    crate::state::ensure_parent(path)?;
    fs::write(path, contents.as_bytes())
        .with_context(|| format!("write {}", path.display()))?;
    Ok(())
}

fn enable_and_start(unit: &str) -> Result<bool> {
    if !Path::new("/etc/systemd").exists() {
        eprintln!("  systemd not present; skipping start for {unit}");
        return Ok(false);
    }
    if !run_ok("systemctl", &["daemon-reload"]) {
        eprintln!("  systemctl daemon-reload failed for {unit}");
        return Ok(false);
    }
    let _ = run_ok("systemctl", &["enable", "--now", unit]);
    Ok(run_ok("systemctl", &["is-active", "--quiet", unit]))
}

fn disable_and_stop(unit: &str) -> Result<bool> {
    if !Path::new("/etc/systemd").exists() {
        return Ok(false);
    }
    let _ = run_ok("systemctl", &["disable", "--now", unit]);
    Ok(run_ok("systemctl", &["daemon-reload"]))
}

fn run_ok(cmd: &str, args: &[&str]) -> bool {
    match std::process::Command::new(cmd).args(args).output() {
        Ok(o) => o.status.success(),
        Err(_) => false,
    }
}

fn reload_daemon() {
    if Path::new("/etc/systemd").exists() {
        let _ = run_ok("systemctl", &["daemon-reload"]);
    }
}

/// Probe a role's health endpoint until it answers 200 or the deadline expires.
fn probe_health(topo: &Topology, node: &Node, role: &str) -> Result<bool> {
    let url = render::health_url(topo, node, role)?;
    eprintln!("  probing {role}: {url}");
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Ok(resp) = ureq::get(&url).call() {
            if resp.status() == 200 {
                eprintln!("  {role} healthy");
                return Ok(true);
            }
        }
        if Instant::now() >= deadline {
            eprintln!("  {role} not healthy within 30s (unit may still be starting)");
            return Ok(false);
        }
        std::thread::sleep(Duration::from_millis(1000));
    }
}

/// Search a `PATH` value (colon-separated dirs) for `cmd`; returns its full path.
///
/// Splitting on `:` is the whole point — treating the whole PATH as one dir is
/// the bug that made `quickstack doctor` report `curl: missing` on real hosts.
fn which_in_path(path: &str, cmd: &str) -> Option<String> {
    for dir in path.split(':') {
        let cand = Path::new(dir).join(cmd);
        if cand.is_file() {
            return Some(cand.to_string_lossy().to_string());
        }
    }
    None
}

fn which(cmd: &str) -> Option<String> {
    std::env::var_os("PATH")
        .and_then(|v| which_in_path(&v.to_string_lossy(), cmd))
}

fn now_iso() -> String {
    use std::time::SystemTime;
    let secs = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let h = rem / 3600;
    let m = (rem % 3600) / 60;
    let s = rem % 60;
    format!("{}T{:02}:{:02}:{:02}Z (epoch {})", civil_iso_date(days), h, m, s, secs)
}

/// Convert days-since-epoch to a `YYYY-MM-DD` string (Howard Hinnant's civil_from_days).
fn civil_iso_date(z: u64) -> String {
    let z = z as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{:02}-{:02}", m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_date_known_points() {
        assert_eq!(civil_iso_date(0), "1970-01-01");
        // 2024-01-01 is day 19723.
        assert_eq!(civil_iso_date(19_723), "2024-01-01");
    }

    #[test]
    fn now_iso_is_parseable_shape() {
        let s = now_iso();
        assert!(s.contains("T"));
        assert!(s.contains("Z"));
    }

    #[test]
    #[cfg(unix)]
    fn which_in_path_splits_on_colon() {
        // Regression: the whole PATH used to be treated as a single directory,
        // so `doctor` reported `curl: missing` on hosts where curl was present.
        // Colon-separated PATH is Unix semantics; this test only runs on Unix.
        let dir = std::env::temp_dir().join("qs-which-test");
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("curl");
        std::fs::write(&exe, b"#!/bin/sh\n").unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let path = format!("/nonexistent:{}:/usr/bin", dir.to_string_lossy());
        let found = which_in_path(&path, "curl");
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(found.as_deref(), Some(exe.to_str().unwrap()));
    }
}
