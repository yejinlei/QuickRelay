//! Step 2a: component install into the versioned store.

use std::fs;
use std::io::Read;
use std::path::Path;

use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};

use crate::paths;

/// Valid component names we know how to orchestrate.
fn known_component(name: &str) -> Option<&'static str> {
    match name {
        "quickrelay" => Some("quickrelay"),
        "quickmeet" => Some("quickmeet"),
        "prometheus" => Some("prometheus"),
        "grafana" => Some("grafana"),
        _ => None,
    }
}

/// Install a component binary into `<root>/components/<name>/<version>/bin/`.
///
/// Source resolution (first match wins):
///   1. `--file <local>`        — copy from disk (offline / dev).
///   2. `--url <url>`           — download, verify sha256 if provided.
///   3. built-in release source — GitHub Releases placeholder.
pub fn install(name: &str, version: &str, file: Option<&Path>, url: Option<&str>, sha256: Option<&str>) -> Result<()> {
    let bin = known_component(name)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "unknown component '{name}': expected quickrelay, quickmeet, prometheus, or grafana"
            )
        })?;
    if version.trim().is_empty() {
        bail!("version must not be empty");
    }

    let dest_dir = paths::component_dir(bin, version);
    let bin_dir = dest_dir.join("bin");
    fs::create_dir_all(&bin_dir)
        .with_context(|| format!("create {}", bin_dir.display()))?;
    let dest = bin_dir.join(bin);

    let bytes: Vec<u8> = if let Some(local) = file {
        if !local.exists() {
            bail!("local file not found: {}", local.display());
        }
        fs::read(local).with_context(|| format!("read {}", local.display()))?
    } else if let Some(download_url) = url {
        download(download_url)?
    } else {
        let default_url = default_download_url(bin, version);
        eprintln!("no --url/--file given; using default source {default_url}");
        download(&default_url)?
    };

    if let Some(expected) = sha256 {
        let got = hex::encode(Sha256::digest(&bytes));
        if !got.eq_ignore_ascii_case(expected) {
            bail!("SHA-256 mismatch for {bin} {version}: expected {expected}, got {got}");
        }
    }

    fs::write(&dest, &bytes).with_context(|| format!("write {}", dest.display()))?;
    make_executable(&dest)?;

    // Update the `current/<name>` symlink.
    let cur = paths::current_dir();
    fs::create_dir_all(&cur).ok();
    let link = cur.join(bin);
    let _ = fs::remove_file(&link);
    #[cfg(unix)]
    std::os::unix::fs::symlink(&dest, &link)
        .with_context(|| format!("symlink {} -> {}", link.display(), dest.display()))?;

    println!("installed {bin} {version} -> {}", dest.display());
    println!("current -> {}", link.display());
    Ok(())
}

/// List installed component versions.
pub fn list() -> Result<()> {
    let comp_root = paths::root().join("components");
    if !comp_root.exists() {
        println!("no components installed under {}", comp_root.display());
        return Ok(());
    }
    for name in ["quickrelay", "quickmeet", "prometheus", "grafana"] {
        let dir = comp_root.join(name);
        if !dir.is_dir() {
            continue;
        }
        let mut versions: Vec<String> = fs::read_dir(&dir)?
            .filter_map(|e| e.ok())
            .filter(|e| e.path().is_dir())
            .filter_map(|e| e.file_name().into_string().ok())
            .collect();
        versions.sort();
        for v in versions {
            let bin = dir.join(&v).join("bin").join(name);
            let size = fs::metadata(&bin).map(|m| m.len()).unwrap_or(0);
            println!("{name:12} {v:12} {size:>10} bytes");
        }
    }
    Ok(())
}

fn make_executable(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(path)?.permissions();
        perms.set_mode(0o755);
        fs::set_permissions(path, perms)?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn download(url: &str) -> Result<Vec<u8>> {
    let agent = ureq::AgentBuilder::new().timeout(std::time::Duration::from_secs(120)).build();
    let resp = agent
        .get(url)
        .call()
        .with_context(|| format!("download {url}"))?;
    let mut buf = Vec::new();
    resp.into_reader()
        .take(512 * 1024 * 1024)
        .read_to_end(&mut buf)
        .context("read response body")?;
    Ok(buf)
}

/// Built-in default release source (GitHub Releases placeholder).
fn default_download_url(name: &str, version: &str) -> String {
    format!(
        "https://github.com/yejinlei/{}/releases/download/{}/{}-{}-x86_64-unknown-linux-gnu.tar.gz",
        capitalized(name),
        version,
        name,
        version
    )
}

fn capitalized(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
        None => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_components() {
        assert_eq!(known_component("quickrelay"), Some("quickrelay"));
        assert_eq!(known_component("quickmeet"), Some("quickmeet"));
        assert_eq!(known_component("prometheus"), Some("prometheus"));
        assert_eq!(known_component("grafana"), Some("grafana"));
        assert_eq!(known_component("foo"), None);
    }

    #[test]
    fn sha256_detects_mismatch() {
        let data = b"hello";
        let good = hex::encode(Sha256::digest(data));
        assert!(good.len() == 64);
        assert_ne!(good, hex::encode(Sha256::digest(b"world")));
    }
}
