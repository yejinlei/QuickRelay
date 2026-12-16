//! Step 2a: component install into the versioned store.
//!
//! Each component is released as a gzip tarball with a **versioned top-level
//! directory**, from which we extract the binary (and, for QuickMeet, the
//! web/config assets) into `<root>/components/<name>/<version>/bin/`.
//!
//! Release sources differ per component:
//!   * `quickrelay` — `yejinlei/QuickRelay` GitHub Releases
//!   * `quickmeet`  — `yejinlei/QuickMeet` GitHub Releases (binary is `qm-demo`)
//!   * `prometheus` — `prometheus/prometheus` GitHub Releases
//!   * `grafana`    — `dl.grafana.com/oss/release/` (no GitHub tarball asset;
//!     version from `grafana.com/api/grafana/versions/stable`)

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};

use crate::paths;

/// Per-component release metadata: how to resolve "latest", where to download,
/// and where the binary (plus any assets) lives inside the tarball.
struct ComponentSpec {
    /// Binary name placed in `<root>/components/<name>/<ver>/bin/`.
    bin: &'static str,
    /// Directory name the component lands in under `<root>/components/`.
    dir_name: &'static str,
    /// GitHub repo (`owner/repo`) for the GitHub-hosted components. `None`
    /// for Grafana, which uses dl.grafana.com instead.
    repo: Option<&'static str>,
}

impl ComponentSpec {
    /// True if this component ships extra assets (config/web) in the tarball
    /// that must be copied next to the binary.
    fn has_assets(&self) -> bool {
        matches!(self.dir_name, "quickmeet")
    }
}

fn known_component(name: &str) -> Option<&'static ComponentSpec> {
    match name {
        "quickrelay" => Some(&ComponentSpec {
            bin: "quickrelay",
            dir_name: "quickrelay",
            repo: Some("yejinlei/QuickRelay"),
        }),
        "quickmeet" => Some(&ComponentSpec {
            bin: "qm-demo",
            dir_name: "quickmeet",
            repo: Some("yejinlei/QuickMeet"),
        }),
        "quickmedia" => Some(&ComponentSpec {
            bin: "quickmedia",
            dir_name: "quickmedia",
            repo: Some("yejinlei/QuickMedia"),
        }),
        "prometheus" => Some(&ComponentSpec {
            bin: "prometheus",
            dir_name: "prometheus",
            repo: Some("prometheus/prometheus"),
        }),
        "grafana" => Some(&ComponentSpec {
            bin: "grafana",
            dir_name: "grafana",
            repo: None,
        }),
        _ => None,
    }
}

/// All supported component names, in install order.
pub const ALL_COMPONENTS: [&str; 4] = ["quickrelay", "quickmeet", "prometheus", "grafana"];

/// Install a component into `<root>/components/<name>/<version>/bin/`.
///
/// `version` may be empty, in which case the newest release is resolved
/// automatically (per-component). Source resolution (first match wins):
///   1. `--file <local>`        — copy from disk (offline / dev).
///   2. `--url <url>`           — download, verify sha256 if provided.
///   3. built-in release source — per-component GitHub/dlfiles URL.
///
/// `name` may be `all`, which installs every component at its latest release
/// (the four components have independent version tags, so a single version
/// argument does not apply).
pub fn install(name: &str, version: &str, file: Option<&Path>, url: Option<&str>, sha256: Option<&str>) -> Result<()> {
    if name == "all" {
        if file.is_some() || url.is_some() || sha256.is_some() {
            bail!("`component install all` always fetches the latest release; --file/--url/--sha256 apply to a single component");
        }
        if !version.trim().is_empty() {
            eprintln!("warning: `component install all` ignores the version argument; installing latest for each");
        }
        for n in ALL_COMPONENTS {
            install(n, "", None, None, None)?;
        }
        return Ok(());
    }

    let spec = known_component(name)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "unknown component '{name}': expected quickrelay, quickmeet, quickmedia, prometheus, grafana, or all"
            )
        })?;

    let version = if version.trim().is_empty() {
        let v = resolve_latest(name)?;
        eprintln!("resolved latest {name} = {v}");
        v
    } else {
        version.to_string()
    };

    let dest_dir = paths::component_dir(spec.dir_name, &version);
    let bin_dir = dest_dir.join("bin");
    fs::create_dir_all(&bin_dir)
        .with_context(|| format!("create {}", bin_dir.display()))?;
    let dest = bin_dir.join(spec.bin);

    // QuickMeet ships `web/` + `config/` next to the binary; they must live
    // beside the binary so the running process can find them.
    let asset_dir = dest_dir.join("assets");

    let archive: Option<Vec<u8>> = if let Some(local) = file {
        if !local.exists() {
            bail!("local file not found: {}", local.display());
        }
        let bytes = fs::read(local).with_context(|| format!("read {}", local.display()))?;
        // A `--file` may be either a pre-extracted binary or a tarball.
        if is_tarball(&bytes) {
            Some(bytes)
        } else {
            write_binary(&dest, &bytes)?;
            None
        }
    } else if let Some(download_url) = url {
        Some(download(download_url)?)
    } else {
        let (download_url, default_sha) = default_source(spec, &version)?;
        eprintln!("no --url/--file given; using default source {download_url}");
        let bytes = download(&download_url)?;
        verify_sha(&bytes, sha256.or(default_sha.as_deref()))?;
        Some(bytes)
    };

    if let Some(archive) = archive {
        verify_sha(&archive, sha256)?;
        extract_binary(&archive, &dest)?;
        if spec.has_assets() {
            extract_assets(&archive, &asset_dir)?;
        }
    }

    make_executable(&dest)?;

    // Update the `current/<dir_name>` symlink.
    let cur = paths::current_dir();
    fs::create_dir_all(&cur).ok();
    let link = cur.join(spec.dir_name);
    let _ = fs::remove_file(&link);
    #[cfg(unix)]
    std::os::unix::fs::symlink(&dest, &link)
        .with_context(|| format!("symlink {} -> {}", link.display(), dest.display()))?;

    println!("installed {name} {version} -> {}", dest.display());
    if spec.has_assets() {
        println!("assets -> {}", asset_dir.display());
    }
    println!("current -> {}", link.display());
    Ok(())
}

fn write_binary(dest: &Path, bytes: &[u8]) -> Result<()> {
    fs::write(dest, bytes).with_context(|| format!("write {}", dest.display()))?;
    Ok(())
}

fn verify_sha(bytes: &[u8], expected: Option<&str>) -> Result<()> {
    let Some(expected) = expected else {
        return Ok(());
    };
    let got = hex::encode(Sha256::digest(bytes));
    if !got.eq_ignore_ascii_case(expected) {
        bail!("SHA-256 mismatch: expected {expected}, got {got}");
    }
    Ok(())
}

/// Heuristic: gzip magic (1f 8b) means the file is a tarball, not a binary.
fn is_tarball(bytes: &[u8]) -> bool {
    bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b
}

/// Resolve the newest release version for a component.
pub fn resolve_latest(name: &str) -> Result<String> {
    let spec = known_component(name)
        .ok_or_else(|| anyhow::anyhow!("unknown component '{name}'"))?;

    if let Some(repo) = spec.repo {
        let api = format!("https://api.github.com/repos/{repo}/releases/latest");
        let body = http_get(&api)?;
        parse_json_field(&body, "tag_name")
            .filter(|t| !t.is_empty())
            .ok_or_else(|| anyhow::anyhow!("no tag_name in {api}"))
    } else {
        // Grafana: version from grafana.com stable channel; tarball from
        // dl.grafana.com (see default_source).
        let api = "https://grafana.com/api/grafana/versions/stable";
        let body = http_get(api)?;
        parse_json_field(&body, "version")
            .filter(|t| !t.is_empty())
            .ok_or_else(|| anyhow::anyhow!("no version in {api}"))
    }
}

/// Build the default download URL (+ expected sha256 if known) for a version.
fn default_source(spec: &ComponentSpec, version: &str) -> Result<(String, Option<String>)> {
    let tgt = target();
    if let Some(repo) = spec.repo {
        // Asset naming differs by repo. quickrelay/quickmeet (yejinlei repos)
        // keep the leading 'v' in the file name (quickrelay-v0.4.0-...tar.gz);
        // prometheus strips it (prometheus-3.17.0.linux-amd64.tar.gz).
        let file_ver = match spec.dir_name {
            "prometheus" => version.trim_start_matches('v').to_string(),
            _ => version.to_string(),
        };
        let asset = match spec.dir_name {
            "quickrelay" | "quickmeet" | "quickmedia" => {
                format!("{}-{}-{}.tar.gz", spec.dir_name, file_ver, tgt)
            }
            "prometheus" => format!("prometheus-{}.linux-amd64.tar.gz", file_ver),
            _ => format!("{}-{}.linux-amd64.tar.gz", spec.dir_name, file_ver),
        };
        let url = format!("https://github.com/{repo}/releases/download/{version}/{asset}");
        let sha_url = format!("{url}.sha256");
        let sha = http_get(&sha_url).ok().and_then(|b| {
            b.lines().next().map(|l| l.split_whitespace().next().unwrap_or("").to_string())
        });
        Ok((url, sha))
    } else {
        // Grafana: dl.grafana.com OSS tarball.
        let file_ver = version.trim_start_matches('v');
        let url = format!(
            "https://dl.grafana.com/oss/release/grafana-{file_ver}.linux-amd64.tar.gz"
        );
        Ok((url, None))
    }
}

/// Linux target triple for the default binary (quickstack is Linux-only).
fn target() -> &'static str {
    // We only package x86_64 for the quickstack orchestrator; the component
    // assets mirror release.yml's primary Linux target.
    "x86_64-unknown-linux-gnu"
}

/// Download a URL into memory (with redirects), returning the body.
fn http_get(url: &str) -> Result<String> {
    let agent = ureq::AgentBuilder::new().timeout(std::time::Duration::from_secs(60)).build();
    let body = agent.get(url).call().with_context(|| format!("GET {url}"))?
        .into_string()
        .with_context(|| format!("read body of {url}"))?;
    Ok(body)
}

/// Extract `"<field>": "value"` from a JSON body without a serde dependency.
fn parse_json_field(body: &str, field: &str) -> Option<String> {
    let needle = format!("\"{field}\"");
    let start = body.find(&needle)? + needle.len();
    let rest = &body[start..];
    let colon = rest.find(':')? + 1;
    let rest = &rest[colon..];
    let quote_start = rest.find('"')? + 1;
    let rest = &rest[quote_start..];
    let quote_end = rest.find('"')?;
    Some(rest[..quote_end].to_string())
}

fn download(url: &str) -> Result<Vec<u8>> {
    // Large component tarballs (grafana ~500 MB) over slow links need a
    // generous overall timeout; 120s can be exceeded on congested CDNs.
    let agent = ureq::AgentBuilder::new()
        .timeout(std::time::Duration::from_secs(600))
        .build();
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

/// Extract the binary from a gzip tarball into `dest`.
///
/// The tarball has a versioned top-level directory (e.g.
/// `quickrelay-v0.4.0-x86_64-unknown-linux-gnu/quickrelay`); we find the entry
/// whose file name equals the component binary and whose path is not a
/// directory.
fn extract_binary(archive: &[u8], dest: &Path) -> Result<()> {
    let gz = flate2::read::GzDecoder::new(archive);
    let mut tar = tar::Archive::new(gz);
    let mut found = false;

    for entry in tar.entries().context("read tarball entries")? {
        let mut entry = entry.context("read tarball entry")?;
        let path = entry.path().context("entry path")?.to_path_buf();
        let fname = path.file_name().and_then(|f| f.to_str()).unwrap_or("");
        let is_binary = fname == dest.file_name().and_then(|f| f.to_str()).unwrap_or("");
        if is_binary && entry.header().entry_type().is_file() {
            let mut out = fs::File::create(dest)
                .with_context(|| format!("create {}", dest.display()))?;
            std::io::copy(&mut entry, &mut out)
                .with_context(|| format!("extract {} -> {}", path.display(), dest.display()))?;
            found = true;
            break;
        }
    }

    if !found {
        bail!("no binary '{}' found in tarball", dest.display());
    }
    Ok(())
}

/// Copy all non-binary entries (config/web/README...) into `dest_dir`,
/// preserving the relative path beneath the versioned top-level dir.
fn extract_assets(archive: &[u8], dest_dir: &Path) -> Result<()> {
    let gz = flate2::read::GzDecoder::new(archive);
    let mut tar = tar::Archive::new(gz);
    fs::create_dir_all(dest_dir)?;

    for entry in tar.entries().context("read tarball entries")? {
        let mut entry = entry.context("read tarball entry")?;
        let path = entry.path().context("entry path")?.to_path_buf();

        // Skip the versioned top-level directory itself; strip its first
        // component so `quickmeet-v0.1.0-x86_64.../config/default.toml`
        // becomes `assets/config/default.toml`.
        let rel: PathBuf = path.iter().skip(1).collect();
        if rel.as_os_str().is_empty() {
            continue;
        }
        let out = dest_dir.join(&rel);
        if entry.header().entry_type().is_dir() {
            fs::create_dir_all(&out)?;
        } else if entry.header().entry_type().is_file() {
            if let Some(parent) = out.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut f = fs::File::create(&out)
                .with_context(|| format!("create {}", out.display()))?;
            std::io::copy(&mut entry, &mut f)
                .with_context(|| format!("extract {} -> {}", path.display(), out.display()))?;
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

/// List installed component versions.
pub fn list() -> Result<()> {
    let comp_root = paths::root().join("components");
    if !comp_root.exists() {
        println!("no components installed under {}", comp_root.display());
        return Ok(());
    }
    for name in ALL_COMPONENTS {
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
            let spec = known_component(name);
            let bin = dir.join(&v).join("bin").join(spec.map(|s| s.bin).unwrap_or(name));
            let size = fs::metadata(&bin).map(|m| m.len()).unwrap_or(0);
            println!("{name:12} {v:12} {size:>10} bytes");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_components() {
        assert_eq!(known_component("quickrelay").map(|s| s.dir_name), Some("quickrelay"));
        assert_eq!(known_component("quickmeet").map(|s| s.dir_name), Some("quickmeet"));
        assert_eq!(known_component("prometheus").map(|s| s.dir_name), Some("prometheus"));
        assert_eq!(known_component("grafana").map(|s| s.dir_name), Some("grafana"));
        assert!(known_component("foo").is_none());
    }

    #[test]
    fn all_components_covers_every_known() {
        assert_eq!(ALL_COMPONENTS.len(), 4);
        for n in ALL_COMPONENTS {
            assert!(known_component(n).is_some(), "{n} should be known");
        }
    }

    #[test]
    fn quickmeet_binary_is_qm_demo() {
        assert_eq!(known_component("quickmeet").unwrap().bin, "qm-demo");
    }

    #[test]
    fn only_quickmeet_has_assets() {
        assert!(known_component("quickmeet").unwrap().has_assets());
        assert!(!known_component("quickrelay").unwrap().has_assets());
        assert!(!known_component("prometheus").unwrap().has_assets());
        assert!(!known_component("grafana").unwrap().has_assets());
    }

    #[test]
    fn sha256_detects_mismatch() {
        let data = b"hello";
        let good = hex::encode(Sha256::digest(data));
        assert!(good.len() == 64);
        assert_ne!(good, hex::encode(Sha256::digest(b"world")));
    }

    #[test]
    fn is_tarball_magic() {
        assert!(is_tarball(&[0x1f, 0x8b, 0x08]));
        assert!(!is_tarball(&[0x7f, 0x45, 0x4c]));
        assert!(!is_tarball(&[]));
    }

    #[test]
    fn parse_json_field_basic() {
        let body = r#"{"tag_name": "v0.4.0", "id": 1}"#;
        assert_eq!(parse_json_field(body, "tag_name").as_deref(), Some("v0.4.0"));
    }

    #[test]
    fn parse_json_field_missing() {
        assert_eq!(parse_json_field(r#"{"id": 1}"#, "tag_name"), None);
    }

    #[test]
    fn asset_names_keep_or_strip_v() {
        let relay = known_component("quickrelay").unwrap();
        let meet = known_component("quickmeet").unwrap();
        let prom = known_component("prometheus").unwrap();
        // yejinlei repos keep the leading 'v' in the asset file name.
        assert_eq!(
            default_source(relay, "v0.4.0").unwrap().0,
            "https://github.com/yejinlei/QuickRelay/releases/download/v0.4.0/quickrelay-v0.4.0-x86_64-unknown-linux-gnu.tar.gz"
        );
        assert_eq!(
            default_source(meet, "v0.1.0").unwrap().0,
            "https://github.com/yejinlei/QuickMeet/releases/download/v0.1.0/quickmeet-v0.1.0-x86_64-unknown-linux-gnu.tar.gz"
        );
        // prometheus strips the leading 'v' (prometheus-3.17.0.linux-amd64.tar.gz).
        assert_eq!(
            default_source(prom, "v3.17.0").unwrap().0,
            "https://github.com/prometheus/prometheus/releases/download/v3.17.0/prometheus-3.17.0.linux-amd64.tar.gz"
        );
        // grafana: version has no leading 'v' already; tarball from dl.grafana.com.
        let graf = known_component("grafana").unwrap();
        assert_eq!(
            default_source(graf, "13.4.0").unwrap().0,
            "https://dl.grafana.com/oss/release/grafana-13.4.0.linux-amd64.tar.gz"
        );
    }
}
