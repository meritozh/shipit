use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};

use crate::config::Config;

pub fn ensure_nsh(root: &Path) -> Result<()> {
    if has_nsh(root) {
        Ok(())
    } else {
        bail!(
            "unsupported app in {}: only NSH apps (with nsh.json or nsh-* Cargo dependency) are supported.",
            root.display()
        )
    }
}

pub fn resolve_config(root: &Path, team_id: &str) -> Result<Config> {
    ensure_nsh(root)?;
    resolve_nsh(root, team_id)
}

/// Detect the NSH CLI release tag (e.g. `v0.8.0` or `nightly`) that matches
/// the `nsh-core` / `nsh-base` crate pinned by this repository.
///
/// Prefers `Cargo.lock` (exact locked registry version) and falls back to
/// `Cargo.toml` version requirements. Returns `None` for pure TSX apps or
/// non-registry (git/path) NSH dependencies.
pub fn detect_nsh_version(root: &Path) -> Option<String> {
    let dirs = nsh_cargo_dirs(root);

    for lock in find_nsh_lockfiles(root, &dirs) {
        if let Some(tag) = nsh_version_from_lockfile(&lock) {
            return Some(tag);
        }
    }

    for manifest in find_nsh_manifests(root, &dirs) {
        if let Some(tag) = nsh_version_from_manifest(&manifest) {
            return Some(tag);
        }
    }

    None
}

fn nsh_cargo_dirs(root: &Path) -> Vec<PathBuf> {
    let mut dirs = vec![root.to_path_buf()];
    let nsh_json_path = root.join("nsh.json");
    if let Ok(text) = fs::read_to_string(&nsh_json_path) {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&text) {
            match val.get("rust") {
                Some(serde_json::Value::String(s)) => dirs.push(root.join(s)),
                Some(serde_json::Value::Array(arr)) => {
                    for item in arr {
                        if let Some(s) = item.as_str() {
                            dirs.push(root.join(s));
                        }
                    }
                }
                _ => {}
            }
            if let Some(deps) = val.get("dependencies").and_then(|v| v.as_object()) {
                for dep in deps.values() {
                    let path_str = dep
                        .as_str()
                        .and_then(|s| s.strip_prefix("path:").or(Some(s)))
                        .or_else(|| dep.get("path").and_then(|p| p.as_str()));
                    if let Some(p) = path_str {
                        let candidate = root.join(p);
                        if candidate.is_dir() {
                            dirs.push(candidate);
                        }
                    }
                }
            }
        }
    }
    dirs
}

fn find_nsh_lockfiles(root: &Path, dirs: &[PathBuf]) -> Vec<PathBuf> {
    let mut locks = Vec::new();
    let mut push_unique = |p: PathBuf| {
        if p.is_file() && !locks.contains(&p) {
            locks.push(p);
        }
    };
    push_unique(root.join("Cargo.lock"));
    for dir in dirs {
        let mut cur = dir.as_path();
        loop {
            push_unique(cur.join("Cargo.lock"));
            if cur == root {
                break;
            }
            match cur.parent() {
                Some(parent) if parent.starts_with(root) => cur = parent,
                _ => break,
            }
        }
    }
    locks
}

fn find_nsh_manifests(root: &Path, dirs: &[PathBuf]) -> Vec<PathBuf> {
    let mut manifests = Vec::new();
    let mut push_unique = |p: PathBuf| {
        if p.is_file() && !manifests.contains(&p) {
            manifests.push(p);
        }
    };
    for dir in dirs {
        push_unique(dir.join("Cargo.toml"));
    }
    for path in walk_cargo_tomls(root, 3) {
        push_unique(path);
    }
    manifests
}

fn nsh_version_from_lockfile(path: &Path) -> Option<String> {
    let text = fs::read_to_string(path).ok()?;
    let doc: toml::Value = toml::from_str(&text).ok()?;
    let packages = doc.get("package")?.as_array()?;

    for target_name in ["nsh-core", "nsh-base"] {
        let mut best_release: Option<(u64, u64, u64)> = None;
        let mut saw_nightly = false;

        for pkg in packages {
            if pkg.get("name").and_then(|v| v.as_str()) != Some(target_name) {
                continue;
            }
            let Some(source) = pkg.get("source").and_then(|v| v.as_str()) else {
                continue;
            };
            if !source.starts_with("registry+") && !source.starts_with("sparse+") {
                continue;
            }
            let Some(ver) = pkg.get("version").and_then(|v| v.as_str()) else {
                continue;
            };
            if ver.ends_with("-nightly") {
                saw_nightly = true;
            } else if let Some(triple) = parse_exact_triple(ver) {
                if best_release.is_none_or(|b| triple > b) {
                    best_release = Some(triple);
                }
            }
        }

        if let Some((maj, min, pat)) = best_release {
            return Some(format!("v{maj}.{min}.{pat}"));
        }
        if saw_nightly {
            return Some("nightly".to_string());
        }
    }

    None
}

fn nsh_version_from_manifest(path: &Path) -> Option<String> {
    let text = fs::read_to_string(path).ok()?;
    let doc: toml::Value = toml::from_str(&text).ok()?;

    let mut tables = Vec::new();
    if let Some(t) = doc.get("dependencies").and_then(|v| v.as_table()) {
        tables.push(t);
    }
    if let Some(t) = doc
        .get("workspace")
        .and_then(|w| w.get("dependencies"))
        .and_then(|v| v.as_table())
    {
        tables.push(t);
    }
    if let Some(targets) = doc.get("target").and_then(|v| v.as_table()) {
        for target_val in targets.values() {
            if let Some(t) = target_val.get("dependencies").and_then(|v| v.as_table()) {
                tables.push(t);
            }
        }
    }

    for target_name in ["nsh-core", "nsh-base"] {
        for table in &tables {
            let Some(dep) = table.get(target_name) else {
                continue;
            };
            let req = match dep {
                toml::Value::String(s) => s.as_str(),
                toml::Value::Table(t) => {
                    if t.contains_key("path") || t.contains_key("git") {
                        continue;
                    }
                    match t.get("version").and_then(|v| v.as_str()) {
                        Some(s) => s,
                        None => continue,
                    }
                }
                _ => continue,
            };
            if let Some(tag) = nsh_tag_from_version_req(req) {
                return Some(tag);
            }
        }
    }

    None
}

fn parse_exact_triple(ver: &str) -> Option<(u64, u64, u64)> {
    let core = ver.split('+').next()?;
    if core.contains('-') {
        return None;
    }
    let mut parts = core.split('.');
    let maj = parts.next()?.parse::<u64>().ok()?;
    let min = parts.next()?.parse::<u64>().ok()?;
    let pat = parts.next()?.parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((maj, min, pat))
}

fn nsh_tag_from_version_req(req: &str) -> Option<String> {
    let first = req.split(',').next()?.trim();
    let stripped = first
        .trim_start_matches(['=', '^', '~', '>', '<', ' '])
        .trim();
    if stripped.ends_with("-nightly") {
        return Some("nightly".to_string());
    }
    if let Some((maj, min, pat)) = parse_exact_triple(stripped) {
        return Some(format!("v{maj}.{min}.{pat}"));
    }
    // Major.minor requirement (e.g. "0.8" or "^0.8"): pin to v0.8.0, which is
    // guaranteed to exist and satisfies ^0.8.
    let core = stripped.split('+').next()?;
    if core.contains('-') {
        return None;
    }
    let mut parts = core.split('.');
    let maj = parts.next()?.parse::<u64>().ok()?;
    let min = parts.next()?.parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some(format!("v{maj}.{min}.0"))
}

fn has_nsh(root: &Path) -> bool {
    if root.join("nsh.json").is_file() {
        return true;
    }
    cargo_mentions_nsh(&root.join("Cargo.toml"))
        || walk_cargo_tomls(root, 3)
            .iter()
            .any(|p| cargo_mentions_nsh(p))
}

fn cargo_mentions_nsh(path: &Path) -> bool {
    fs::read_to_string(path)
        .map(|text| {
            text.lines().any(|line| {
                let line = line.trim();
                !line.starts_with('#')
                    && (line.starts_with("nsh-core")
                        || line.starts_with("nsh-base")
                        || line.starts_with("nsh-app")
                        || line.starts_with("nsh =")
                        || line.contains("nsh-core ="))
            })
        })
        .unwrap_or(false)
}

fn skip_dir(name: &std::ffi::OsStr) -> bool {
    name == "target"
        || name == ".git"
        || name == ".delta"
        || name == ".nsh"
        || name == "node_modules"
        || name == "build"
        || name == "Pods"
        || name.to_str().is_some_and(|s| s.ends_with(".app"))
}

fn walk_cargo_tomls(root: &Path, depth: usize) -> Vec<PathBuf> {
    let mut out = Vec::new();
    fn rec(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
        if depth == 0 {
            return;
        }
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name();
            if skip_dir(&name) {
                continue;
            }
            if path.is_dir() {
                rec(&path, depth - 1, out);
            } else if name == "Cargo.toml" {
                out.push(path);
            }
        }
    }
    rec(root, depth, &mut out);
    out.sort();
    out
}

struct CargoMeta {
    bin: String,
    product_name: Option<String>,
    bundle_id: Option<String>,
    version: Option<String>,
    version_manifest: PathBuf,
}

fn read_cargo_meta(root: &Path) -> Result<CargoMeta> {
    let root_cargo = root.join("Cargo.toml");
    let member_cargo = walk_cargo_tomls(root, 4)
        .into_iter()
        .find(|p| *p != root_cargo && cargo_mentions_nsh(p));

    let app_cargo = match member_cargo {
        Some(ref p) => p.clone(),
        None if root_cargo.is_file() => root_cargo.clone(),
        None => bail!("could not find Cargo.toml in {}", root.display()),
    };

    let app_text = fs::read_to_string(&app_cargo)
        .with_context(|| format!("failed to read {}", app_cargo.display()))?;
    let app_doc: toml::Value = toml::from_str(&app_text)
        .with_context(|| format!("invalid Cargo.toml at {}", app_cargo.display()))?;

    let root_doc: Option<toml::Value> = if root_cargo.is_file() {
        let text = fs::read_to_string(&root_cargo)
            .with_context(|| format!("failed to read {}", root_cargo.display()))?;
        Some(
            toml::from_str(&text)
                .with_context(|| format!("invalid Cargo.toml at {}", root_cargo.display()))?,
        )
    } else {
        None
    };

    let pkg_name = app_doc
        .get("package")
        .and_then(|p| p.get("name"))
        .and_then(|n| n.as_str())
        .map(|s| s.to_string());

    let bin = app_doc
        .get("bin")
        .and_then(|b| b.as_array())
        .and_then(|arr| arr.first())
        .and_then(|entry| entry.get("name"))
        .and_then(|n| n.as_str())
        .map(|s| s.to_string())
        .or_else(|| pkg_name.clone())
        .or_else(|| {
            root.file_name()
                .and_then(|n| n.to_str())
                .map(|s| s.to_string())
        })
        .unwrap_or_else(|| "app".to_string());

    let ship_meta = app_doc
        .get("package")
        .and_then(|p| p.get("metadata"))
        .and_then(|m| m.get("apple-ship"));
    let product_name = ship_meta
        .and_then(|m| m.get("product_name"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let bundle_id = ship_meta
        .and_then(|m| m.get("bundle_id"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    let app_version = app_doc
        .get("package")
        .and_then(|p| p.get("version"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    let root_workspace_version = root_doc
        .as_ref()
        .and_then(|d| d.get("workspace"))
        .and_then(|w| w.get("package"))
        .and_then(|p| p.get("version"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    let root_pkg_version = root_doc
        .as_ref()
        .and_then(|d| d.get("package"))
        .and_then(|p| p.get("version"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    let (version, version_manifest) = if let Some(v) = app_version {
        (Some(v), app_cargo.clone())
    } else if let Some(v) = root_workspace_version {
        (Some(v), root_cargo.clone())
    } else if let Some(v) = root_pkg_version {
        (Some(v), root_cargo.clone())
    } else {
        (None, app_cargo.clone())
    };

    Ok(CargoMeta {
        bin,
        product_name,
        bundle_id,
        version,
        version_manifest,
    })
}

fn sanitize_bundle_component(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('-');
    if trimmed.is_empty() {
        "app".to_string()
    } else {
        trimmed.to_string()
    }
}

fn resolve_nsh(root: &Path, team_id: &str) -> Result<Config> {
    let nsh_json_path = root.join("nsh.json");
    let nsh_json: Option<serde_json::Value> = if nsh_json_path.is_file() {
        let text = fs::read_to_string(&nsh_json_path)
            .with_context(|| format!("failed to read {}", nsh_json_path.display()))?;
        Some(
            serde_json::from_str(&text)
                .with_context(|| format!("invalid nsh.json at {}", nsh_json_path.display()))?,
        )
    } else {
        None
    };

    let rust_root = nsh_json
        .as_ref()
        .and_then(|v| v.get("rust"))
        .and_then(|v| v.as_str())
        .map(|s| root.join(s))
        .unwrap_or_else(|| root.to_path_buf());

    let cargo_meta = read_cargo_meta_optional(&rust_root, root)?;

    let product_name = nsh_json
        .as_ref()
        .and_then(|v| v.get("name"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .or_else(|| cargo_meta.as_ref().and_then(|c| c.product_name.clone()))
        .or_else(|| cargo_meta.as_ref().map(|c| c.bin.clone()))
        .or_else(|| {
            root.file_name()
                .and_then(|n| n.to_str())
                .map(|s| s.to_string())
        })
        .unwrap_or_else(|| "App".to_string());

    let bundle_id = nsh_json
        .as_ref()
        .and_then(|v| v.get("id"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .or_else(|| cargo_meta.as_ref().and_then(|c| c.bundle_id.clone()))
        .unwrap_or_else(|| format!("com.{}.app", sanitize_bundle_component(&product_name)));

    let version = cargo_meta
        .as_ref()
        .and_then(|c| c.version.clone())
        .or_else(|| {
            nsh_json
                .as_ref()
                .and_then(|v| v.get("version"))
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
        })
        .unwrap_or_else(|| "0.0.0".to_string());

    let build = nsh_json
        .as_ref()
        .and_then(|v| v.get("build"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0);

    let entitlements = root.join("packaging/developer-id.entitlements");
    let entitlements = entitlements.is_file().then(|| rel(root, &entitlements));

    let updater = nsh_json
        .as_ref()
        .and_then(|v| v.get("updater"))
        .filter(|v| v.is_object());
    let has_updater = updater.is_some();
    let updater_github = updater
        .and_then(|u| u.get("github"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    Ok(Config {
        team_id: team_id.to_string(),
        bundle_id,
        product_name,
        version,
        build,
        nsh_json: nsh_json_path.is_file().then(|| rel(root, &nsh_json_path)),
        cargo_toml: cargo_meta
            .as_ref()
            .filter(|c| c.version.is_some())
            .map(|c| rel(root, &c.version_manifest)),
        entitlements,
        has_updater,
        updater_github,
    })
}

fn read_cargo_meta_optional(rust_root: &Path, repo_root: &Path) -> Result<Option<CargoMeta>> {
    if rust_root.join("Cargo.toml").is_file() {
        return Ok(Some(read_cargo_meta(rust_root)?));
    }
    if rust_root != repo_root && repo_root.join("Cargo.toml").is_file() {
        return Ok(Some(read_cargo_meta(repo_root)?));
    }
    Ok(None)
}

fn rel(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn rejects_non_nsh_apps_as_unsupported() {
        let gpui_dir = tempdir().unwrap();
        fs::write(
            gpui_dir.path().join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"1.2.3\"\n\n[dependencies]\ngpui = \"0.2\"\n",
        )
        .unwrap();
        let err = resolve_config(gpui_dir.path(), "N59353RP3W").unwrap_err();
        assert!(err.to_string().contains("only NSH apps"));

        let native_dir = tempdir().unwrap();
        fs::write(
            native_dir.path().join("project.yml"),
            "name: Sotto\noptions:\n  bundleIdPrefix: com.meritozh\n",
        )
        .unwrap();
        let err = resolve_config(native_dir.path(), "N59353RP3W").unwrap_err();
        assert!(err.to_string().contains("only NSH apps"));
    }

    #[test]
    fn detects_nsh_from_nsh_json_and_cargo_toml() {
        let dir = tempdir().unwrap();
        fs::write(
            dir.path().join("nsh.json"),
            r#"{"name":"MyNshApp","id":"com.example.nsh","version":"0.1.0","build":3,"rust":"."}"#,
        )
        .unwrap();
        fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname = \"my-nsh\"\nversion = \"0.2.0\"\n\n[dependencies]\nnsh-core = \"0.7\"\n",
        )
        .unwrap();
        ensure_nsh(dir.path()).unwrap();
        let cfg = resolve_config(dir.path(), "N59353RP3W").unwrap();
        assert_eq!(cfg.product_name, "MyNshApp");
        assert_eq!(cfg.bundle_id, "com.example.nsh");
        assert_eq!(cfg.version, "0.2.0");
        assert_eq!(cfg.build, 3);
        assert_eq!(cfg.nsh_json.as_deref(), Some("nsh.json"));
        assert_eq!(cfg.cargo_toml.as_deref(), Some("Cargo.toml"));
    }

    #[test]
    fn detects_nsh_updater_from_nsh_json() {
        let dir = tempdir().unwrap();
        fs::write(
            dir.path().join("nsh.json"),
            r#"{"name":"Biblio","id":"io.augite.biblio","version":"1.5.3","build":13,"updater":{"github":"meritozh/biblio"}}"#,
        )
        .unwrap();
        let cfg = resolve_config(dir.path(), "N59353RP3W").unwrap();
        assert!(cfg.has_updater);
        assert_eq!(cfg.updater_github.as_deref(), Some("meritozh/biblio"));
    }

    #[test]
    fn detects_nsh_from_nsh_json_only() {
        let dir = tempdir().unwrap();
        fs::write(
            dir.path().join("nsh.json"),
            r#"{"name":"TsxApp","id":"com.example.tsx","version":"1.0.0"}"#,
        )
        .unwrap();
        ensure_nsh(dir.path()).unwrap();
        let cfg = resolve_config(dir.path(), "N59353RP3W").unwrap();
        assert_eq!(cfg.product_name, "TsxApp");
        assert_eq!(cfg.bundle_id, "com.example.tsx");
        assert_eq!(cfg.version, "1.0.0");
        assert_eq!(cfg.cargo_toml, None);
    }

    #[test]
    fn detects_nsh_version_from_cargo_lock_nsh_core() {
        let dir = tempdir().unwrap();
        fs::write(
            dir.path().join("Cargo.lock"),
            r#"
version = 4

[[package]]
name = "nsh-macros"
version = "0.8.1"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "nsh-core"
version = "0.8.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
"#,
        )
        .unwrap();
        assert_eq!(detect_nsh_version(dir.path()).as_deref(), Some("v0.8.0"));
    }

    #[test]
    fn detects_nsh_version_from_cargo_toml_when_lockfile_absent() {
        let dir = tempdir().unwrap();
        fs::write(
            dir.path().join("Cargo.toml"),
            r#"
[package]
name = "demo"
version = "1.0.0"

[dependencies]
nsh-core = { version = "=0.8.0", features = ["svg"] }
"#,
        )
        .unwrap();
        assert_eq!(detect_nsh_version(dir.path()).as_deref(), Some("v0.8.0"));
    }

    #[test]
    fn detects_nsh_version_from_major_minor_cargo_toml() {
        let dir = tempdir().unwrap();
        fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"1.0.0\"\n\n[dependencies]\nnsh-core = \"0.8\"\n",
        )
        .unwrap();
        assert_eq!(detect_nsh_version(dir.path()).as_deref(), Some("v0.8.0"));
    }

    #[test]
    fn ignores_git_nsh_core_in_cargo_lock_and_returns_none_for_tsx_only() {
        let dir = tempdir().unwrap();
        fs::write(
            dir.path().join("nsh.json"),
            r#"{"name":"TsxApp","id":"com.example.tsx","version":"1.0.0"}"#,
        )
        .unwrap();
        assert_eq!(detect_nsh_version(dir.path()), None);

        fs::write(
            dir.path().join("Cargo.lock"),
            r#"
[[package]]
name = "nsh-core"
version = "0.8.1"
source = "git+https://github.com/longbridge/nsh?rev=abcdef#abcdef"
"#,
        )
        .unwrap();
        assert_eq!(detect_nsh_version(dir.path()), None);
    }

    #[test]
    fn detects_nsh_version_in_workspace_member_and_ignores_dot_nsh_dir() {
        let dir = tempdir().unwrap();
        fs::create_dir_all(dir.path().join(".nsh/rust")).unwrap();
        fs::write(
            dir.path().join(".nsh/rust/Cargo.toml"),
            "[package]\nname = \"gen\"\nversion = \"0.1.0\"\n[dependencies]\nnsh-core = \"0.9.9\"\n",
        )
        .unwrap();
        fs::create_dir_all(dir.path().join("crates/ui")).unwrap();
        fs::write(
            dir.path().join("crates/ui/Cargo.toml"),
            "[package]\nname = \"ui\"\nversion = \"0.1.0\"\n[dependencies]\nnsh-core = \"0.8.1\"\n",
        )
        .unwrap();
        assert_eq!(detect_nsh_version(dir.path()).as_deref(), Some("v0.8.1"));
    }
}
