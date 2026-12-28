use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};

use crate::account;
use crate::commands::{cert as cmd_cert, profile as cmd_profile};
use crate::config;
use crate::detect;
use crate::github;
use crate::policy::{self, Channel, Platform};
use crate::workflow;

const LEGACY_APPLE_SECRETS: &[&str] = &[
    "APPLE_VAULT_REPO",
    "APPLE_VAULT_KEY",
    "APPLE_CERTIFICATE",
    "APPLE_CERTIFICATE_PASSWORD",
    "APPLE_CERTIFICATE_APP_STORE",
    "APPLE_CERTIFICATE_APP_STORE_PASSWORD",
    "APPLE_CERTIFICATE_INSTALLER",
    "APPLE_CERTIFICATE_INSTALLER_PASSWORD",
    "APPLE_CERTIFICATE_MAC_INSTALLER",
    "APPLE_CERTIFICATE_MAC_INSTALLER_PASSWORD",
    "APPLE_SIGNING_IDENTITY",
    "APPLE_TEAM_ID",
    "APPLE_ID",
    "APPLE_APP_SPECIFIC_PASSWORD",
    "APPLE_PASSWORD",
    "APPLE_API_KEY",
    "APPLE_API_ISSUER",
    "APPLE_API_KEY_P8",
];

pub struct Options {
    pub account: Option<String>,
    pub dir: Option<PathBuf>,
    pub platforms: Vec<Platform>,
    pub channel: Channel,
    pub vault_key: Option<PathBuf>,
    pub create_cert: bool,
    pub clean: bool,
}

pub fn run(opts: Options) -> Result<()> {
    let platforms = policy::normalize_platforms(opts.platforms.clone());
    if platforms.is_empty() {
        bail!("at least one --platform must be specified");
    }
    for &platform in &platforms {
        if !policy::ci_supports(platform, opts.channel) {
            bail!(
                "shipit setup does not support platform={platform} channel={}",
                opts.channel
            );
        }
    }

    github::require_auth()?;
    let repo = github::current_repo()?;
    let cwd = env::current_dir()?;
    let layout = config::resolve_layout(&cwd, opts.dir.as_deref())?;
    detect::ensure_nsh(&layout.app_dir)?;
    let project_manifest = crate::manifest::ProjectManifest::load(&layout.app_dir)?;
    for &platform in &platforms {
        project_manifest.validate_channel(&layout.app_dir, platform, opts.channel)?;
    }
    if let Some(rel) = &layout.app_rel {
        println!("app       {rel}");
    }

    run_vault_setup(
        &layout,
        &repo.name_with_owner,
        &platforms,
        &project_manifest,
        &opts,
    )
}

fn run_vault_setup(
    layout: &config::RepoLayout,
    repo: &str,
    platforms: &[Platform],
    project_manifest: &crate::manifest::ProjectManifest,
    opts: &Options,
) -> Result<()> {
    let (acc_name, vault) = account::open_vault(opts.account.as_deref())?;
    let manifest = vault.read_manifest()?;
    let asc_client = vault.asc_client()?;
    let resolved = detect::resolve_config(&layout.app_dir, &manifest.team_id)?;

    // 1. Sync required certificates into Vault (deduplicated across all platforms).
    for role in policy::required_cert_roles_for_platforms(platforms, opts.channel) {
        let synced = cmd_cert::ensure_cert_in_vault(&vault, &asc_client, role, opts.create_cert)?;
        println!(
            "cert      {:<26} serial={}  ok",
            synced.vault_cert.meta.role, synced.vault_cert.meta.serial
        );
    }

    // 2. Sync required provisioning profile(s) into Vault (main app + extensions, including MAC_APP_DIRECT if needed).
    for &platform in platforms {
        for prof in cmd_profile::ensure_all_profiles_in_vault(
            &vault,
            &asc_client,
            platform,
            opts.channel,
            &resolved,
            project_manifest,
            opts.create_cert,
            false,
        )? {
            println!(
                "profile   {:<6} {:<12} {}  uuid={}  ok",
                prof.meta.platform, prof.meta.channel, prof.meta.bundle_id, prof.meta.uuid
            );
        }
    }

    // 3. Prepare read-only SSH deploy key for Vault CI access.
    let vault_ssh_url = to_ssh_vault_url(vault.url());
    let deploy_private_key =
        ensure_vault_deploy_key(&acc_name, vault.url(), opts.vault_key.as_deref())?;

    // 4. Write only the 2 Vault secrets into the target repo's `release` environment
    //    and restrict the environment to default branch + v* tags when supported.
    github::ensure_environment(repo)?;
    match github::protect_release_environment(repo) {
        Ok(branch) => {
            println!("protect   environment `release` restricted to branch `{branch}` and tag `v*`")
        }
        Err(err) => println!(
            "note      could not set branch/tag restriction on `release` environment: {err}"
        ),
    }
    github::set_secret(repo, "SHIPIT_VAULT_REPO", &vault_ssh_url)?;
    github::set_secret(repo, "SHIPIT_VAULT_KEY", &deploy_private_key)?;
    println!("secret    SHIPIT_VAULT_REPO  ({vault_ssh_url})");
    println!("secret    SHIPIT_VAULT_KEY   (read-only deploy key)");

    // 5. Remove legacy APPLE_* secrets from the `release` environment (and repo level with --clean).
    cleanup_legacy_secrets(repo, opts.clean)?;

    let mut wf_files = Vec::with_capacity(platforms.len());
    for &platform in platforms {
        let wf_file = write_workflow(
            &layout.repo_root,
            platform,
            opts.channel,
            layout.app_rel.as_deref(),
            opts.clean,
        )?;
        wf_files.push(wf_file);
    }

    // 6. Detect (and with --clean, remove) stale legacy Apple shipping workflows.
    cleanup_stale_workflows(&layout.repo_root, opts.clean)?;

    let wf_summary = wf_files.join(", ");
    let platform_summary = policy::format_platforms(platforms);
    println!(
        "ok        {wf_summary} configured for {platform_summary} {} ({repo}, account={acc_name})",
        opts.channel
    );
    println!("next      commit and push {wf_summary}, then dispatch the workflow on GitHub");
    Ok(())
}

fn ensure_vault_deploy_key(
    account_name: &str,
    vault_url: &str,
    explicit_key: Option<&Path>,
) -> Result<String> {
    if let Some(path) = explicit_key {
        return fs::read_to_string(path)
            .with_context(|| format!("failed to read --vault-key {}", path.display()));
    }

    let keys_dir = account::config_dir()?.join("deploy-keys");
    fs::create_dir_all(&keys_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&keys_dir, fs::Permissions::from_mode(0o700));
    }
    let priv_path = keys_dir.join(format!("{account_name}.ed25519"));
    let pub_path = keys_dir.join(format!("{account_name}.ed25519.pub"));

    if !priv_path.is_file() || !pub_path.is_file() {
        let _ = fs::remove_file(&priv_path);
        let _ = fs::remove_file(&pub_path);
        let status = Command::new("ssh-keygen")
            .args([
                "-t",
                "ed25519",
                "-N",
                "",
                "-C",
                &format!("shipit-ci-{account_name}"),
                "-f",
                &priv_path.to_string_lossy(),
            ])
            .output()
            .context("failed to run ssh-keygen")?;
        if !status.status.success() {
            bail!(
                "ssh-keygen failed: {}",
                String::from_utf8_lossy(&status.stderr).trim()
            );
        }
        println!("deploykey generated {}", priv_path.display());
    }

    let pub_key = fs::read_to_string(&pub_path)?;
    if let Some(vault_slug) = github::parse_github_repo_slug(vault_url) {
        let title = format!("shipit CI ({account_name}, read-only)");
        match github::ensure_read_only_deploy_key(&vault_slug, &title, &pub_key) {
            Ok(true) => println!("deploykey registered read-only key on {vault_slug}"),
            Ok(false) => println!("deploykey already registered on {vault_slug}"),
            Err(err) => {
                eprintln!(
                    "warning: could not auto-register deploy key on {vault_slug}: {err}\nAdd this read-only deploy key manually to {vault_slug}:\n{}",
                    pub_key.trim()
                );
            }
        }
    } else {
        eprintln!(
            "note: vault `{vault_url}` is not a GitHub URL; ensure this read-only SSH public key has pull access:\n{}",
            pub_key.trim()
        );
    }

    fs::read_to_string(&priv_path)
        .with_context(|| format!("failed to read deploy key {}", priv_path.display()))
}

fn to_ssh_vault_url(url: &str) -> String {
    if let Some(slug) = github::parse_github_repo_slug(url) {
        return format!("git@github.com:{slug}.git");
    }
    url.to_string()
}

fn cleanup_legacy_secrets(repo: &str, clean_repo_level: bool) -> Result<()> {
    let env_secrets = github::list_secrets(repo)?;
    for name in &env_secrets {
        if LEGACY_APPLE_SECRETS.contains(&name.as_str()) {
            github::delete_secret(repo, name)?;
            println!("cleaned   env secret {name}");
        }
    }

    let repo_secrets = github::list_repo_secrets(repo)?;
    for name in &repo_secrets {
        if !LEGACY_APPLE_SECRETS.contains(&name.as_str()) {
            continue;
        }
        if clean_repo_level {
            github::delete_repo_secret(repo, name)?;
            println!("cleaned   repo secret {name}");
        } else {
            println!("stale     repo secret {name} (re-run with --clean to delete)");
        }
    }
    Ok(())
}

fn find_stale_workflows(root: &Path) -> Vec<PathBuf> {
    let wf_dir = root.join(".github/workflows");
    let Ok(entries) = fs::read_dir(&wf_dir) else {
        return Vec::new();
    };
    let mut stale = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        if ext != "yml" && ext != "yaml" {
            continue;
        }
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if name == "macos-ship.yml" || name == "ios-ship.yml" {
            continue;
        }
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        if looks_like_legacy_apple_workflow(&text) {
            stale.push(path);
        }
    }
    stale.sort();
    stale
}

fn looks_like_legacy_apple_workflow(text: &str) -> bool {
    text.contains("APPLE_CERTIFICATE")
        || text.contains("apple-ship ci")
        || text.contains("shipit ci")
        || text.contains("reusable-ship.yml")
        || text.starts_with("# Generated by apple-ship.")
        || text.starts_with("# Generated by shipit.")
}

fn cleanup_stale_workflows(root: &Path, remove: bool) -> Result<()> {
    for path in find_stale_workflows(root) {
        let rel = path.strip_prefix(root).unwrap_or(&path);
        if remove {
            fs::remove_file(&path)?;
            println!("removed   {}", rel.display());
        } else {
            println!(
                "stale     {} (legacy Apple shipping workflow; re-run with --clean to remove)",
                rel.display()
            );
        }
    }
    Ok(())
}

fn write_workflow(
    root: &Path,
    platform: Platform,
    channel: Channel,
    dir: Option<&str>,
    reset_channels: bool,
) -> Result<&'static str> {
    let rel = config::workflow_file(platform);
    let path = root.join(rel);
    let mut channels = if reset_channels {
        Vec::new()
    } else {
        workflow::read_channels(&path)
    };
    if !channels.contains(&channel) {
        channels.push(channel);
        channels.sort_by_key(|c| match c {
            Channel::DeveloperId => 0,
            Channel::AppStore => 1,
            Channel::Adhoc => 2,
            Channel::Development => 3,
        });
    }
    fs::create_dir_all(path.parent().unwrap())?;
    fs::write(
        &path,
        workflow::render_for_platform(platform, &channels, dir),
    )?;
    println!(
        "workflow  wrote {rel}  platform={platform}  channels={}",
        channels
            .iter()
            .map(|c| c.as_str())
            .collect::<Vec<_>>()
            .join(",")
    );
    Ok(rel)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn detects_and_cleans_stale_apple_workflows_only() {
        let dir = tempdir().unwrap();
        let wf_dir = dir.path().join(".github/workflows");
        fs::create_dir_all(&wf_dir).unwrap();
        fs::write(wf_dir.join("ci.yml"), "name: CI\non: push\n").unwrap();
        fs::write(
            wf_dir.join("macos-ship.yml"),
            "# Generated by apple-ship.\nname: macOS Ship\n",
        )
        .unwrap();
        fs::write(
            wf_dir.join("ios-ship.yml"),
            "# Generated by apple-ship.\nname: iOS Ship\n",
        )
        .unwrap();
        fs::write(
            wf_dir.join("release.yml"),
            "name: Release\nenv:\n  APPLE_CERTIFICATE: ${{ secrets.APPLE_CERTIFICATE }}\n",
        )
        .unwrap();

        let stale = find_stale_workflows(dir.path());
        assert_eq!(stale.len(), 1);
        assert_eq!(stale[0].file_name().unwrap(), "release.yml");

        cleanup_stale_workflows(dir.path(), true).unwrap();
        assert!(!wf_dir.join("release.yml").exists());
        assert!(wf_dir.join("ci.yml").exists());
        assert!(wf_dir.join("macos-ship.yml").exists());
        assert!(wf_dir.join("ios-ship.yml").exists());
    }
}
