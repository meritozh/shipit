use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};

use crate::account;
use crate::asc::AscClient;
use crate::cert::CertRole;
use crate::github;

pub const VAULT_MANIFEST_FILE: &str = "vault.toml";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultManifest {
    pub version: u32,
    pub team_id: String,
    pub issuer_id: String,
    pub api_key_id: String,
    pub api_key_path: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultCertMeta {
    pub role: String,
    pub serial: String,
    pub asc_id: Option<String>,
    pub common_name: String,
    pub team_id: String,
    pub expires_at: Option<String>,
    pub password: String,
}

#[derive(Clone, Debug)]
pub struct VaultCert {
    pub meta: VaultCertMeta,
    pub p12_path: PathBuf,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultProfileMeta {
    pub platform: String,
    pub channel: String,
    pub bundle_id: String,
    pub profile_type: String,
    pub asc_id: String,
    pub uuid: String,
    pub name: String,
    pub cert_serials: Vec<String>,
    pub expires_at: Option<String>,
    pub filename: String,
}

#[derive(Clone, Debug)]
pub struct VaultProfile {
    pub meta: VaultProfileMeta,
    pub profile_path: PathBuf,
}

pub struct Vault {
    url: String,
    dir: PathBuf,
    ssh_key_file: Option<PathBuf>,
}

impl Drop for Vault {
    fn drop(&mut self) {
        if let Some(key_path) = &self.ssh_key_file {
            let _ = fs::remove_file(key_path);
        }
    }
}

/// Normalize `owner/repo` shorthand into a GitHub HTTPS git URL while leaving full URLs
/// and local paths untouched.
pub fn normalize_vault_url(input: &str) -> String {
    let trimmed = input.trim();
    if !trimmed.contains("://")
        && !trimmed.contains(':')
        && !Path::new(trimmed).exists()
        && trimmed.split('/').count() == 2
    {
        let (owner, repo) = trimmed.split_once('/').unwrap();
        let repo_clean = repo.trim_end_matches(".git");
        if account::validate_name(owner).is_ok() && account::validate_name(repo_clean).is_ok() {
            return format!("https://github.com/{owner}/{repo_clean}.git");
        }
    }
    trimmed.to_string()
}

/// If `url` points to a GitHub repository, verify via `gh` that the repository is PRIVATE.
pub fn ensure_private_github_vault(url: &str) -> Result<()> {
    let Some(slug) = github::parse_github_repo_slug(url) else {
        return Ok(());
    };
    let output = Command::new("gh")
        .args([
            "repo",
            "view",
            &slug,
            "--json",
            "visibility",
            "--jq",
            ".visibility",
        ])
        .output()
        .with_context(|| format!("failed to verify GitHub visibility for vault {slug}"))?;
    if !output.status.success() {
        bail!(
            "failed to verify vault visibility for {slug}: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    let visibility = String::from_utf8_lossy(&output.stdout).trim().to_string();
    ensure!(
        visibility == "PRIVATE",
        "vault {slug} must be PRIVATE (got {visibility})"
    );
    Ok(())
}

fn atomic_write(path: &Path, data: &[u8]) -> Result<()> {
    let dir = path.parent().context("missing parent directory")?;
    fs::create_dir_all(dir)?;
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    tmp.write_all(data)?;
    tmp.persist(path)?;
    Ok(())
}

impl Vault {
    /// Open or clone a vault using the host's git credentials and sync from remote.
    pub fn open(url: &str, cache_dir: &Path) -> Result<Self> {
        let vault = Self {
            url: normalize_vault_url(url),
            dir: cache_dir.to_path_buf(),
            ssh_key_file: None,
        };
        vault.sync_from_remote()?;
        Ok(vault)
    }

    /// Open an already-synced local vault without contacting the remote.
    pub fn open_local(url: &str, cache_dir: &Path) -> Result<Self> {
        let vault = Self {
            url: normalize_vault_url(url),
            dir: cache_dir.to_path_buf(),
            ssh_key_file: None,
        };
        ensure!(
            vault.dir.is_dir(),
            "vault not synced at {}; run `shipit vault sync` first",
            vault.dir.display()
        );
        Ok(vault)
    }

    /// Open or clone a vault using an explicit SSH private key (for CI deploy keys).
    pub fn open_with_ssh_key(url: &str, cache_dir: &Path, ssh_key_pem: &str) -> Result<Self> {
        let tmp = std::env::var("RUNNER_TEMP")
            .map(PathBuf::from)
            .unwrap_or_else(|_| std::env::temp_dir());
        fs::create_dir_all(&tmp)?;
        let key_path = tmp.join(format!("shipit-vault-key-{}", std::process::id()));
        let mut normalized = ssh_key_pem.trim().to_string();
        normalized.push('\n');
        fs::write(&key_path, normalized)?;
        let mut perms = fs::metadata(&key_path)?.permissions();
        perms.set_mode(0o600);
        fs::set_permissions(&key_path, perms)?;

        let vault = Self {
            url: normalize_vault_url(url),
            dir: cache_dir.to_path_buf(),
            ssh_key_file: Some(key_path),
        };
        vault.sync_from_remote()?;
        Ok(vault)
    }

    pub fn url(&self) -> &str {
        &self.url
    }

    pub fn is_initialized(&self) -> bool {
        self.dir.join(VAULT_MANIFEST_FILE).is_file()
    }

    pub fn read_manifest(&self) -> Result<VaultManifest> {
        let path = self.dir.join(VAULT_MANIFEST_FILE);
        let text = fs::read_to_string(&path).with_context(|| {
            format!(
                "Apple credentials not configured in vault ({} missing). Run `shipit auth login apple --issuer <UUID> --key <AuthKey.p8>` first.",
                path.display()
            )
        })?;
        toml::from_str(&text)
            .with_context(|| format!("invalid {VAULT_MANIFEST_FILE} in {}", self.dir.display()))
    }

    pub fn init_manifest(
        &self,
        team_id: &str,
        issuer_id: &str,
        api_key_id: &str,
        p8_pem: &str,
    ) -> Result<VaultManifest> {
        let asc_rel = format!("asc/AuthKey_{api_key_id}.p8");
        let asc_path = self.dir.join(&asc_rel);
        let mut content = p8_pem.trim().to_string();
        content.push('\n');
        atomic_write(&asc_path, content.as_bytes())?;

        let manifest = VaultManifest {
            version: 1,
            team_id: team_id.trim().to_string(),
            issuer_id: issuer_id.trim().to_string(),
            api_key_id: api_key_id.trim().to_string(),
            api_key_path: asc_rel,
        };
        let toml_text = toml::to_string_pretty(&manifest)?;
        atomic_write(&self.dir.join(VAULT_MANIFEST_FILE), toml_text.as_bytes())?;
        Ok(manifest)
    }

    pub fn update_team_id(&self, new_team_id: &str) -> Result<bool> {
        let mut manifest = self.read_manifest()?;
        let new_team_id = new_team_id.trim();
        if new_team_id.is_empty() || manifest.team_id == new_team_id {
            return Ok(false);
        }
        manifest.team_id = new_team_id.to_string();
        let toml_text = toml::to_string_pretty(&manifest)?;
        atomic_write(&self.dir.join(VAULT_MANIFEST_FILE), toml_text.as_bytes())?;
        Ok(true)
    }

    pub fn remove_cert_by_asc_id(&self, asc_id: &str) -> Result<bool> {
        let mut removed = false;
        for vc in self.list_certs()? {
            if vc.meta.asc_id.as_deref() == Some(asc_id) {
                let _ = fs::remove_file(&vc.p12_path);
                let _ = fs::remove_file(vc.p12_path.with_extension("json"));
                removed = true;
            }
        }
        Ok(removed)
    }

    pub fn read_api_key_p8(&self) -> Result<String> {
        let manifest = self.read_manifest()?;
        let path = self.dir.join(&manifest.api_key_path);
        fs::read_to_string(&path)
            .with_context(|| format!("missing ASC API key in vault: {}", path.display()))
    }

    pub fn asc_client(&self) -> Result<AscClient> {
        let manifest = self.read_manifest()?;
        let p8 = self.read_api_key_p8()?;
        AscClient::new(&manifest.issuer_id, &manifest.api_key_id, &p8)
    }

    pub fn put_cert(&self, meta: &VaultCertMeta, p12_bytes: &[u8]) -> Result<PathBuf> {
        let dir = self.dir.join("certs").join(&meta.role);
        fs::create_dir_all(&dir)?;
        let p12_path = dir.join(format!("{}.p12", meta.serial));
        let meta_path = dir.join(format!("{}.json", meta.serial));
        atomic_write(&p12_path, p12_bytes)?;
        let mut json = serde_json::to_string_pretty(meta)?;
        json.push('\n');
        atomic_write(&meta_path, json.as_bytes())?;
        Ok(p12_path)
    }

    pub fn list_certs(&self) -> Result<Vec<VaultCert>> {
        let certs_root = self.dir.join("certs");
        if !certs_root.is_dir() {
            return Ok(Vec::new());
        }
        let mut certs = Vec::new();
        for role_entry in fs::read_dir(&certs_root)? {
            let role_dir = role_entry?.path();
            if !role_dir.is_dir() {
                continue;
            }
            for entry in fs::read_dir(&role_dir)? {
                let path = entry?.path();
                if path.extension().and_then(|e| e.to_str()) != Some("json") {
                    continue;
                }
                let text = fs::read_to_string(&path)?;
                let meta: VaultCertMeta = serde_json::from_str(&text)
                    .with_context(|| format!("invalid cert metadata {}", path.display()))?;
                let p12_path = path.with_extension("p12");
                if p12_path.is_file() {
                    certs.push(VaultCert { meta, p12_path });
                }
            }
        }
        certs.sort_by(|a, b| {
            a.meta
                .role
                .cmp(&b.meta.role)
                .then_with(|| a.meta.serial.cmp(&b.meta.serial))
        });
        Ok(certs)
    }

    pub fn put_profile(&self, meta: &VaultProfileMeta, profile_bytes: &[u8]) -> Result<PathBuf> {
        let dir = self
            .dir
            .join("profiles")
            .join(format!("{}_{}", meta.platform, meta.channel));
        fs::create_dir_all(&dir)?;
        let profile_path = dir.join(&meta.filename);
        let meta_path = dir.join(format!("{}.json", meta.bundle_id));
        atomic_write(&profile_path, profile_bytes)?;
        let mut json = serde_json::to_string_pretty(meta)?;
        json.push('\n');
        atomic_write(&meta_path, json.as_bytes())?;
        Ok(profile_path)
    }

    pub fn list_profiles(&self) -> Result<Vec<VaultProfile>> {
        let profiles_root = self.dir.join("profiles");
        if !profiles_root.is_dir() {
            return Ok(Vec::new());
        }
        let mut profiles = Vec::new();
        for group_entry in fs::read_dir(&profiles_root)? {
            let group_dir = group_entry?.path();
            if !group_dir.is_dir() {
                continue;
            }
            for entry in fs::read_dir(&group_dir)? {
                let path = entry?.path();
                if path.extension().and_then(|e| e.to_str()) != Some("json") {
                    continue;
                }
                let text = fs::read_to_string(&path)?;
                let meta: VaultProfileMeta = serde_json::from_str(&text)
                    .with_context(|| format!("invalid profile metadata {}", path.display()))?;
                let profile_path = group_dir.join(&meta.filename);
                if profile_path.is_file() {
                    profiles.push(VaultProfile { meta, profile_path });
                }
            }
        }
        profiles.sort_by(|a, b| {
            a.meta
                .platform
                .cmp(&b.meta.platform)
                .then_with(|| a.meta.channel.cmp(&b.meta.channel))
                .then_with(|| a.meta.bundle_id.cmp(&b.meta.bundle_id))
        });
        Ok(profiles)
    }

    // --- Generic secret storage (`secrets/<key>`) ---

    fn secret_path(&self, key: &str) -> Result<PathBuf> {
        let p = Path::new(key);
        ensure!(
            !p.as_os_str().is_empty()
                && p.components()
                    .all(|c| matches!(c, Component::Normal(x) if x != ".git" && x != ".local")),
            "invalid secret key `{key}`: expected a clean relative path"
        );
        let mut path = self.dir.join("secrets");
        ensure!(!path.is_symlink(), "invalid vault secrets directory");
        for part in key.split('/') {
            account::validate_name(part)?;
            path.push(part);
            ensure!(!path.is_symlink(), "symlink not allowed in vault secrets");
        }
        Ok(path)
    }

    pub fn read_secret(&self, key: &str) -> Result<Vec<u8>> {
        let path = self.secret_path(key)?;
        fs::read(&path).with_context(|| format!("missing secret `{key}` in vault"))
    }

    pub fn write_secret(&self, key: &str, data: &[u8]) -> Result<()> {
        ensure!(!data.is_empty(), "empty secret");
        atomic_write(&self.secret_path(key)?, data)
    }

    pub fn delete_secret(&self, key: &str) -> Result<bool> {
        let path = self.secret_path(key)?;
        if path.exists() {
            fs::remove_file(path)?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    pub fn list_secrets(&self) -> Result<Vec<String>> {
        let secrets_root = self.dir.join("secrets");
        if !secrets_root.is_dir() {
            return Ok(Vec::new());
        }
        let out = self.git_output(&[
            "ls-files",
            "--cached",
            "--others",
            "--exclude-standard",
            "--",
            "secrets",
        ])?;
        let mut keys: Vec<String> = out
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(|l| l.strip_prefix("secrets/").unwrap_or(l).to_string())
            .collect();
        keys.sort();
        keys.dedup();
        Ok(keys)
    }

    // --- Git lifecycle ---

    pub fn status(&self) -> Result<String> {
        self.git_output(&["status", "--short", "--branch"])
    }

    pub fn sync(&self) -> Result<()> {
        self.sync_from_remote()
    }

    /// Pull latest changes, commit any local vault modifications, and push to origin.
    /// Returns true if a new commit was pushed.
    pub fn backup(&self, message: &str) -> Result<bool> {
        self.sync_from_remote()?;
        self.commit_and_push(message)
    }

    /// Stage all changes, commit if dirty, and push to origin. Returns true if a commit was pushed.
    pub fn commit_and_push(&self, message: &str) -> Result<bool> {
        let status = self.git_output(&["status", "--porcelain"])?;
        if status.trim().is_empty() {
            return Ok(false);
        }
        self.git_run(&["add", "-A"])?;

        let has_head = self.git_succeeds(&["rev-parse", "--verify", "HEAD"]);
        if !has_head
            && self
                .git_output(&["symbolic-ref", "--short", "HEAD"])
                .is_err()
        {
            // Only pick `main` if git didn't already inherit an unborn default branch from origin.
            let _ = self.git_succeeds(&["checkout", "-B", "main"]);
        }

        let mut commit_args: Vec<&str> = Vec::new();
        if !self.has_git_identity() {
            commit_args.extend(["-c", "user.name=shipit", "-c", "user.email=shipit@local"]);
        }
        commit_args.extend(["commit", "-m", message]);
        self.git_run(&commit_args)?;

        if !has_head {
            self.git_run(&["push", "-u", "origin", "HEAD"])?;
        } else {
            self.git_run(&["push", "origin", "HEAD"])?;
        }
        Ok(true)
    }

    fn sync_from_remote(&self) -> Result<()> {
        if self.dir.join(".git").exists() {
            // Verify origin matches expected URL; update if changed.
            if let Ok(current_url) = self.git_output(&["remote", "get-url", "origin"]) {
                if current_url.trim() != self.url {
                    self.git_run(&["remote", "set-url", "origin", &self.url])?;
                }
            }
            self.git_run(&["fetch", "origin"])?;
            // Only pull if remote has a HEAD / branch matching our current branch.
            if let Ok(branch) = self.git_output(&["symbolic-ref", "--short", "HEAD"]) {
                let branch = branch.trim();
                let remote_ref = format!("refs/remotes/origin/{branch}");
                if self.git_succeeds(&["show-ref", "--verify", "--quiet", &remote_ref]) {
                    self.git_run(&["pull", "--rebase", "--autostash", "origin", branch])?;
                } else if !self.git_succeeds(&["rev-parse", "--verify", "HEAD"]) {
                    // Repo was cloned when empty, and remote now has commits.
                    if let Ok(default_ref) =
                        self.git_output(&["symbolic-ref", "refs/remotes/origin/HEAD"])
                    {
                        if let Some(remote_branch) =
                            default_ref.trim().strip_prefix("refs/remotes/origin/")
                        {
                            self.git_run(&[
                                "checkout",
                                "-B",
                                remote_branch,
                                &format!("origin/{remote_branch}"),
                            ])?;
                        }
                    } else if self.git_succeeds(&[
                        "show-ref",
                        "--verify",
                        "--quiet",
                        "refs/remotes/origin/main",
                    ]) {
                        self.git_run(&["checkout", "-B", "main", "origin/main"])?;
                    }
                }
            }
            return Ok(());
        }

        if let Some(parent) = self.dir.parent() {
            fs::create_dir_all(parent)?;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
        let mut cmd = self.base_git_cmd();
        cmd.args(["clone", &self.url]).arg(&self.dir);
        let output = cmd
            .output()
            .with_context(|| format!("failed to run git clone {}", self.url))?;
        if !output.status.success() {
            bail!("git clone {} failed: {}", self.url, git_stderr(&output));
        }
        // If remote HEAD pointed to an unborn branch while main/master has commits, check it out.
        if !self.git_succeeds(&["rev-parse", "--verify", "HEAD"]) {
            for candidate in ["main", "master"] {
                let remote_ref = format!("refs/remotes/origin/{candidate}");
                if self.git_succeeds(&["show-ref", "--verify", "--quiet", &remote_ref]) {
                    self.git_run(&["checkout", "-B", candidate, &format!("origin/{candidate}")])?;
                    break;
                }
            }
        }
        Ok(())
    }

    fn has_git_identity(&self) -> bool {
        self.git_output(&["config", "user.name"])
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false)
            && self
                .git_output(&["config", "user.email"])
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false)
    }

    fn base_git_cmd(&self) -> Command {
        let mut cmd = Command::new("git");
        cmd.env("GIT_TERMINAL_PROMPT", "0");
        if let Some(key_path) = &self.ssh_key_file {
            let escaped = key_path.to_string_lossy().replace('\'', "'\\''");
            cmd.env(
                "GIT_SSH_COMMAND",
                format!(
                    "ssh -i '{escaped}' -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new"
                ),
            );
        } else if self.url.starts_with("https://github.com/") {
            cmd.args([
                "-c",
                "credential.https://github.com.helper=",
                "-c",
                "credential.https://github.com.helper=!gh auth git-credential",
            ]);
        }
        cmd
    }

    fn git_run(&self, args: &[&str]) -> Result<()> {
        let output = self
            .base_git_cmd()
            .args(args)
            .current_dir(&self.dir)
            .output()
            .with_context(|| format!("failed to run git {}", args.join(" ")))?;
        if !output.status.success() {
            bail!(
                "git {} in {} failed: {}",
                args.join(" "),
                self.dir.display(),
                git_stderr(&output)
            );
        }
        Ok(())
    }

    fn git_output(&self, args: &[&str]) -> Result<String> {
        let output = self
            .base_git_cmd()
            .args(args)
            .current_dir(&self.dir)
            .output()
            .with_context(|| format!("failed to run git {}", args.join(" ")))?;
        if !output.status.success() {
            bail!(
                "git {} in {} failed: {}",
                args.join(" "),
                self.dir.display(),
                git_stderr(&output)
            );
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }

    fn git_succeeds(&self, args: &[&str]) -> bool {
        self.base_git_cmd()
            .args(args)
            .current_dir(&self.dir)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }
}

pub fn role_slug(role: CertRole) -> &'static str {
    match role {
        CertRole::DeveloperIdApplication => "developer_id_application",
        CertRole::AppleDistribution => "apple_distribution",
        CertRole::DeveloperIdInstaller => "developer_id_installer",
        CertRole::MacInstallerDistribution => "mac_installer_distribution",
        CertRole::AppleDevelopment => "apple_development",
        CertRole::Unknown => "unknown",
    }
}

fn git_stderr(output: &std::process::Output) -> String {
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    if stderr.is_empty() {
        String::from_utf8_lossy(&output.stdout).trim().to_string()
    } else {
        stderr
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn init_bare_repo(path: &Path) {
        init_bare_repo_branch(path, "master");
    }

    fn init_bare_repo_branch(path: &Path, branch: &str) {
        let status = Command::new("git")
            .args(["init", "--bare", "-b", branch])
            .arg(path)
            .status()
            .unwrap();
        assert!(status.success());
    }

    #[test]
    fn normalizes_github_shorthand_and_preserves_urls() {
        assert_eq!(
            normalize_vault_url("meritozh/shipit-vault"),
            "https://github.com/meritozh/shipit-vault.git"
        );
        assert_eq!(
            normalize_vault_url("git@github.com:meritozh/shipit-vault.git"),
            "git@github.com:meritozh/shipit-vault.git"
        );
        assert_eq!(
            normalize_vault_url("https://github.com/meritozh/shipit-vault.git"),
            "https://github.com/meritozh/shipit-vault.git"
        );
    }

    #[test]
    fn initializes_empty_vault_and_syncs_across_clones() {
        let tmp = tempdir().unwrap();
        let remote = tmp.path().join("vault.git");
        init_bare_repo(&remote);
        let remote_url = remote.to_string_lossy().to_string();

        let cache1 = tmp.path().join("clone1");
        let v1 = Vault::open(&remote_url, &cache1).unwrap();
        assert!(!v1.is_initialized());

        let manifest = v1
            .init_manifest(
                "N59353RP3W",
                "11111111-2222-3333-4444-555555555555",
                "ABC1234567",
                "-----BEGIN PRIVATE KEY-----\nFAKE\n-----END PRIVATE KEY-----",
            )
            .unwrap();
        assert_eq!(manifest.team_id, "N59353RP3W");
        assert!(v1.commit_and_push("init vault").unwrap());
        assert!(!v1.commit_and_push("noop").unwrap());

        // Second machine clones the vault and immediately has everything.
        let cache2 = tmp.path().join("clone2");
        let v2 = Vault::open(&remote_url, &cache2).unwrap();
        assert!(v2.is_initialized());
        let loaded = v2.read_manifest().unwrap();
        assert_eq!(loaded, manifest);
        assert!(v2.read_api_key_p8().unwrap().contains("FAKE"));
    }

    #[test]
    fn stores_apple_assets_and_service_secrets_in_same_vault() {
        let tmp = tempdir().unwrap();
        let remote = tmp.path().join("vault.git");
        init_bare_repo_branch(&remote, "main");
        let remote_url = remote.to_string_lossy().to_string();

        let cache1 = tmp.path().join("clone1");
        let v1 = Vault::open(&remote_url, &cache1).unwrap();
        v1.init_manifest("TEAM123456", "ISSUER", "KEY123", "PEM")
            .unwrap();

        let cert_meta = VaultCertMeta {
            role: role_slug(CertRole::AppleDistribution).into(),
            serial: "AABBCCDD".into(),
            asc_id: Some("CERT1".into()),
            common_name: "Apple Distribution: Test (TEAM123456)".into(),
            team_id: "TEAM123456".into(),
            expires_at: Some("2027-06-01T00:00:00Z".into()),
            password: "secret-p12-password".into(),
        };
        v1.put_cert(&cert_meta, b"fake-p12-bytes").unwrap();

        let prof_meta = VaultProfileMeta {
            platform: "ios".into(),
            channel: "app-store".into(),
            bundle_id: "com.demo.app".into(),
            profile_type: "IOS_APP_STORE".into(),
            asc_id: "PROF1".into(),
            uuid: "uuid-1".into(),
            name: "shipit ios app-store com.demo.app".into(),
            cert_serials: vec!["AABBCCDD".into()],
            expires_at: Some("2027-06-01T00:00:00Z".into()),
            filename: "com.demo.app.mobileprovision".into(),
        };
        v1.put_profile(&prof_meta, b"fake-profile-bytes").unwrap();
        v1.write_secret("providers/cloudflare/api-token", b"cf-secret\n")
            .unwrap();
        v1.write_secret("web/config", b"k=v\n").unwrap();
        assert!(v1.write_secret("../escape", b"bad").is_err());
        assert!(v1.write_secret("empty", b"").is_err());
        v1.commit_and_push("add apple assets and secrets").unwrap();

        let cache2 = tmp.path().join("clone2");
        let v2 = Vault::open(&remote_url, &cache2).unwrap();
        let certs = v2.list_certs().unwrap();
        assert_eq!(certs.len(), 1);
        assert_eq!(certs[0].meta, cert_meta);
        assert_eq!(fs::read(&certs[0].p12_path).unwrap(), b"fake-p12-bytes");

        let profiles = v2.list_profiles().unwrap();
        assert_eq!(profiles.len(), 1);
        assert_eq!(profiles[0].meta, prof_meta);
        assert_eq!(
            fs::read(&profiles[0].profile_path).unwrap(),
            b"fake-profile-bytes"
        );

        assert_eq!(
            v2.list_secrets().unwrap(),
            vec!["providers/cloudflare/api-token", "web/config"]
        );
        assert_eq!(
            v2.read_secret("providers/cloudflare/api-token").unwrap(),
            b"cf-secret\n"
        );
        assert!(v2.delete_secret("web/config").unwrap());
        assert!(!v2.delete_secret("web/config").unwrap());
    }
}
