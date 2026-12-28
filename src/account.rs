use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::vault::Vault;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountsConfig {
    pub default: Option<String>,
    #[serde(default)]
    pub accounts: BTreeMap<String, AccountEntry>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountEntry {
    pub vault: String,
}

pub fn validate_name(name: &str) -> Result<()> {
    if name.is_empty() {
        bail!("name cannot be empty");
    }
    if name.starts_with(['.', '-']) || name.contains("..") {
        bail!("invalid name `{name}`");
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        bail!(
            "invalid name `{name}`: only ASCII letters, digits, '-', '_', and '.' are allowed"
        );
    }
    Ok(())
}

pub fn config_dir() -> Result<PathBuf> {
    let cfg_override = env::var("SHIPIT_CONFIG_DIR").ok();
    let home_override = env::var("SHIPIT_HOME").ok();
    resolve_config_dir(cfg_override.as_deref(), home_override.as_deref(), home_dir)
}

fn resolve_config_dir<F>(
    cfg_override: Option<&str>,
    home_override: Option<&str>,
    home: F,
) -> Result<PathBuf>
where
    F: FnOnce() -> Result<PathBuf>,
{
    if let Some(dir) = cfg_override.filter(|s| !s.trim().is_empty()) {
        return Ok(PathBuf::from(dir));
    }
    if let Some(dir) = home_override.filter(|s| !s.trim().is_empty()) {
        return Ok(PathBuf::from(dir));
    }
    Ok(home()?.join(".config/shipit"))
}

pub fn vault_dir() -> Result<PathBuf> {
    let vault_override = env::var("SHIPIT_VAULT_DIR").ok();
    let home_override = env::var("SHIPIT_HOME").ok();
    resolve_vault_dir(
        vault_override.as_deref(),
        home_override.as_deref(),
        home_dir,
    )
}

fn resolve_vault_dir<F>(
    vault_override: Option<&str>,
    home_override: Option<&str>,
    home: F,
) -> Result<PathBuf>
where
    F: FnOnce() -> Result<PathBuf>,
{
    if let Some(override_dir) = vault_override.filter(|s| !s.trim().is_empty()) {
        return Ok(PathBuf::from(override_dir));
    }
    if let Some(override_dir) = home_override.filter(|s| !s.trim().is_empty()) {
        return Ok(PathBuf::from(override_dir).join("vaults"));
    }
    Ok(home()?.join(".vault/shipit"))
}

fn home_dir() -> Result<PathBuf> {
    env::var("HOME")
        .map(PathBuf::from)
        .context("HOME environment variable is not set")
}

pub fn config_path() -> Result<PathBuf> {
    Ok(config_dir()?.join("config.toml"))
}

pub fn vault_cache_dir(account_name: &str) -> Result<PathBuf> {
    validate_name(account_name)?;
    Ok(vault_dir()?.join(account_name))
}

pub fn load_config() -> Result<AccountsConfig> {
    load_config_at(&config_path()?)
}

pub fn save_config(cfg: &AccountsConfig) -> Result<()> {
    save_config_at(&config_path()?, cfg)
}

pub fn load_config_at(path: &Path) -> Result<AccountsConfig> {
    if !path.is_file() {
        return Ok(AccountsConfig::default());
    }
    let text =
        fs::read_to_string(path).with_context(|| format!("failed to read {}", path.display()))?;
    toml::from_str(&text).with_context(|| format!("invalid config file {}", path.display()))
}

pub fn save_config_at(path: &Path, cfg: &AccountsConfig) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }
    let text = toml::to_string_pretty(cfg).context("failed to serialize config")?;
    fs::write(path, text).with_context(|| format!("failed to write {}", path.display()))
}

pub fn resolve_account(requested: Option<&str>) -> Result<(String, AccountEntry)> {
    let cfg = load_config()?;
    let env_override = env::var("SHIPIT_ACCOUNT")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let wanted = requested
        .map(|s| s.to_string())
        .or(env_override)
        .or_else(|| cfg.default.clone());
    resolve_account_from(&cfg, wanted.as_deref())
}

pub fn resolve_account_from(
    cfg: &AccountsConfig,
    wanted: Option<&str>,
) -> Result<(String, AccountEntry)> {
    if cfg.accounts.is_empty() {
        bail!(
            "no accounts configured. Run `shipit account add <name> --vault <repo-or-url>` first."
        );
    }
    let name = match wanted {
        Some(name) => name.to_string(),
        None if cfg.accounts.len() == 1 => cfg.accounts.keys().next().unwrap().clone(),
        None => bail!(
            "multiple accounts configured ({}) and no default is set. Run `shipit account use <name>` or pass --account.",
            cfg.accounts.keys().cloned().collect::<Vec<_>>().join(", ")
        ),
    };
    let entry = cfg.accounts.get(&name).cloned().ok_or_else(|| {
        anyhow::anyhow!(
            "account `{name}` not found. Configured accounts: {}",
            cfg.accounts.keys().cloned().collect::<Vec<_>>().join(", ")
        )
    })?;
    Ok((name, entry))
}

pub fn open_vault(requested: Option<&str>) -> Result<(String, Vault)> {
    let (name, entry) = resolve_account(requested)?;
    let dir = vault_cache_dir(&name)?;
    let vault = Vault::open(&entry.vault, &dir)?;
    Ok((name, vault))
}

pub fn open_vault_local(requested: Option<&str>) -> Result<(String, Vault)> {
    let (name, entry) = resolve_account(requested)?;
    let dir = vault_cache_dir(&name)?;
    let vault = Vault::open_local(&entry.vault, &dir)?;
    Ok((name, vault))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn validates_account_names() {
        assert!(validate_name("personal").is_ok());
        assert!(validate_name("work-2026_us.1").is_ok());
        assert!(validate_name("").is_err());
        assert!(validate_name("../escape").is_err());
        assert!(validate_name(".hidden").is_err());
        assert!(validate_name("-flag").is_err());
        assert!(validate_name("bad/name").is_err());
        assert!(validate_name("bad name").is_err());
    }

    #[test]
    fn config_roundtrip_and_resolution() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("config.toml");
        assert_eq!(load_config_at(&path).unwrap(), AccountsConfig::default());

        let mut cfg = AccountsConfig::default();
        cfg.accounts.insert(
            "personal".into(),
            AccountEntry {
                vault: "git@github.com:me/vault.git".into(),
            },
        );
        cfg.accounts.insert(
            "work".into(),
            AccountEntry {
                vault: "git@github.com:corp/vault.git".into(),
            },
        );
        cfg.default = Some("personal".into());

        save_config_at(&path, &cfg).unwrap();
        let loaded = load_config_at(&path).unwrap();
        assert_eq!(loaded, cfg);

        let (name, entry) = resolve_account_from(&loaded, Some("work")).unwrap();
        assert_eq!(name, "work");
        assert_eq!(entry.vault, "git@github.com:corp/vault.git");

        let (name, _) = resolve_account_from(&loaded, loaded.default.as_deref()).unwrap();
        assert_eq!(name, "personal");

        assert!(resolve_account_from(&loaded, Some("missing")).is_err());
    }

    #[test]
    fn resolves_default_config_and_vault_dirs_and_overrides() {
        let home = || Ok(PathBuf::from("/Users/test"));
        assert_eq!(
            resolve_config_dir(None, None, home).unwrap(),
            PathBuf::from("/Users/test/.config/shipit")
        );
        assert_eq!(
            resolve_config_dir(Some("/custom/cfg"), Some("/custom/home"), home).unwrap(),
            PathBuf::from("/custom/cfg")
        );
        assert_eq!(
            resolve_config_dir(None, Some("/custom/home"), home).unwrap(),
            PathBuf::from("/custom/home")
        );

        assert_eq!(
            resolve_vault_dir(None, None, home).unwrap(),
            PathBuf::from("/Users/test/.vault/shipit")
        );
        assert_eq!(
            resolve_vault_dir(Some("/custom/vaults"), Some("/custom/home"), home).unwrap(),
            PathBuf::from("/custom/vaults")
        );
        assert_eq!(
            resolve_vault_dir(None, Some("/custom/home"), home).unwrap(),
            PathBuf::from("/custom/home/vaults")
        );
    }
}
