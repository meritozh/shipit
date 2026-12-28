use std::fs;
use std::path::PathBuf;

use anyhow::{bail, Context, Result};
use base64::Engine;

use crate::account::{self, AccountEntry};
use crate::asc::{self, AscClient};
use crate::cert;
use crate::vault::{self, Vault};

pub struct AddOptions {
    pub name: String,
    pub vault: String,
    pub issuer: Option<String>,
    pub key: Option<PathBuf>,
    pub key_id: Option<String>,
    pub team: Option<String>,
    pub no_verify: bool,
}

pub fn add(opts: AddOptions) -> Result<()> {
    account::validate_name(&opts.name)?;
    let vault_url = vault::normalize_vault_url(&opts.vault);
    vault::ensure_private_github_vault(&vault_url)?;

    let existing_cfg = account::load_config()?;
    if let Some(existing) = existing_cfg.accounts.get(&opts.name) {
        if existing.vault != vault_url {
            bail!(
                "account `{}` already points to another vault ({})",
                opts.name,
                existing.vault
            );
        }
    }

    let cache_dir = account::vault_cache_dir(&opts.name)?;
    let vault = Vault::open(&vault_url, &cache_dir)?;

    let has_apple_flags = opts.issuer.is_some()
        || opts.key.is_some()
        || opts.key_id.is_some()
        || opts.team.is_some();

    let team_id = if has_apple_flags {
        let issuer = opts.issuer.ok_or_else(|| {
            anyhow::anyhow!("configuring Apple ASC credentials requires --issuer <UUID>")
        })?;
        let key_path = opts.key.ok_or_else(|| {
            anyhow::anyhow!("configuring Apple ASC credentials requires --key <AuthKey.p8>")
        })?;
        let manifest = configure_apple_credentials(
            &vault,
            &issuer,
            &key_path,
            opts.key_id.as_deref(),
            opts.team.as_deref(),
            opts.no_verify,
        )?;
        Some(manifest.team_id)
    } else if vault.is_initialized() {
        let manifest = vault.read_manifest()?;
        let p8_pem = vault.read_api_key_p8()?;
        println!(
            "vault     loaded existing vault (team={}, key={})",
            manifest.team_id, manifest.api_key_id
        );
        if !opts.no_verify {
            let client = AscClient::new(&manifest.issuer_id, &manifest.api_key_id, &p8_pem)?;
            println!("asc       verifying App Store Connect API credentials...");
            client.verify_credentials()?;
            println!("asc       verified ({})", manifest.api_key_id);
        }
        Some(manifest.team_id)
    } else {
        println!("vault     connected ({vault_url})");
        None
    };

    let mut cfg = account::load_config()?;
    cfg.accounts
        .insert(opts.name.clone(), AccountEntry { vault: vault_url });
    if cfg.default.is_none() {
        cfg.default = Some(opts.name.clone());
    }
    account::save_config(&cfg)?;

    let is_default = cfg.default.as_deref() == Some(opts.name.as_str());
    match team_id {
        Some(team) => println!(
            "ok        account `{}` saved{} (team {team})",
            opts.name,
            if is_default { " [default]" } else { "" }
        ),
        None => println!(
            "ok        account `{}` saved{}",
            opts.name,
            if is_default { " [default]" } else { "" }
        ),
    }
    Ok(())
}

pub fn configure_apple_credentials(
    vault: &Vault,
    issuer: &str,
    key_path: &std::path::Path,
    key_id: Option<&str>,
    team: Option<&str>,
    no_verify: bool,
) -> Result<vault::VaultManifest> {
    let key_id = match key_id {
        Some(id) if !id.trim().is_empty() => id.trim().to_string(),
        _ => asc::key_id_from_filename(key_path)?,
    };
    let p8_pem = fs::read_to_string(key_path)
        .with_context(|| format!("failed to read ASC API key {}", key_path.display()))?;

    let client = AscClient::new(issuer, &key_id, &p8_pem)?;
    let detected_team = if !no_verify {
        println!("asc       verifying App Store Connect API credentials...");
        client.verify_credentials()?;
        println!("asc       verified ({key_id})");
        detect_team_id(&client)
    } else {
        None
    };

    let team = match (team, detected_team) {
        (Some(given), Some(detected)) if !given.trim().eq_ignore_ascii_case(&detected) => {
            bail!(
                "--team ({given}) does not match the Team ID detected from your App Store Connect account ({detected})."
            );
        }
        (Some(given), _) => given.to_string(),
        (None, Some(detected)) => {
            println!("asc       auto-detected Team ID: {detected}");
            detected
        }
        (None, None) => {
            bail!("could not auto-detect Team ID from App Store Connect; pass --team <TEAM_ID>.")
        }
    };
    validate_team_id(&team)?;
    if team.trim().eq_ignore_ascii_case(&key_id) {
        bail!(
            "--team ({team}) matches your API Key ID ({key_id}). Pass your 10-character Apple Developer Membership Team ID instead."
        );
    }

    let manifest = vault.init_manifest(&team, issuer, &key_id, &p8_pem)?;
    vault.commit_and_push(&format!(
        "Configure Apple ASC credentials (team {})",
        manifest.team_id
    ))?;
    println!(
        "vault     saved Apple ASC credentials (team={}, key={})",
        manifest.team_id, manifest.api_key_id
    );
    Ok(manifest)
}

pub fn list() -> Result<()> {
    let cfg = account::load_config()?;
    if cfg.accounts.is_empty() {
        println!("No accounts configured.");
        println!("Run `shipit account add <name> --vault <repo-or-url>` to add one.");
        return Ok(());
    }
    for (name, entry) in &cfg.accounts {
        let marker = if cfg.default.as_deref() == Some(name.as_str()) {
            "*"
        } else {
            " "
        };
        let status = account::vault_cache_dir(name)
            .ok()
            .map(|dir| {
                if let Ok(text) = fs::read_to_string(dir.join(crate::vault::VAULT_MANIFEST_FILE)) {
                    if let Ok(m) = toml::from_str::<crate::vault::VaultManifest>(&text) {
                        return format!("team={}", m.team_id);
                    }
                }
                if dir.is_dir() {
                    "synced".to_string()
                } else {
                    "not synced".to_string()
                }
            })
            .unwrap_or_else(|| "not synced".to_string());
        println!("{marker} {name:<16} {status:<18} {}", entry.vault);
    }
    Ok(())
}

pub fn use_account(name: &str) -> Result<()> {
    let mut cfg = account::load_config()?;
    if !cfg.accounts.contains_key(name) {
        bail!("account `{name}` not found");
    }
    cfg.default = Some(name.to_string());
    account::save_config(&cfg)?;
    println!("ok        default account is now `{name}`");
    Ok(())
}

pub fn status(requested: Option<&str>) -> Result<()> {
    let (name, entry) = account::resolve_account(requested)?;
    let dir = account::vault_cache_dir(&name)?;
    let team_suffix = fs::read_to_string(dir.join(crate::vault::VAULT_MANIFEST_FILE))
        .ok()
        .and_then(|t| toml::from_str::<crate::vault::VaultManifest>(&t).ok())
        .map(|m| format!("  team={}", m.team_id))
        .unwrap_or_default();
    println!("{name}  {}{team_suffix}", entry.vault);
    Ok(())
}

pub fn remove(name: &str) -> Result<()> {
    let mut cfg = account::load_config()?;
    if cfg.accounts.remove(name).is_none() {
        bail!("account `{name}` not found");
    }
    if cfg.default.as_deref() == Some(name) {
        cfg.default = cfg.accounts.keys().next().cloned();
    }
    account::save_config(&cfg)?;
    if let Ok(cache_dir) = account::vault_cache_dir(name) {
        if cache_dir.exists() {
            let _ = fs::remove_dir_all(&cache_dir);
        }
    }
    println!("ok        removed local account `{name}` (remote vault untouched)");
    Ok(())
}

fn detect_team_id(client: &AscClient) -> Option<String> {
    if let Ok(certs) = client.list_certificates() {
        for c in certs {
            let Some(b64) = c.certificate_content_b64.as_deref() else {
                continue;
            };
            let Ok(der) = base64::engine::general_purpose::STANDARD.decode(b64.trim()) else {
                continue;
            };
            if let Ok(detailed) = cert::inspect_der_cert(&der) {
                if !detailed.info.team_id.is_empty() {
                    return Some(detailed.info.team_id);
                }
            }
        }
    }
    if let Ok(bundles) = client.list_bundle_ids(None) {
        for b in bundles {
            if let Some(seed) = b.seed_id {
                if validate_team_id(&seed).is_ok() {
                    return Some(seed);
                }
            }
        }
    }
    None
}

fn validate_team_id(team: &str) -> Result<()> {
    let t = team.trim();
    if t.len() != 10 || !t.chars().all(|c| c.is_ascii_alphanumeric()) {
        bail!("invalid Apple Team ID `{team}`: expected a 10-character alphanumeric string");
    }
    Ok(())
}
