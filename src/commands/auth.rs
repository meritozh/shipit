use std::env;
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{bail, ensure, Context, Result};

use crate::account;
use crate::commands::account as cmd_account;
use crate::manifest::ShipitManifest;
use crate::workspace::{run_cmd, Repo};

pub const DEFAULT_CF_TOKEN_SECRET: &str = "providers/cloudflare/api-token";

pub struct AuthOptions {
    pub account: Option<String>,
    pub dir: Option<PathBuf>,
    pub action: String,
    pub provider: String,
    pub issuer: Option<String>,
    pub key: Option<PathBuf>,
    pub key_id: Option<String>,
    pub team: Option<String>,
    pub no_verify: bool,
}

pub fn run(opts: AuthOptions) -> Result<()> {
    match opts.provider.as_str() {
        "gcp" => auth_gcp(&opts.action),
        "cloudflare" => {
            let start = resolve_start_dir(opts.dir.as_deref())?;
            let (token_key, ws_account) = match ShipitManifest::discover(&start)? {
                Some((_, m)) => (
                    m.providers
                        .cloudflare
                        .and_then(|c| c.token_secret)
                        .unwrap_or_else(|| DEFAULT_CF_TOKEN_SECRET.to_string()),
                    m.workspace.account,
                ),
                None => (DEFAULT_CF_TOKEN_SECRET.to_string(), None),
            };
            let effective_account = opts.account.or(ws_account);
            auth_cloudflare(&opts.action, &token_key, effective_account.as_deref())
        }
        "apple" => auth_apple(&opts),
        other => bail!("unsupported auth provider `{other}` (expected gcp, cloudflare, or apple)"),
    }
}

pub fn resolve_start_dir(dir: Option<&Path>) -> Result<PathBuf> {
    let cwd = env::current_dir()?;
    match dir {
        Some(d) if d.is_absolute() => Ok(d.to_path_buf()),
        Some(d) => Ok(cwd.join(d)),
        None => Ok(cwd),
    }
}

pub fn cf_token_key(repo: &Repo) -> &str {
    repo.cloudflare
        .as_ref()
        .and_then(|cf| cf.token_secret.as_deref())
        .unwrap_or(DEFAULT_CF_TOKEN_SECRET)
}

pub fn validate_cf_token(raw: &str) -> Result<String> {
    let token = raw.trim();
    ensure!(
        !token.is_empty()
            && token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'),
        "invalid Cloudflare API token format"
    );
    Ok(token.to_owned())
}

pub fn resolve_cf_token(token_key: &str, account_name: Option<&str>) -> Result<String> {
    if let Ok(raw) = env::var("CLOUDFLARE_API_TOKEN") {
        if !raw.trim().is_empty() {
            return validate_cf_token(&raw);
        }
    }
    let (_name, vault) = account::open_vault_local(account_name)?;
    let data = vault.read_secret(token_key)?;
    let raw = String::from_utf8(data).context("Cloudflare API token is not valid UTF-8")?;
    validate_cf_token(&raw)
}

pub fn verify_cf_token(token: &str) -> Result<()> {
    let mut child = Command::new("curl")
        .args([
            "-fsS",
            "--proto",
            "=https",
            "--max-time",
            "15",
            "-K",
            "-",
            "https://api.cloudflare.com/client/v4/user/tokens/verify",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("Cannot run curl")?;
    if let Some(mut stdin) = child.stdin.take() {
        writeln!(stdin, "header = \"Authorization: Bearer {token}\"")?;
    }
    let out = child.wait_with_output()?;
    ensure!(
        out.status.success(),
        "Cloudflare token verification failed: {}",
        String::from_utf8_lossy(&out.stderr).trim()
    );
    let compact: String = String::from_utf8_lossy(&out.stdout)
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    ensure!(
        compact.contains("\"success\":true") && compact.contains("\"status\":\"active\""),
        "Cloudflare API token is not active"
    );
    Ok(())
}

pub fn auth_cloudflare(action: &str, key: &str, account_name: Option<&str>) -> Result<()> {
    match action {
        "login" => {
            ensure!(
                !io::stdin().is_terminal(),
                "pipe the Cloudflare API token via stdin"
            );
            let mut raw = String::new();
            io::stdin().read_to_string(&mut raw)?;
            let token = validate_cf_token(&raw)?;
            verify_cf_token(&token)?;
            let (_name, vault) = account::open_vault_local(account_name)?;
            vault.write_secret(key, format!("{token}\n").as_bytes())?;
            println!(
                "Cloudflare token verified and saved to vault ({key}). Run `shipit vault backup` to push."
            );
            Ok(())
        }
        "logout" => {
            let (_name, vault) = account::open_vault_local(account_name)?;
            if vault.delete_secret(key)? {
                println!(
                    "Removed Cloudflare token from local vault ({key}). Revoke it in Cloudflare and run `shipit vault backup`."
                );
            } else {
                println!("No Cloudflare token found in local vault ({key}).");
            }
            Ok(())
        }
        "status" => {
            let token = resolve_cf_token(key, account_name)?;
            verify_cf_token(&token)?;
            println!("cloudflare token active");
            Ok(())
        }
        _ => bail!("unsupported auth action {action}"),
    }
}

pub fn auth_gcp(action: &str) -> Result<()> {
    match action {
        "login" => run_cmd(Command::new("gcloud").args(["auth", "login", "--update-adc"])),
        "logout" => {
            run_cmd(Command::new("gcloud").args(["auth", "application-default", "revoke"]))?;
            run_cmd(Command::new("gcloud").args(["auth", "revoke"]))
        }
        "status" => {
            run_cmd(
                Command::new("gcloud")
                    .args(["auth", "print-access-token"])
                    .stdout(Stdio::null()),
            )?;
            run_cmd(
                Command::new("gcloud")
                    .args(["auth", "application-default", "print-access-token"])
                    .stdout(Stdio::null()),
            )?;
            println!("gcloud and ADC authenticated");
            Ok(())
        }
        _ => bail!("unsupported auth action {action}"),
    }
}

fn auth_apple(opts: &AuthOptions) -> Result<()> {
    match opts.action.as_str() {
        "login" => {
            let issuer = opts
                .issuer
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("`auth login apple` requires --issuer <UUID>"))?;
            let key_path = opts.key.as_deref().ok_or_else(|| {
                anyhow::anyhow!("`auth login apple` requires --key <AuthKey.p8>")
            })?;
            let (_name, vault) = account::open_vault(opts.account.as_deref())?;
            cmd_account::configure_apple_credentials(
                &vault,
                issuer,
                key_path,
                opts.key_id.as_deref(),
                opts.team.as_deref(),
                opts.no_verify,
            )?;
            Ok(())
        }
        "status" => {
            let (name, vault) = account::open_vault_local(opts.account.as_deref())?;
            let manifest = vault.read_manifest()?;
            let client = vault.asc_client()?;
            client.verify_credentials()?;
            println!(
                "apple ASC authenticated (account={name}, team={}, key={})",
                manifest.team_id, manifest.api_key_id
            );
            Ok(())
        }
        "logout" => bail!(
            "Apple credentials live in your vault (`vault.toml` / `asc/`); revoke the API key in App Store Connect or run `shipit account remove <name>`"
        ),
        other => bail!("unsupported auth action {other}"),
    }
}
