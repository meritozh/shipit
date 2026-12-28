use std::env;
use std::path::{Path, PathBuf};

use anyhow::{bail, Result};
use clap::{CommandFactory, Parser, Subcommand};
use clap_complete::Shell;

use crate::commands::{
    account, auth, cert, ci, dev, device, profile, refresh, release, secret, service, setup, ship,
    vault,
};
use crate::config;
use crate::detect;
use crate::manifest::ShipitManifest;
use crate::policy::{Channel, Platform};

fn resolve_workspace_account(global_account: Option<String>, dir: Option<&Path>) -> Option<String> {
    if global_account.is_some() {
        return global_account;
    }
    let start = auth::resolve_start_dir(dir).ok()?;
    ShipitManifest::discover(&start)
        .ok()
        .flatten()
        .and_then(|(_, m)| m.workspace.account)
}

pub fn run() -> Result<()> {
    let cli = Cli::parse();
    let global_dir = cli
        .dir
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let global_account = resolve_workspace_account(cli.account, global_dir.as_deref());

    match cli.command {
        Commands::Account { command } => match command {
            AccountCommands::Add {
                name,
                vault,
                issuer,
                key,
                key_id,
                team,
                no_verify,
            } => account::add(account::AddOptions {
                name,
                vault,
                issuer,
                key,
                key_id,
                team,
                no_verify,
            }),
            AccountCommands::List => account::list(),
            AccountCommands::Use { name } => account::use_account(&name),
            AccountCommands::Status => account::status(global_account.as_deref()),
            AccountCommands::Remove { name } => account::remove(&name),
        },
        Commands::Vault { command } => match command {
            VaultCommands::Status => vault::status(global_account.as_deref()),
            VaultCommands::Sync => vault::sync(global_account.as_deref()),
            VaultCommands::Backup => vault::backup(global_account.as_deref()),
        },
        Commands::Secret { command } => match command {
            SecretCommands::List => secret::list(global_account.as_deref()),
            SecretCommands::Get { key } => secret::get(global_account.as_deref(), &key),
            SecretCommands::Set { key } => secret::set(global_account.as_deref(), &key),
            SecretCommands::Import { key, file } => {
                secret::import(global_account.as_deref(), &key, file)
            }
            SecretCommands::Export { key, file } => {
                secret::export(global_account.as_deref(), &key, file)
            }
            SecretCommands::Delete { key } => secret::delete(global_account.as_deref(), &key),
        },
        Commands::Auth {
            action,
            provider,
            issuer,
            key,
            key_id,
            team,
            no_verify,
        } => auth::run(auth::AuthOptions {
            account: global_account,
            dir: global_dir,
            action,
            provider,
            issuer,
            key,
            key_id,
            team,
            no_verify,
        }),
        Commands::Cert { command } => match command {
            CertCommands::List => cert::list(global_account.as_deref()),
            CertCommands::Import {
                path,
                password_stdin,
            } => cert::import(global_account.as_deref(), path, password_stdin),
            CertCommands::Sync { cert_type, create } => cert::sync(cert::SyncOptions {
                account: global_account,
                cert_type,
                create,
            }),
            CertCommands::Revoke { id } => cert::revoke(global_account.as_deref(), &id),
        },
        Commands::Device { command } => match command {
            DeviceCommands::List => device::list(global_account.as_deref()),
            DeviceCommands::Add { udid, name } => {
                device::add(global_account.as_deref(), udid, name)
            }
        },
        Commands::Profile { command } => match command {
            ProfileCommands::List { platform } => {
                profile::list(global_account.as_deref(), platform)
            }
            ProfileCommands::Sync {
                platform,
                channel,
                bundle_id,
                name,
                create_cert,
                force,
            } => profile::sync(profile::SyncOptions {
                account: global_account,
                dir: global_dir,
                platforms: platform,
                channel,
                bundle_id,
                app_name: name,
                create_cert,
                force,
            }),
        },
        Commands::Dev {
            platform,
            no_hooks,
            args,
        } => dev::run(dev::DevOptions {
            account: global_account,
            dir: global_dir,
            platform,
            no_hooks,
            args,
        }),
        Commands::Ship {
            service,
            dry_run,
            platform,
            channel,
            upload,
            install,
            device,
            no_sync,
            create_cert,
            bump_build,
        } => {
            let has_app_flags = channel.is_some()
                || platform.is_some()
                || upload
                || install
                || device.is_some()
                || no_sync
                || create_cert
                || bump_build;
            let has_service_flags = service.is_some() || dry_run;
            if has_app_flags && has_service_flags {
                bail!(
                    "cannot combine NSH app flags (--platform/--channel/...) with a service name or --dry-run"
                );
            }
            if has_app_flags {
                let channel = channel.ok_or_else(|| {
                    anyhow::anyhow!(
                        "shipping an NSH app requires --channel <developer-id|app-store|adhoc|development>"
                    )
                })?;
                return ship::run(ship::ShipOptions {
                    account: global_account,
                    dir: global_dir,
                    platforms: platform.unwrap_or_else(|| vec![Platform::MacOs]),
                    channel,
                    upload,
                    install,
                    device_query: device,
                    sync: !no_sync,
                    create_cert,
                    bump_build,
                });
            }
            if has_service_flags {
                return service::ship_services(
                    global_dir.as_deref(),
                    global_account,
                    service.as_deref(),
                    dry_run,
                );
            }
            let start = auth::resolve_start_dir(global_dir.as_deref())?;
            if let Some((_, m)) = ShipitManifest::discover(&start)? {
                if !m.services.is_empty() {
                    return service::ship_services(
                        global_dir.as_deref(),
                        global_account,
                        None,
                        false,
                    );
                }
            }
            bail!(
                "pass --channel <developer-id|app-store|adhoc|development> to ship an NSH app, or define [services] in shipit.toml"
            )
        }
        Commands::Setup {
            platform,
            channel,
            vault_key,
            create_cert,
            clean,
        } => {
            let has_app_flags = channel.is_some()
                || platform.is_some()
                || vault_key.is_some()
                || create_cert
                || clean;
            if has_app_flags {
                let channel = channel.ok_or_else(|| {
                    anyhow::anyhow!(
                        "configuring an NSH CI workflow requires --channel <developer-id|app-store|adhoc>"
                    )
                })?;
                return setup::run(setup::Options {
                    account: global_account,
                    dir: global_dir,
                    platforms: platform.unwrap_or_else(|| vec![Platform::MacOs]),
                    channel,
                    vault_key,
                    create_cert,
                    clean,
                });
            }
            let start = auth::resolve_start_dir(global_dir.as_deref())?;
            if let Some((root, m)) = ShipitManifest::discover(&start)? {
                if m.has_services_workspace(&root) {
                    return service::setup_workspace(global_dir.as_deref(), global_account);
                }
            }
            bail!(
                "pass --channel <developer-id|app-store|adhoc> to configure an NSH CI workflow, or define services/providers in shipit.toml"
            )
        }
        Commands::Doctor => service::doctor(global_dir.as_deref(), global_account),
        Commands::List => service::list(global_dir.as_deref()),
        Commands::Changed => service::changed(global_dir.as_deref()),
        Commands::Plan { service: svc } => {
            service::plan(global_dir.as_deref(), global_account, svc.as_deref())
        }
        Commands::Status { service: svc } => {
            service::status(global_dir.as_deref(), global_account, svc.as_deref())
        }
        Commands::Logs {
            service: svc,
            lines,
        } => service::logs(global_dir.as_deref(), global_account, svc.as_deref(), lines),
        Commands::Restart { service: svc } => {
            service::restart(global_dir.as_deref(), global_account, svc.as_deref())
        }
        Commands::Ssh { service: svc } => {
            service::ssh(global_dir.as_deref(), global_account, svc.as_deref())
        }
        Commands::Destroy { service: svc } => {
            service::destroy(global_dir.as_deref(), global_account, &svc)
        }
        Commands::Tools { action, tool } => {
            service::tools_cmd(global_dir.as_deref(), &action, tool.as_deref())
        }
        Commands::Exec { argv } => service::exec(global_dir.as_deref(), global_account, &argv),
        Commands::Refresh { platform, channel } => {
            refresh::run(platform, channel, global_dir.as_deref())
        }
        Commands::Release { spec } => release::run(&spec, global_dir.as_deref()),
        Commands::Ci {
            platform,
            channel,
            no_upload,
        } => ci::run(platform, channel, !no_upload, global_dir.as_deref()),
        Commands::WarmCache => ci::warm_cache(global_dir.as_deref()),
        Commands::NshVersion => {
            let cwd = env::current_dir()?;
            let app_dir = config::resolve_layout(&cwd, global_dir.as_deref())
                .map(|l| l.app_dir)
                .unwrap_or(cwd);
            if let Some(tag) = detect::detect_nsh_version(&app_dir) {
                println!("{tag}");
            }
            Ok(())
        }
        Commands::Completions { shell } => {
            let mut cmd = Cli::command();
            let bin_name = env!("CARGO_PKG_NAME");
            clap_complete::generate(shell, &mut cmd, bin_name, &mut std::io::stdout());
            Ok(())
        }
        Commands::Custom(args) => service::custom(global_dir.as_deref(), global_account, &args),
    }
}

#[derive(Parser)]
#[command(
    about = "Unified CLI to ship NSH macOS/iOS apps and backend services from a shared private Git vault",
    version
)]
struct Cli {
    /// Override the default vault account name
    #[arg(long, global = true, env = "SHIPIT_ACCOUNT")]
    account: Option<String>,
    /// Working directory or app subdirectory inside the repository
    #[arg(long, global = true, env = "SHIPIT_DIR")]
    dir: Option<String>,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Manage accounts backed by private Git vaults
    Account {
        #[command(subcommand)]
        command: AccountCommands,
    },
    /// Inspect, sync, and back up the active private Git vault
    Vault {
        #[command(subcommand)]
        command: VaultCommands,
    },
    /// Manage secrets stored inside the active private Git vault
    Secret {
        #[command(subcommand)]
        command: SecretCommands,
    },
    /// Authenticate providers (gcp, cloudflare, apple)
    Auth {
        #[arg(value_parser = ["login", "logout", "status"])]
        action: String,
        #[arg(default_value = "gcp", value_parser = ["gcp", "cloudflare", "apple"])]
        provider: String,
        /// App Store Connect Issuer UUID (for `auth login apple`)
        #[arg(long)]
        issuer: Option<String>,
        /// App Store Connect API key .p8 file (for `auth login apple`)
        #[arg(long)]
        key: Option<PathBuf>,
        /// App Store Connect Key ID (inferred from AuthKey_<ID>.p8 if omitted)
        #[arg(long)]
        key_id: Option<String>,
        /// 10-character Apple Team ID (auto-detected if omitted)
        #[arg(long)]
        team: Option<String>,
        /// Skip verifying credentials against App Store Connect API
        #[arg(long)]
        no_verify: bool,
    },
    /// Manage Apple signing certificates in the private vault & App Store Connect
    Cert {
        #[command(subcommand)]
        command: CertCommands,
    },
    /// Manage registered iOS devices & discover connected physical devices
    Device {
        #[command(subcommand)]
        command: DeviceCommands,
    },
    /// Manage Apple Bundle IDs & provisioning profiles in the private vault & App Store Connect
    Profile {
        #[command(subcommand)]
        command: ProfileCommands,
    },
    /// Run an NSH app in development mode with hot reload (signed via the vault on macOS)
    Dev {
        /// Target platform (macos = AppKit host with vault signing, ios = iOS Simulator)
        #[arg(long, value_enum, default_value_t = Platform::MacOs)]
        platform: Platform,
        /// Skip running shipit.toml pre_build hooks
        #[arg(long)]
        no_hooks: bool,
        /// Extra arguments passed directly to `nsh run` (after `--`)
        #[arg(last = true)]
        args: Vec<String>,
    },
    /// Ship an NSH app (--channel ...) or deploy changed/selected services
    Ship {
        /// Service name to deploy (services workspace)
        service: Option<String>,
        /// Show which services would be shipped without executing
        #[arg(long)]
        dry_run: bool,
        /// Target Apple platform (macos or ios; comma-separated for multiple, e.g. macos,ios)
        #[arg(long, value_enum, value_delimiter = ',')]
        platform: Option<Vec<Platform>>,
        /// Apple signing channel (developer-id, app-store, adhoc, development)
        #[arg(long, value_enum)]
        channel: Option<Channel>,
        /// Upload App Store builds (.pkg / .ipa) to App Store Connect / TestFlight
        #[arg(long)]
        upload: bool,
        /// Install the built Apple package locally (/Applications on macOS, connected iOS device)
        #[arg(long)]
        install: bool,
        /// Target iOS device name, UDID, or CoreDevice identifier (used with --install on iOS)
        #[arg(long)]
        device: Option<String>,
        /// Use existing Vault certs/profiles without contacting App Store Connect first
        #[arg(long)]
        no_sync: bool,
        /// Explicitly allow creating a new Developer ID certificate if none exists in the vault
        #[arg(long)]
        create_cert: bool,
        /// Increment the build number before packaging and persist it to version files
        #[arg(long, alias = "inc-build")]
        bump_build: bool,
    },
    /// Configure NSH GitHub Actions workflow (--channel ...) or initialize services workspace tools/infra
    Setup {
        /// Target Apple platform (macos or ios; comma-separated for multiple, e.g. macos,ios)
        #[arg(long, value_enum, value_delimiter = ',')]
        platform: Option<Vec<Platform>>,
        /// Apple signing channel (developer-id, app-store, adhoc)
        #[arg(long, value_enum)]
        channel: Option<Channel>,
        /// Custom SSH private key file for CI read-only access to the private vault
        #[arg(long)]
        vault_key: Option<PathBuf>,
        /// Explicitly allow creating a new Developer ID certificate if missing from the vault
        #[arg(long)]
        create_cert: bool,
        /// Clean up legacy repo-level APPLE_* secrets, stale workflow files, and reset workflow channels
        #[arg(long)]
        clean: bool,
    },
    /// Check locked tools, provider auth, and Terraform configuration
    Doctor,
    /// List services defined in shipit.toml
    List,
    /// Show services whose inputs differ from their last successful ship
    Changed,
    /// Run Terraform plan / service plan command
    Plan { service: Option<String> },
    /// Show status for services
    Status { service: Option<String> },
    /// Show logs for a service
    Logs {
        service: Option<String>,
        #[arg(short = 'n', default_value_t = 60)]
        lines: u16,
    },
    /// Restart a service
    Restart { service: Option<String> },
    /// Open SSH session for a service
    Ssh { service: Option<String> },
    /// Destroy a service and its Terraform resources
    Destroy { service: String },
    /// Manage locked workspace tools declared in shipit.lock
    Tools {
        #[arg(value_parser = ["list", "install", "update", "clean"])]
        action: String,
        tool: Option<String>,
    },
    /// Execute a command with locked workspace tools and provider environment variables
    Exec {
        #[arg(trailing_var_arg = true, required = true, allow_hyphen_values = true)]
        argv: Vec<String>,
    },
    /// Regenerate NSH shipping workflow without re-uploading secrets
    Refresh {
        /// Target platform (macos or ios; comma-separated for multiple, e.g. macos,ios)
        #[arg(long, value_enum, value_delimiter = ',', default_values_t = [Platform::MacOs])]
        platform: Vec<Platform>,
        /// Ensure this signing channel is included in the workflow
        #[arg(long, value_enum)]
        channel: Option<Channel>,
    },
    /// Bump NSH app version, commit, tag, and push to trigger CI
    Release {
        /// vX.Y.Z, or major / minor / patch
        spec: String,
    },
    /// Build, sign, notarize, or upload NSH app to App Store Connect. Only runs on GitHub Actions.
    Ci {
        /// Target platform (macos or ios; comma-separated for multiple, e.g. macos,ios)
        #[arg(long, value_enum, value_delimiter = ',', default_values_t = [Platform::MacOs])]
        platform: Vec<Platform>,
        #[arg(long, value_enum)]
        channel: Channel,
        /// Skip uploading App Store artifacts to App Store Connect
        #[arg(long)]
        no_upload: bool,
    },
    /// Build without signing to warm the default-branch Rust CI cache
    WarmCache,
    /// Print the NSH CLI release tag (e.g. v0.8.0) matching this repo, if detected
    NshVersion,
    /// Generate shell completion script (defaults to zsh)
    Completions {
        /// Target shell (defaults to zsh)
        #[arg(value_enum, default_value_t = Shell::Zsh)]
        shell: Shell,
    },
    #[command(external_subcommand)]
    Custom(Vec<String>),
}

#[derive(Subcommand)]
enum AccountCommands {
    /// Add an account backed by a private Git vault (accepts owner/repo or git URL)
    Add {
        /// Local account name (e.g. personal, work)
        name: String,
        /// Private Git repository (owner/repo or full git URL)
        #[arg(long)]
        vault: String,
        /// Optional App Store Connect Issuer UUID (for Apple signing)
        #[arg(long)]
        issuer: Option<String>,
        /// Optional App Store Connect API key .p8 file (for Apple signing)
        #[arg(long)]
        key: Option<PathBuf>,
        /// Optional App Store Connect Key ID (inferred from AuthKey_<ID>.p8 if omitted)
        #[arg(long)]
        key_id: Option<String>,
        /// Optional 10-character Apple Team ID (auto-detected if omitted)
        #[arg(long)]
        team: Option<String>,
        /// Skip verifying credentials against App Store Connect API
        #[arg(long)]
        no_verify: bool,
    },
    /// List configured accounts
    List,
    /// Set the default account
    Use {
        /// Account name
        name: String,
    },
    /// Show the active account and vault URL
    Status,
    /// Remove a local account entry (does not touch the remote vault)
    Remove {
        /// Account name
        name: String,
    },
}

#[derive(Subcommand)]
enum VaultCommands {
    /// Show local git status of the active vault
    Status,
    /// Pull latest changes from the remote vault
    Sync,
    /// Commit and push local vault changes to the remote repository
    Backup,
}

#[derive(Subcommand)]
enum SecretCommands {
    /// List secret keys stored under `secrets/` in the vault
    List,
    /// Print raw secret bytes to stdout
    Get { key: String },
    /// Save a secret from piped stdin into the local vault
    Set { key: String },
    /// Import a file as a secret in the local vault
    Import {
        key: String,
        #[arg(long)]
        file: PathBuf,
    },
    /// Export a secret from the vault to a new local file
    Export {
        key: String,
        #[arg(long)]
        file: PathBuf,
    },
    /// Delete a secret from the local vault
    Delete { key: String },
}

#[derive(Subcommand)]
enum CertCommands {
    /// List certificates in the vault and App Store Connect
    List,
    /// Import an existing local .p12 certificate (with its password) into the private vault
    Import {
        /// Path to the .p12 file
        path: PathBuf,
        /// Read the .p12 password from stdin instead of prompting
        #[arg(long)]
        password_stdin: bool,
    },
    /// Ensure signing certificates exist in the vault (issues missing certs via ASC API)
    Sync {
        /// Which certificate type to sync
        #[arg(long = "type", value_enum, default_value_t = cert::CertTypeArg::All)]
        cert_type: cert::CertTypeArg,
        /// Explicitly allow creating a new Developer ID certificate (guarded by default)
        #[arg(long)]
        create: bool,
    },
    /// Revoke a certificate in App Store Connect by its ASC ID (also removes it from the vault)
    Revoke {
        /// App Store Connect certificate ID (from `cert list`)
        id: String,
    },
}

#[derive(Subcommand)]
enum DeviceCommands {
    /// List connected physical iOS devices and devices registered in App Store Connect
    List,
    /// Register an iOS device (auto-discovers connected devices if UDID is omitted)
    Add {
        /// Device UDID (omit to auto-register all available connected physical iOS devices)
        udid: Option<String>,
        /// Custom device display name (used when passing an explicit UDID)
        #[arg(long)]
        name: Option<String>,
    },
}

#[derive(Subcommand)]
enum ProfileCommands {
    /// List provisioning profiles in the vault and App Store Connect
    List {
        /// Filter by platform (macos or ios; comma-separated for multiple, e.g. macos,ios)
        #[arg(long, value_enum, value_delimiter = ',')]
        platform: Option<Vec<Platform>>,
    },
    /// Ensure Bundle ID and provisioning profile exist and are up to date in the vault
    Sync {
        /// Target platform (macos or ios; comma-separated for multiple, e.g. macos,ios)
        #[arg(long, value_enum, value_delimiter = ',', required = true)]
        platform: Vec<Platform>,
        /// Profile channel (development, adhoc, app-store)
        #[arg(long, value_enum)]
        channel: Channel,
        /// Explicit Bundle ID (auto-detected from current repo if omitted)
        #[arg(long)]
        bundle_id: Option<String>,
        /// App display name used if registering a new Bundle ID
        #[arg(long)]
        name: Option<String>,
        /// Explicitly allow creating a new Developer ID certificate if needed
        #[arg(long)]
        create_cert: bool,
        /// Force regenerating provisioning profile(s) even if an active one already exists
        #[arg(long)]
        force: bool,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_empty_dir_flag() {
        let cli = Cli::try_parse_from(["shipit", "nsh-version", "--dir", ""]).unwrap();
        assert_eq!(cli.dir.as_deref(), Some(""));
    }

    #[test]
    fn ship_accepts_bump_build_and_alias() {
        let cli = Cli::try_parse_from([
            "shipit",
            "ship",
            "--platform",
            "ios",
            "--channel",
            "app-store",
            "--upload",
            "--bump-build",
        ])
        .unwrap();
        match cli.command {
            Commands::Ship {
                platform,
                bump_build,
                ..
            } => {
                assert_eq!(platform, Some(vec![Platform::Ios]));
                assert!(bump_build);
            }
            _ => panic!("expected Ship command"),
        }

        let cli_alias = Cli::try_parse_from([
            "shipit",
            "ship",
            "--platform",
            "ios",
            "--channel",
            "app-store",
            "--inc-build",
        ])
        .unwrap();
        match cli_alias.command {
            Commands::Ship { bump_build, .. } => assert!(bump_build),
            _ => panic!("expected Ship command"),
        }
    }

    #[test]
    fn ship_parses_service_target_and_dry_run() {
        let cli = Cli::try_parse_from(["shipit", "ship", "web", "--dry-run"]).unwrap();
        match cli.command {
            Commands::Ship {
                service,
                dry_run,
                channel,
                ..
            } => {
                assert_eq!(service.as_deref(), Some("web"));
                assert!(dry_run);
                assert_eq!(channel, None);
            }
            _ => panic!("expected Ship command"),
        }
    }

    #[test]
    fn parses_comma_separated_platforms_across_commands() {
        let cli = Cli::try_parse_from([
            "shipit",
            "ship",
            "--platform=macos,ios",
            "--channel",
            "app-store",
            "--upload",
        ])
        .unwrap();
        match cli.command {
            Commands::Ship { platform, .. } => {
                assert_eq!(platform, Some(vec![Platform::MacOs, Platform::Ios]));
            }
            _ => panic!("expected Ship command"),
        }

        let cli = Cli::try_parse_from([
            "shipit",
            "setup",
            "--platform",
            "macos,ios",
            "--channel",
            "app-store",
        ])
        .unwrap();
        match cli.command {
            Commands::Setup { platform, .. } => {
                assert_eq!(platform, Some(vec![Platform::MacOs, Platform::Ios]));
            }
            _ => panic!("expected Setup command"),
        }

        let cli = Cli::try_parse_from(["shipit", "refresh", "--platform=macos,ios"]).unwrap();
        match cli.command {
            Commands::Refresh { platform, .. } => {
                assert_eq!(platform, vec![Platform::MacOs, Platform::Ios]);
            }
            _ => panic!("expected Refresh command"),
        }

        let cli = Cli::try_parse_from([
            "shipit",
            "ci",
            "--platform=macos,ios",
            "--channel",
            "app-store",
        ])
        .unwrap();
        match cli.command {
            Commands::Ci { platform, .. } => {
                assert_eq!(platform, vec![Platform::MacOs, Platform::Ios]);
            }
            _ => panic!("expected Ci command"),
        }

        let cli = Cli::try_parse_from([
            "shipit",
            "profile",
            "sync",
            "--platform=macos,ios",
            "--channel",
            "app-store",
        ])
        .unwrap();
        match cli.command {
            Commands::Profile {
                command: ProfileCommands::Sync { platform, .. },
            } => {
                assert_eq!(platform, vec![Platform::MacOs, Platform::Ios]);
            }
            _ => panic!("expected Profile Sync command"),
        }

        let cli =
            Cli::try_parse_from(["shipit", "profile", "list", "--platform=macos,ios"]).unwrap();
        match cli.command {
            Commands::Profile {
                command: ProfileCommands::List { platform },
            } => {
                assert_eq!(platform, Some(vec![Platform::MacOs, Platform::Ios]));
            }
            _ => panic!("expected Profile List command"),
        }
    }

    #[test]
    fn default_platforms_and_repeated_flags_work() {
        let ship_default =
            Cli::try_parse_from(["shipit", "ship", "--channel", "developer-id"]).unwrap();
        match ship_default.command {
            Commands::Ship {
                platform, channel, ..
            } => {
                assert_eq!(platform, None);
                assert_eq!(channel, Some(Channel::DeveloperId));
            }
            _ => panic!("expected Ship command"),
        }

        let repeated = Cli::try_parse_from([
            "shipit",
            "ship",
            "--platform",
            "macos",
            "--platform",
            "ios",
            "--channel",
            "app-store",
        ])
        .unwrap();
        match repeated.command {
            Commands::Ship { platform, .. } => {
                assert_eq!(platform, Some(vec![Platform::MacOs, Platform::Ios]));
            }
            _ => panic!("expected Ship command"),
        }

        // profile sync still requires --platform
        assert!(Cli::try_parse_from(["shipit", "profile", "sync", "--channel", "app-store"]).is_err());
        // invalid / empty --platform values are rejected
        assert!(Cli::try_parse_from([
            "shipit",
            "ship",
            "--platform=",
            "--channel",
            "app-store"
        ])
        .is_err());
        assert!(Cli::try_parse_from([
            "shipit",
            "ship",
            "--platform=macos,invalid",
            "--channel",
            "app-store"
        ])
        .is_err());
    }

    #[test]
    fn ship_accepts_install_and_device_flags() {
        let cli = Cli::try_parse_from([
            "shipit",
            "ship",
            "--platform",
            "macos",
            "--channel",
            "developer-id",
            "--install",
        ])
        .unwrap();
        match cli.command {
            Commands::Ship {
                install, device, ..
            } => {
                assert!(install);
                assert_eq!(device, None);
            }
            _ => panic!("expected Ship command"),
        }

        let cli_ios = Cli::try_parse_from([
            "shipit",
            "ship",
            "--platform",
            "ios",
            "--channel",
            "adhoc",
            "--install",
            "--device",
            "My iPhone",
        ])
        .unwrap();
        match cli_ios.command {
            Commands::Ship {
                platform,
                install,
                device,
                ..
            } => {
                assert_eq!(platform, Some(vec![Platform::Ios]));
                assert!(install);
                assert_eq!(device.as_deref(), Some("My iPhone"));
            }
            _ => panic!("expected Ship command"),
        }
    }

    #[test]
    fn parses_external_service_custom_subcommand() {
        let cli = Cli::try_parse_from(["shipit", "web", "greet", "--flag", "hello"]).unwrap();
        match cli.command {
            Commands::Custom(args) => {
                assert_eq!(args, vec!["web", "greet", "--flag", "hello"]);
            }
            _ => panic!("expected Custom command"),
        }
    }
}
