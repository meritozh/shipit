use std::env;
use std::fs;
use std::path::Path;
use std::process::Command;

use anyhow::{ensure, Context, Result};

use crate::account;
use crate::commands::auth;
use crate::tools;
use crate::workspace::{run_cmd, Repo};

fn prepare_tools(root: &Path, action: &str, tool: Option<&str>) -> Result<()> {
    let paths = tools::prepare(root, action, tool)?;
    // SAFETY: CLI process is single-threaded when configuring child PATH.
    unsafe { env::set_var("PATH", paths) };
    Ok(())
}

fn open_repo(dir: Option<&Path>, account_override: Option<String>) -> Result<Repo> {
    let start = auth::resolve_start_dir(dir)?;
    let mut repo = Repo::discover_from(&start)?;
    if account_override.is_some() {
        repo.account = account_override;
    }
    Ok(repo)
}

fn selected_services(repo: &Repo, service: Option<&str>) -> Result<Vec<String>> {
    if service.is_some() || repo.current.is_some() {
        Ok(vec![repo.one(service)?.to_owned()])
    } else {
        Ok(repo.services.keys().cloned().collect())
    }
}

fn load_providers(repo: &mut Repo) -> Result<()> {
    if repo.cloudflare.is_some() {
        let key = auth::cf_token_key(repo);
        repo.cloudflare_token = Some(auth::resolve_cf_token(key, repo.account.as_deref())?);
    }
    Ok(())
}

pub fn list(dir: Option<&Path>) -> Result<()> {
    let repo = open_repo(dir, None)?;
    for n in repo.services.keys() {
        println!("{n}");
    }
    Ok(())
}

pub fn changed(dir: Option<&Path>) -> Result<()> {
    let repo = open_repo(dir, None)?;
    for n in repo.services.keys() {
        if repo.changed(n)? {
            println!("{n}");
        }
    }
    Ok(())
}

pub fn tools_cmd(dir: Option<&Path>, action: &str, tool: Option<&str>) -> Result<()> {
    let repo = open_repo(dir, None)?;
    prepare_tools(&repo.root, action, tool)
}

pub fn setup_workspace(dir: Option<&Path>, account_override: Option<String>) -> Result<()> {
    let mut repo = open_repo(dir, account_override)?;
    prepare_tools(&repo.root, "auto", None)?;
    if repo.account.is_some() {
        let (_name, vault) = account::open_vault(repo.account.as_deref())?;
        vault.sync()?;
    }
    if let Some(g) = &repo.gcp {
        auth::auth_gcp("status")?;
        run_cmd(Command::new("gcloud").args([
            "projects",
            "describe",
            &g.project,
            "--format=value(lifecycleState)",
        ]))?;
    }
    if repo.cloudflare.is_some() {
        let key = auth::cf_token_key(&repo).to_string();
        auth::auth_cloudflare("status", &key, repo.account.as_deref())?;
        load_providers(&mut repo)?;
    }
    for n in repo.services.keys() {
        repo.terraform(n, "init")?;
    }
    Ok(())
}

pub fn doctor(dir: Option<&Path>, account_override: Option<String>) -> Result<()> {
    let mut repo = open_repo(dir, account_override)?;
    prepare_tools(&repo.root, "doctor", None)?;
    if let Some(g) = &repo.gcp {
        auth::auth_gcp("status")?;
        run_cmd(Command::new("gcloud").args([
            "projects",
            "describe",
            &g.project,
            "--format=value(lifecycleState)",
        ]))?;
    }
    if repo.cloudflare.is_some() {
        let key = auth::cf_token_key(&repo).to_string();
        auth::auth_cloudflare("status", &key, repo.account.as_deref())?;
        load_providers(&mut repo)?;
    }
    for n in repo.services.keys() {
        repo.terraform(n, "validate")?;
    }
    Ok(())
}

pub fn ship_services(
    dir: Option<&Path>,
    account_override: Option<String>,
    service: Option<&str>,
    dry_run: bool,
) -> Result<()> {
    let mut repo = open_repo(dir, account_override)?;
    let state = repo.root.join(".local/state");
    fs::create_dir_all(&state)?;
    let lock = fs::File::create(state.join("deploy.lock"))?;
    lock.try_lock().context("deployment already running")?;

    let mut targets = vec![];
    for n in selected_services(&repo, service)? {
        if service.is_some() || repo.current.is_some() || repo.changed(&n)? {
            targets.push(n);
        }
    }
    if targets.is_empty() {
        println!("No changed services.");
        return Ok(());
    }
    println!("Ship: {}", targets.join(", "));
    if dry_run {
        return Ok(());
    }
    prepare_tools(&repo.root, "auto", None)?;
    load_providers(&mut repo)?;
    for n in targets {
        repo.execute(&n, "deploy", &[])?;
    }
    Ok(())
}

pub fn plan(dir: Option<&Path>, account_override: Option<String>, service: Option<&str>) -> Result<()> {
    run_batch_action(dir, account_override, service, "plan")
}

pub fn status(dir: Option<&Path>, account_override: Option<String>, service: Option<&str>) -> Result<()> {
    run_batch_action(dir, account_override, service, "status")
}

fn run_batch_action(
    dir: Option<&Path>,
    account_override: Option<String>,
    service: Option<&str>,
    action: &str,
) -> Result<()> {
    let mut repo = open_repo(dir, account_override)?;
    prepare_tools(&repo.root, "auto", None)?;
    let targets = selected_services(&repo, service)?;
    load_providers(&mut repo)?;
    for n in targets {
        println!("== {n} ==");
        repo.execute(&n, action, &[])?;
    }
    Ok(())
}

pub fn restart(dir: Option<&Path>, account_override: Option<String>, service: Option<&str>) -> Result<()> {
    run_single_action(dir, account_override, service, "restart", &[])
}

pub fn ssh(dir: Option<&Path>, account_override: Option<String>, service: Option<&str>) -> Result<()> {
    run_single_action(dir, account_override, service, "ssh", &[])
}

pub fn logs(
    dir: Option<&Path>,
    account_override: Option<String>,
    service: Option<&str>,
    lines: u16,
) -> Result<()> {
    run_single_action(
        dir,
        account_override,
        service,
        "logs",
        &["-n".into(), lines.to_string()],
    )
}

pub fn destroy(dir: Option<&Path>, account_override: Option<String>, service: &str) -> Result<()> {
    run_single_action(dir, account_override, Some(service), "destroy", &[])
}

fn run_single_action(
    dir: Option<&Path>,
    account_override: Option<String>,
    service: Option<&str>,
    action: &str,
    args: &[String],
) -> Result<()> {
    let mut repo = open_repo(dir, account_override)?;
    prepare_tools(&repo.root, "auto", None)?;
    let target = repo.one(service)?.to_owned();
    load_providers(&mut repo)?;
    repo.execute(&target, action, args)
}

pub fn exec(dir: Option<&Path>, account_override: Option<String>, argv: &[String]) -> Result<()> {
    let mut repo = open_repo(dir, account_override)?;
    prepare_tools(&repo.root, "auto", None)?;
    load_providers(&mut repo)?;
    let mut c = Command::new(&argv[0]);
    c.args(&argv[1..]);
    repo.provider_env(&mut c);
    run_cmd(&mut c)
}

pub fn custom(dir: Option<&Path>, account_override: Option<String>, args: &[String]) -> Result<()> {
    ensure!(args.len() >= 2, "expected SERVICE COMMAND [ARGS...]");
    ensure!(
        !matches!(args[1].as_str(), "ship" | "deploy" | "destroy" | "plan"),
        "use the top-level lifecycle command"
    );
    let mut repo = open_repo(dir, account_override)?;
    prepare_tools(&repo.root, "auto", None)?;
    load_providers(&mut repo)?;
    repo.execute(&args[0], &args[1], &args[2..])
}
