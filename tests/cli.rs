use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_shipit")
}

fn run_cli(dir: &Path, args: &[&str], ok: bool) -> String {
    let out = Command::new(bin())
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    assert_eq!(out.status.success(), ok, "{args:?}: {out:?}");
    String::from_utf8(out.stdout).unwrap()
}

fn workspace() -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    let p = d.path();
    fs::write(p.join(".gitignore"), ".local/\n*.tmp\n").unwrap();
    fs::write(
        p.join("shipit.toml"),
        r#"[workspace]
shared = ["common"]

[services.a]
dir = "a"
[services.a.commands]
deploy = ["sh", "-c", "test ! -f fail && echo \"$SHIP_SERVICE\" >> \"$SHIP_ROOT/.local/log\""]
echo = ["printf", "%s"]

[services.b]
dir = "b"
[services.b.commands]
deploy = ["sh", "-c", "test ! -f fail && echo \"$SHIP_SERVICE\" >> \"$SHIP_ROOT/.local/log\""]
echo = ["printf", "%s"]
"#,
    )
    .unwrap();
    for n in ["a", "b"] {
        fs::create_dir(p.join(n)).unwrap();
        fs::write(p.join(n).join("keep"), n).unwrap();
    }
    for args in [vec!["init", "-q"], vec!["add", "."]] {
        assert!(Command::new("git")
            .current_dir(p)
            .args(args)
            .status()
            .unwrap()
            .success());
    }
    d
}

#[test]
fn incremental_service_ship() {
    let d = workspace();
    let p = d.path();
    let run = |args: &[&str]| run_cli(p, args, true);
    assert_eq!(run(&["ship", "--dry-run"]), "Ship: a, b\n");
    assert!(!p.join(".local/log").exists());
    run(&["ship"]);
    assert_eq!(fs::read_to_string(p.join(".local/log")).unwrap(), "a\nb\n");
    fs::write(p.join("a/test.tmp"), "ignored").unwrap();
    assert_eq!(run(&["ship"]), "No changed services.\n");
    fs::write(p.join("b/new"), "new").unwrap();
    assert_eq!(run(&["ship"]), "Ship: b\n");
    fs::remove_file(p.join("b/new")).unwrap();
    assert_eq!(run(&["changed"]), "b\n");
    run(&["ship", "a"]);
    assert_eq!(run(&["changed"]), "b\n");
    fs::write(p.join("common"), "x").unwrap();
    assert_eq!(run(&["changed"]), "a\nb\n");
    run_cli(&p.join("b"), &["ship"], true);
    assert_eq!(run(&["changed"]), "a\n");
    assert_eq!(run(&["a", "echo", "--flag", " hello"]), "--flag hello");
    run_cli(p, &["ship", "unknown"], false);
}

#[test]
fn partial_failure_preserves_changed_service() {
    let d = workspace();
    let p = d.path();
    fs::write(p.join("b/fail"), "").unwrap();
    run_cli(p, &["ship"], false);
    assert_eq!(run_cli(p, &["changed"], true), "b\n");
    fs::remove_file(p.join("b/fail")).unwrap();
    assert_eq!(run_cli(p, &["ship"], true), "Ship: b\n");
}

#[test]
fn invalid_inputs_are_rejected() {
    let d = workspace();
    let p = d.path();
    fs::write(
        p.join("shipit.lock"),
        "[bad]\nversion='1'\nplatform='unknown'\nurl='https://example.org'\nsha256='bad'\nbin='bin'\nformat='zip'\n",
    )
    .unwrap();
    run_cli(p, &["tools", "install"], false);
    fs::write(p.join("shipit.toml"), "[services.a]\ndir = '../outside'\n").unwrap();
    run_cli(p, &["list"], false);
}

#[test]
fn refuses_public_vault_before_clone() {
    let d = workspace();
    let gh = d.path().join("gh");
    fs::write(&gh, "#!/bin/sh\necho PUBLIC\n").unwrap();
    fs::set_permissions(&gh, fs::Permissions::from_mode(0o700)).unwrap();
    let out = Command::new(bin())
        .current_dir(d.path())
        .args(["account", "add", "test", "--vault", "org/example"])
        .env("PATH", d.path())
        .env("SHIPIT_HOME", d.path().join(".local"))
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("must be PRIVATE"));
    assert!(!d.path().join(".local/config.toml").exists());
}

#[test]
fn cloudflare_auth_and_provider_env() {
    let d = workspace();
    let p = d.path();
    fs::write(
        p.join("shipit.toml"),
        r#"[workspace]
account = "personal"

[providers.cloudflare]
token_secret = "providers/cloudflare/api-token"
account_id = "acc123"

[services.a]
dir = "a"
[services.a.commands]
check = ["sh", "-c", "printf \"%s|%s\" \"$CLOUDFLARE_API_TOKEN\" \"$TF_VAR_cloudflare_account_id\""]
"#,
    )
    .unwrap();

    // Set up a mock private vault under SHIPIT_HOME
    let home = p.join(".local/home");
    let vault = home.join("vaults/personal");
    fs::create_dir_all(&vault).unwrap();
    fs::write(
        home.join("config.toml"),
        "default = \"personal\"\n\n[accounts.personal]\nvault = \"https://github.com/org/vault.git\"\n",
    )
    .unwrap();
    for args in [
        vec!["init", "-q", "-b", "main"],
        vec![
            "remote",
            "add",
            "origin",
            "https://github.com/org/vault.git",
        ],
    ] {
        assert!(Command::new("git")
            .current_dir(&vault)
            .args(args)
            .status()
            .unwrap()
            .success());
    }

    // Mock curl in a private bin dir
    let bin_dir = p.join(".local/bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let curl = bin_dir.join("curl");
    fs::write(
        &curl,
        "#!/bin/sh\nbody=$(cat)\ncase \"$body\" in\n  *'Bearer cfut_valid_token_123'*) echo '{\"success\":true,\"result\":{\"status\":\"active\"}}' ;;\n  *) echo '{\"success\":false}' >&2; exit 22 ;;\nesac\n",
    )
    .unwrap();
    fs::set_permissions(&curl, fs::Permissions::from_mode(0o700)).unwrap();
    let path_env = format!("{}:{}", bin_dir.display(), std::env::var("PATH").unwrap());

    // Invalid token is rejected and not written to vault
    let mut bad = Command::new(bin())
        .current_dir(p)
        .args(["auth", "login", "cloudflare"])
        .env("PATH", &path_env)
        .env("SHIPIT_HOME", &home)
        .env_remove("CLOUDFLARE_API_TOKEN")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    bad.stdin.take().unwrap().write_all(b"bad_token\n").unwrap();
    assert!(!bad.wait_with_output().unwrap().status.success());
    assert!(!vault
        .join("secrets/providers/cloudflare/api-token")
        .exists());

    // Valid token is verified and stored in vault
    let mut good = Command::new(bin())
        .current_dir(p)
        .args(["auth", "login", "cloudflare"])
        .env("PATH", &path_env)
        .env("SHIPIT_HOME", &home)
        .env_remove("CLOUDFLARE_API_TOKEN")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    good.stdin
        .take()
        .unwrap()
        .write_all(b"cfut_valid_token_123\n")
        .unwrap();
    let good_out = good.wait_with_output().unwrap();
    assert!(good_out.status.success(), "{good_out:?}");
    assert_eq!(
        fs::read_to_string(vault.join("secrets/providers/cloudflare/api-token")).unwrap(),
        "cfut_valid_token_123\n"
    );

    // auth status reads from vault and verifies
    let status = Command::new(bin())
        .current_dir(p)
        .args(["auth", "status", "cloudflare"])
        .env("PATH", &path_env)
        .env("SHIPIT_HOME", &home)
        .env_remove("CLOUDFLARE_API_TOKEN")
        .output()
        .unwrap();
    assert!(status.status.success(), "{status:?}");
    assert_eq!(
        String::from_utf8(status.stdout).unwrap(),
        "cloudflare token active\n"
    );

    // Service custom command receives token and account_id from vault + manifest
    let svc = Command::new(bin())
        .current_dir(p)
        .args(["a", "check"])
        .env("PATH", &path_env)
        .env("SHIPIT_HOME", &home)
        .env_remove("CLOUDFLARE_API_TOKEN")
        .output()
        .unwrap();
    assert!(svc.status.success(), "{svc:?}");
    assert_eq!(
        String::from_utf8(svc.stdout).unwrap(),
        "cfut_valid_token_123|acc123"
    );

    // exec also receives token from vault
    let exec_out = Command::new(bin())
        .current_dir(p)
        .args([
            "exec",
            "sh",
            "-c",
            "printf '%s|%s' \"$CLOUDFLARE_API_TOKEN\" \"$TF_VAR_cloudflare_account_id\"",
        ])
        .env("PATH", &path_env)
        .env("SHIPIT_HOME", &home)
        .env_remove("CLOUDFLARE_API_TOKEN")
        .output()
        .unwrap();
    assert!(exec_out.status.success(), "{exec_out:?}");
    assert_eq!(
        String::from_utf8(exec_out.stdout).unwrap(),
        "cfut_valid_token_123|acc123"
    );

    // secret get reads raw secret bytes to stdout
    let get_out = Command::new(bin())
        .current_dir(p)
        .args(["secret", "get", "providers/cloudflare/api-token"])
        .env("PATH", &path_env)
        .env("SHIPIT_HOME", &home)
        .output()
        .unwrap();
    assert!(get_out.status.success(), "{get_out:?}");
    assert_eq!(
        String::from_utf8(get_out.stdout).unwrap(),
        "cfut_valid_token_123\n"
    );

    // secret list includes the key
    let list_out = Command::new(bin())
        .current_dir(p)
        .args(["secret", "list"])
        .env("PATH", &path_env)
        .env("SHIPIT_HOME", &home)
        .output()
        .unwrap();
    assert!(list_out.status.success(), "{list_out:?}");
    assert_eq!(
        String::from_utf8(list_out.stdout).unwrap(),
        "providers/cloudflare/api-token\n"
    );

    // logout removes the local vault secret
    let logout = Command::new(bin())
        .current_dir(p)
        .args(["auth", "logout", "cloudflare"])
        .env("PATH", &path_env)
        .env("SHIPIT_HOME", &home)
        .output()
        .unwrap();
    assert!(logout.status.success(), "{logout:?}");
    assert!(!vault
        .join("secrets/providers/cloudflare/api-token")
        .exists());
}

#[test]
fn default_vault_lives_under_dot_vault_shipit() {
    let d = workspace();
    let fake_home = d.path().join("fake-home");
    let config_dir = fake_home.join(".config/shipit");
    let vault = fake_home.join(".vault/shipit/personal");
    fs::create_dir_all(&config_dir).unwrap();
    fs::create_dir_all(vault.join("secrets/demo")).unwrap();
    fs::write(
        config_dir.join("config.toml"),
        "default = \"personal\"\n\n[accounts.personal]\nvault = \"https://github.com/org/vault.git\"\n",
    )
    .unwrap();
    fs::write(vault.join("secrets/demo/token"), "hello-vault\n").unwrap();

    let out = Command::new(bin())
        .current_dir(d.path())
        .args(["secret", "get", "demo/token"])
        .env("HOME", &fake_home)
        .env_remove("SHIPIT_HOME")
        .env_remove("SHIPIT_CONFIG_DIR")
        .env_remove("SHIPIT_VAULT_DIR")
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    assert_eq!(String::from_utf8(out.stdout).unwrap(), "hello-vault\n");
}

#[test]
fn vault_backup_and_sync_work_on_unified_bare_repo() {
    let tmp = tempfile::tempdir().unwrap();
    let remote = tmp.path().join("vault.git");
    assert!(Command::new("git")
        .args(["init", "--bare", "-b", "main"])
        .arg(&remote)
        .status()
        .unwrap()
        .success());

    let home1 = tmp.path().join("home1");
    let add1 = Command::new(bin())
        .args(["account", "add", "personal", "--vault", &remote.to_string_lossy()])
        .env("SHIPIT_HOME", &home1)
        .output()
        .unwrap();
    assert!(add1.status.success(), "{add1:?}");

    let mut set_cmd = Command::new(bin())
        .args(["secret", "set", "api/key"])
        .env("SHIPIT_HOME", &home1)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    set_cmd.stdin.take().unwrap().write_all(b"supersecret").unwrap();
    let set_out = set_cmd.wait_with_output().unwrap();
    assert!(set_out.status.success(), "{set_out:?}");

    let backup = Command::new(bin())
        .args(["vault", "backup"])
        .env("SHIPIT_HOME", &home1)
        .output()
        .unwrap();
    assert!(backup.status.success(), "{backup:?}");

    // Second machine adds the same vault and immediately gets the secret
    let home2 = tmp.path().join("home2");
    let add2 = Command::new(bin())
        .args(["account", "add", "personal", "--vault", &remote.to_string_lossy()])
        .env("SHIPIT_HOME", &home2)
        .output()
        .unwrap();
    assert!(add2.status.success(), "{add2:?}");

    let get2 = Command::new(bin())
        .args(["secret", "get", "api/key"])
        .env("SHIPIT_HOME", &home2)
        .output()
        .unwrap();
    assert!(get2.status.success(), "{get2:?}");
    assert_eq!(String::from_utf8(get2.stdout).unwrap(), "supersecret");
}
