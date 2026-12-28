use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use anyhow::{bail, ensure, Context, Result};
use sha2::{Digest, Sha256};

use crate::account;
use crate::manifest::{
    CloudflareProvider, GcpProvider, ServiceSpec, ShipitManifest, MANIFEST_FILE,
};

pub struct Service {
    pub path: PathBuf,
    pub watch: Vec<PathBuf>,
    pub infra_dir: Option<PathBuf>,
    pub commands: BTreeMap<String, Vec<String>>,
    pub env: BTreeMap<String, String>,
}

pub struct Repo {
    pub root: PathBuf,
    pub account: Option<String>,
    shared: Vec<PathBuf>,
    pub services: BTreeMap<String, Service>,
    pub gcp: Option<GcpProvider>,
    pub cloudflare: Option<CloudflareProvider>,
    pub cloudflare_token: Option<String>,
    pub current: Option<String>,
}

pub fn check_relative(p: &Path) -> Result<()> {
    ensure!(
        !p.as_os_str().is_empty()
            && p.components()
                .all(|c| matches!(c, Component::Normal(x) if x != ".git" && x != ".local")),
        "expected a relative workspace path: {}",
        p.display()
    );
    Ok(())
}

pub fn run_cmd(c: &mut Command) -> Result<()> {
    let name = c.get_program().to_string_lossy().into_owned();
    let status = c.status().with_context(|| format!("Cannot run {name}"))?;
    ensure!(status.success(), "{name} exited with {status}");
    Ok(())
}

fn atomic_write(path: &Path, data: &[u8]) -> Result<()> {
    let dir = path.parent().context("missing parent")?;
    fs::create_dir_all(dir)?;
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    tmp.write_all(data)?;
    tmp.persist(path)?;
    Ok(())
}

impl Repo {
    pub fn discover_from(start: &Path) -> Result<Self> {
        let cwd = start.canonicalize().unwrap_or_else(|_| start.to_path_buf());
        let (root, manifest) = ShipitManifest::discover(&cwd)?
            .with_context(|| format!("No {MANIFEST_FILE} in this directory or its parents"))?;
        Self::from_manifest(root, cwd, manifest)
    }

    pub fn from_manifest(root: PathBuf, cwd: PathBuf, manifest: ShipitManifest) -> Result<Self> {
        let mut services = BTreeMap::new();
        let mut current = None;
        for (name, spec) in manifest.services {
            let svc = resolve_service(&root, &cwd, &name, spec, &mut current)?;
            services.insert(name, svc);
        }
        Ok(Self {
            root,
            services,
            current,
            account: manifest.workspace.account,
            shared: manifest.workspace.shared,
            gcp: manifest.providers.gcp,
            cloudflare: manifest.providers.cloudflare,
            cloudflare_token: None,
        })
    }

    pub fn one<'a>(&'a self, arg: Option<&'a str>) -> Result<&'a str> {
        let n = arg
            .or(self.current.as_deref())
            .context("specify a service")?;
        ensure!(self.services.contains_key(n), "unknown service {n}");
        Ok(n)
    }

    pub fn state(&self, n: &str) -> PathBuf {
        self.root.join(".local/state").join(format!("{n}.sha256"))
    }

    pub fn fingerprint(&self, n: &str) -> Result<String> {
        let svc = &self.services[n];
        let mut cmd = Command::new("git");
        cmd.current_dir(&self.root)
            .args([
                "ls-files",
                "-z",
                "--cached",
                "--others",
                "--exclude-standard",
                "--",
            ])
            .arg(svc.path.strip_prefix(&self.root)?);
        for p in self.shared.iter().chain(&svc.watch) {
            check_relative(p)?;
            cmd.arg(p);
        }
        let out = cmd.env("GIT_LITERAL_PATHSPECS", "1").output()?;
        ensure!(
            out.status.success(),
            "cannot enumerate deployment inputs with git"
        );
        let mut paths: Vec<_> = out
            .stdout
            .split(|b| *b == 0)
            .filter(|s| !s.is_empty())
            .collect();
        paths.sort_unstable();
        paths.dedup();
        let mut hash = Sha256::new();
        for raw in paths {
            let path = self.root.join(std::str::from_utf8(raw)?);
            let meta = match fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            };
            hash.update(raw);
            hash.update([0]);
            hash.update((meta.permissions().mode() & 0o111).to_be_bytes());
            if meta.is_symlink() {
                hash.update([1]);
                hash.update(Sha256::digest(
                    fs::read_link(path)?.as_os_str().as_encoded_bytes(),
                ));
            } else {
                ensure!(meta.is_file(), "unsupported input {}", path.display());
                hash.update([0]);
                let mut h = Sha256::new();
                io::copy(&mut fs::File::open(path)?, &mut h)?;
                hash.update(h.finalize());
            }
        }
        Ok(format!("{:x}", hash.finalize()))
    }

    pub fn changed(&self, n: &str) -> Result<bool> {
        let stamp = self.state(n);
        Ok(!stamp.try_exists()? || fs::read_to_string(stamp)? != self.fingerprint(n)?)
    }

    pub fn provider_env(&self, c: &mut Command) {
        if let Some(g) = &self.gcp {
            c.env("CLOUDSDK_CORE_PROJECT", &g.project)
                .env("CLOUDSDK_COMPUTE_ZONE", &g.zone)
                .env("TF_VAR_project", &g.project)
                .env("TF_VAR_zone", &g.zone);
        }
        if let Some(cf) = &self.cloudflare {
            if let Some(token) = &self.cloudflare_token {
                c.env("CLOUDFLARE_API_TOKEN", token);
            }
            if let Some(account_id) = &cf.account_id {
                c.env("TF_VAR_cloudflare_account_id", account_id);
            }
        }
    }

    pub fn base(&self, n: &str, program: &str) -> Command {
        let s = &self.services[n];
        let mut c = Command::new(program);
        c.current_dir(&s.path)
            .env("SHIP_ROOT", &self.root)
            .env("SHIP_SERVICE", n)
            .env("SHIP_DATA", self.root.join(".local/services").join(n));
        if let Ok(exe) = env::current_exe() {
            c.env("SHIP_BIN", exe);
        }
        if let Some(account) = &self.account {
            c.env("SHIP_ACCOUNT", account);
        }
        self.provider_env(&mut c);
        c.envs(&s.env);
        c
    }

    pub fn terraform(&self, n: &str, action: &str) -> Result<()> {
        let Some(infra_dir) = &self.services[n].infra_dir else {
            return Ok(());
        };
        let mut cmd = self.base(n, "terraform");
        cmd.arg(format!("-chdir={}", infra_dir.display()))
            .arg(action);
        if matches!(action, "init" | "plan") {
            cmd.arg("-input=false");
        }
        run_cmd(&mut cmd)
    }

    pub fn execute(&self, n: &str, action: &str, args: &[String]) -> Result<()> {
        let s = self.services.get(n).context("unknown service")?;
        if action == "destroy" {
            ensure!(args.is_empty(), "destroy takes no forwarded arguments");
        }
        let hook = s.commands.get(action);
        let tf = s.infra_dir.is_some() && matches!(action, "plan" | "deploy" | "destroy");
        ensure!(hook.is_some() || tf, "{n} does not define {action}");
        if tf {
            self.terraform(n, "init")?;
        }
        let before = if action == "deploy" {
            Some(self.fingerprint(n)?)
        } else {
            None
        };
        if tf {
            self.terraform(n, if action == "deploy" { "apply" } else { action })?;
        }
        if let Some(argv) = hook {
            let Some((exe, rest)) = argv.split_first() else {
                bail!("empty command {action}")
            };
            run_cmd(self.base(n, exe).args(rest).args(args))?;
        }
        if let Some(stamp) = before {
            ensure!(
                self.fingerprint(n)? == stamp,
                "inputs changed while shipping {n}, run ship again"
            );
            atomic_write(&self.state(n), stamp.as_bytes())?;
        } else if action == "destroy" && self.state(n).exists() {
            fs::remove_file(self.state(n))?;
        }
        Ok(())
    }
}

fn resolve_service(
    root: &Path,
    cwd: &Path,
    name: &str,
    spec: ServiceSpec,
    current: &mut Option<String>,
) -> Result<Service> {
    account::validate_name(name)?;
    let rel_dir = spec.dir.unwrap_or_else(|| PathBuf::from(name));
    check_relative(&rel_dir)?;
    let path = root
        .join(&rel_dir)
        .canonicalize()
        .with_context(|| format!("service `{name}` directory not found: {}", rel_dir.display()))?;
    ensure!(
        path.starts_with(root) && path != root,
        "service `{name}` escapes workspace"
    );
    if cwd.starts_with(&path) {
        ensure!(current.is_none(), "overlapping services");
        *current = Some(name.to_string());
    }
    let infra_dir = match spec.infra {
        Some(infra) => {
            let dir = infra.directory().to_path_buf();
            check_relative(&dir)?;
            Some(dir)
        }
        None => None,
    };
    Ok(Service {
        path,
        watch: spec.watch,
        infra_dir,
        commands: spec.commands,
        env: spec.env,
    })
}
