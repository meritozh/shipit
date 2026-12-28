use std::fs;
use std::io::{self, IsTerminal, Read, Write};
use std::path::PathBuf;

use anyhow::{ensure, Result};

use crate::account;

pub fn list(account_name: Option<&str>) -> Result<()> {
    let (_name, vault) = account::open_vault_local(account_name)?;
    for key in vault.list_secrets()? {
        println!("{key}");
    }
    Ok(())
}

pub fn get(account_name: Option<&str>, key: &str) -> Result<()> {
    let (_name, vault) = account::open_vault_local(account_name)?;
    let data = vault.read_secret(key)?;
    io::stdout().write_all(&data)?;
    Ok(())
}

pub fn set(account_name: Option<&str>, key: &str) -> Result<()> {
    ensure!(!io::stdin().is_terminal(), "pipe the secret via stdin");
    let mut data = Vec::new();
    io::stdin().read_to_end(&mut data)?;
    ensure!(!data.is_empty(), "empty secret");
    let (_name, vault) = account::open_vault_local(account_name)?;
    vault.write_secret(key, &data)?;
    println!("secret    saved `{key}` locally (run `shipit vault backup` to push)");
    Ok(())
}

pub fn import(account_name: Option<&str>, key: &str, file: PathBuf) -> Result<()> {
    let data = fs::read(&file)?;
    let (_name, vault) = account::open_vault_local(account_name)?;
    vault.write_secret(key, &data)?;
    println!("secret    imported `{key}` locally (run `shipit vault backup` to push)");
    Ok(())
}

pub fn export(account_name: Option<&str>, key: &str, file: PathBuf) -> Result<()> {
    ensure!(!file.exists(), "destination exists: {}", file.display());
    let (_name, vault) = account::open_vault_local(account_name)?;
    let data = vault.read_secret(key)?;
    let dest = if file.is_absolute() {
        file
    } else {
        std::env::current_dir()?.join(file)
    };
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&dest, data)?;
    Ok(())
}

pub fn delete(account_name: Option<&str>, key: &str) -> Result<()> {
    let (_name, vault) = account::open_vault_local(account_name)?;
    if vault.delete_secret(key)? {
        println!("secret    deleted `{key}` locally (run `shipit vault backup` to push)");
    } else {
        println!("secret    `{key}` not found");
    }
    Ok(())
}
