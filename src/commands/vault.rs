use anyhow::Result;

use crate::account;

pub fn status(account_name: Option<&str>) -> Result<()> {
    let (_name, vault) = account::open_vault_local(account_name)?;
    print!("{}", vault.status()?);
    Ok(())
}

pub fn sync(account_name: Option<&str>) -> Result<()> {
    let (name, vault) = account::open_vault(account_name)?;
    vault.sync()?;
    println!("vault     synced `{name}` ({})", vault.url());
    Ok(())
}

pub fn backup(account_name: Option<&str>) -> Result<()> {
    let (name, vault) = account::open_vault_local(account_name)?;
    if vault.backup("Update vault assets")? {
        println!("vault     backed up `{name}` to {}", vault.url());
    } else {
        println!("vault     `{name}` is already up to date");
    }
    Ok(())
}
