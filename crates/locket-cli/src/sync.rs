//! `locket-cli sync`: the vault and a sync server's copy of it.
//!
//! This process talks to the network and never holds the vault's key. The
//! daemon holds the key and never talks to the network: it is handed the other
//! copy over the bus and does the merging. So a sync needs no passphrase, and
//! a timer can run it.

use std::path::{Path, PathBuf};

use clap::Subcommand;
use locket_secret::client::{self, ManagerProxy};
use locket_sync::{Account, Login, Outcome};

#[derive(Subcommand)]
pub enum SyncCommand {
    /// Sign this machine in to a sync server, and sync.
    Login {
        /// The server's address, for example https://locket-sync.example.workers.dev
        server: String,
    },
    /// Sync once. What the timer runs.
    Run,
    /// Say which server this machine is signed in to.
    Status,
    /// Sign this machine out. The vault stays here and on the server.
    Logout,
}

/// How the daemon says the vault is locked.
const IS_LOCKED: &str = "org.freedesktop.Secret.Error.IsLocked";

type Failure = Box<dyn std::error::Error>;

/// Not in the vault's folder: that may itself be synced.
fn settings() -> Result<PathBuf, Failure> {
    let config = dirs::config_dir().ok_or("this user has no configuration folder")?;
    Ok(config.join("locket/sync.json"))
}

pub async fn run(command: &SyncCommand, vault: &Path) -> Result<(), Failure> {
    let settings = settings()?;
    match command {
        SyncCommand::Login { server } => {
            if let Some(account) = Account::load(&settings)? {
                return Err(
                    format!("already signed in to {}; log out first", account.server).into(),
                );
            }
            let login = Login::begin(server).await?;
            println!("Open {}", login.page);
            println!("and connect this machine if the page shows {}.", login.code);
            let account = login.finish().await?;
            account.save(&settings)?;
            println!("Signed in to {}.", account.server);
            sync(&settings, vault).await?;
            println!(
                "To sync by itself from now on:\n  \
                 systemctl --user enable --now locket-sync.timer locket-sync.path"
            );
            Ok(())
        }
        SyncCommand::Run => {
            signed_in(&settings)?;
            sync(&settings, vault).await
        }
        SyncCommand::Status => {
            match Account::load(&settings)? {
                Some(account) => println!("signed in to {}", account.server),
                None => println!("not signed in to a sync server"),
            }
            Ok(())
        }
        SyncCommand::Logout => {
            signed_in(&settings)?;
            let _alone = alone(&settings)?;
            signed_in(&settings)?.sign_out(&settings).await?;
            println!("signed out");
            Ok(())
        }
    }
}

fn signed_in(settings: &Path) -> Result<Account, Failure> {
    Account::load(settings)?
        .ok_or_else(|| "not signed in to a sync server; run `locket-cli sync login`".into())
}

/// One at a time, signing out included: the timer's sync, ending after it,
/// would write the token back. Held for as long as the file is open.
fn alone(settings: &Path) -> Result<std::fs::File, Failure> {
    let file = std::fs::File::create(settings.with_extension("lock"))?;
    file.lock()?;
    Ok(file)
}

async fn sync(settings: &Path, vault: &Path) -> Result<(), Failure> {
    let _alone = alone(settings)?;
    let mut account = signed_in(settings)?;
    let ended = locket_sync::sync(&mut account, settings, vault, async |copy| {
        let (_connection, daemon) = client::connect()
            .await
            .ok_or("locketd is not running, and merging is its work")?;
        reconcile(&daemon, vault, &copy).await
    })
    .await?;
    println!(
        "{}",
        match ended {
            Outcome::UpToDate => "up to date",
            Outcome::Synced => "synced",
            Outcome::Fetched => "fetched the vault from the server",
            Outcome::Locked => "there is something to sync; it will be once the vault is unlocked",
        }
    );
    Ok(())
}

/// Have the daemon merge `copy` into `vault`. `None` when it is locked.
async fn reconcile(
    daemon: &ManagerProxy<'_>,
    vault: &Path,
    copy: &[u8],
) -> Result<Option<bool>, String> {
    let bus = |e: zbus::Error| format!("locketd: {e}");
    let serves = daemon.vault_path().await.map_err(bus)?;
    if !same_file(Path::new(&serves), vault) {
        return Err(format!("locketd serves {serves}, not {}", vault.display()));
    }
    match daemon.reconcile(copy).await {
        Ok((behind, report)) => {
            eprintln!("merged: {report}");
            Ok(Some(behind))
        }
        Err(zbus::Error::MethodError(name, ..)) if name == IS_LOCKED => Ok(None),
        Err(e) => Err(bus(e)),
    }
}

fn same_file(a: &Path, b: &Path) -> bool {
    match (a.canonicalize(), b.canonicalize()) {
        (Ok(a), Ok(b)) => a == b,
        _ => a == b,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use locket_core::Vault;
    use locket_core::model::{Item, ItemKind};
    use locket_secret::testing::Daemon;

    #[tokio::test]
    async fn the_daemon_merges_and_says_who_is_behind() {
        let daemon = Daemon::start().await;
        let vault = daemon.vault_path().to_owned();
        let old = Vault::read_copy(&vault).unwrap();
        let fork = vault.with_file_name("fork.vault");
        Vault::install_copy(&fork, &old).unwrap();
        let connection = daemon.bus.connect().await;
        let manager = client::manager_on(&connection).await.unwrap();

        assert_eq!(reconcile(&manager, &vault, &old).await, Ok(Some(false)));
        {
            let mut state = daemon.state.lock().await;
            let open = state.vault.as_mut().unwrap();
            open.add_item_default(Item::new(ItemKind::Login, "new").with_secret("x"));
            open.save().unwrap();
        }
        // Two seconds, because the idle clock counts whole ones.
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        assert_eq!(reconcile(&manager, &vault, &old).await, Ok(Some(true)));
        assert!(
            daemon.state.lock().await.idle_seconds() >= 1,
            "a sync on a timer must not keep the vault from locking"
        );
        assert!(
            reconcile(&manager, &fork, &old).await.is_err(),
            "another file"
        );
        manager.lock().await.unwrap();
        assert_eq!(reconcile(&manager, &vault, &old).await, Ok(None));
    }
}
