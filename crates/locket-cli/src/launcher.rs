//! The Jump launcher plugin's two halves: what to list, and what Enter does.
//!
//! `res/jump-plugin` holds the manifest and two one-line scripts that call
//! these. Listing goes through [`locket_secret::quick`], so this process is
//! given labels and usernames and never a secret; one secret is fetched when
//! its row is chosen, and goes to the clipboard and nowhere else. Neither half
//! opens the vault file or asks for a passphrase.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use locket_core::SecretString;
use locket_secret::client::Status;
use locket_secret::quick::{self, Entry};
use serde_json::{Value, json};

type Error = Box<dyn std::error::Error>;

/// How many rows a query answers with.
const MAX_RESULTS: usize = 12;

/// What the "unlock" row passes to [`activate`]. Not an object path, so it
/// cannot be mistaken for an item.
const UNLOCK: &str = "unlock";

/// Put before an item's path to ask for its one-time code instead.
const CODE: &str = "code:";

/// Seconds a copied secret stays on the clipboard when the window's setting
/// is unset: the default the window ships with.
const CLIPBOARD_CLEAR_SECS: u64 = 30;

/// Print the rows for `text` as the JSON Jump reads.
pub async fn query(text: &str) -> Result<(), Error> {
    let status = locket_secret::client::status().await;
    let entries = match status {
        Some(Status { locked: false, .. }) => quick::search(text.trim(), MAX_RESULTS).await,
        _ => Vec::new(),
    };
    // Without the list the passwords are still worth showing.
    let codes = match locket_secret::client::connect().await {
        Some((_connection, manager)) if !entries.is_empty() => {
            manager.items_with_codes().await.unwrap_or_default()
        }
        _ => Vec::new(),
    };
    println!("{}", rows(status, &entries, &codes));
    Ok(())
}

/// A locked vault is one row that says so, never an empty list: "nothing
/// found" would be a false answer about what the vault holds.
fn rows(status: Option<Status>, entries: &[Entry], codes: &[String]) -> Value {
    let items = match status {
        None => vec![json!({ "title": "Locket is not running", "valid": false })],
        Some(Status { locked: true, .. }) => vec![json!({
            "uid": UNLOCK,
            "title": "Unlock Locket",
            "subtitle": "The vault is locked",
            "arg": UNLOCK,
        })],
        Some(_) if entries.is_empty() => {
            vec![json!({ "title": "No matching items", "valid": false })]
        }
        Some(_) => entries
            .iter()
            .map(|entry| {
                let mut row = json!({
                    "uid": entry.path,
                    "title": entry.label,
                    "subtitle": entry.subtitle,
                    "arg": entry.path,
                });
                if codes.contains(&entry.path) {
                    row["mods"] = json!({ "ctrl": {
                        "subtitle": "Copy one-time code",
                        "arg": format!("{CODE}{}", entry.path),
                    }});
                }
                row
            })
            .collect(),
    };
    json!({ "items": items })
}

/// Do what the chosen row stands for.
///
/// Jump throws this process's output away, so a failure is also put on the
/// desktop: a copy that quietly did nothing is found out by pasting whatever
/// was on the clipboard before.
pub async fn activate(arg: &str) -> Result<(), Error> {
    let result = if arg == UNLOCK {
        locket_secret::frontend::spawn_prompt()
            .map(drop)
            .map_err(|e| format!("could not open the unlock dialog: {e}").into())
    } else if let Some(path) = arg.strip_prefix(CODE) {
        copy_code(path).await
    } else {
        copy_password(arg).await
    };
    if let Err(e) = &result
        && let Ok(connection) = zbus::Connection::session().await
    {
        locket_secret::notify::send(&connection, "Nothing was copied", &e.to_string()).await;
    }
    result
}

async fn copy_password(path: &str) -> Result<(), Error> {
    let secret = quick::secret_of(path)
        .await
        .ok_or("the item could not be read, or its secret is not text")?;
    if secret.expose().is_empty() {
        return Err("the item has no password".into());
    }
    copy(&secret).await
}

/// The daemon asks the person before it answers this.
async fn copy_code(path: &str) -> Result<(), Error> {
    let (_connection, manager) = locket_secret::client::connect()
        .await
        .ok_or("Locket is not running")?;
    let code = manager
        .one_time_code(path)
        .await
        .map_err(|e| format!("no code was given: {e}"))?;
    copy(&code.into()).await
}

/// Put `secret` on the clipboard, and take it off again.
///
/// A Wayland selection lives as long as the process offering it, so `wl-copy`
/// is kept in the foreground and stopped when the time is up. That also makes
/// the clearing exact without reading the clipboard back: once something else
/// has been copied `wl-copy` has already exited, and there is nothing of ours
/// left to take away.
async fn copy(secret: &SecretString) -> Result<(), Error> {
    let mut command = std::process::Command::new("wl-copy");
    command.arg("--foreground");
    if marks_sensitive() {
        command.arg("--sensitive");
    }
    let mut child = command
        .args(["--type", "text/plain;charset=utf-8"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .map_err(|e| format!("could not run wl-copy (is wl-clipboard installed?): {e}"))?;
    child
        .stdin
        .take()
        .ok_or("wl-copy has no standard input")?
        .write_all(secret.expose().as_bytes())?;

    let seconds = cosmic_config_dir().map_or(CLIPBOARD_CLEAR_SECS, |dir| clear_after(&dir));
    // Zero is the window's "never".
    let deadline = (seconds > 0).then(|| std::time::Instant::now() + Duration::from_secs(seconds));
    loop {
        if let Some(status) = child.try_wait()? {
            return if status.success() {
                Ok(())
            } else {
                Err(format!("wl-copy failed: {status}").into())
            };
        }
        if deadline.is_some_and(|at| std::time::Instant::now() >= at) {
            child.kill()?;
            child.wait()?;
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// Whether this `wl-copy` can tell clipboard managers not to keep the value.
/// The option arrived in wl-clipboard 2.3, and older ones refuse to start
/// with it.
fn marks_sensitive() -> bool {
    std::process::Command::new("wl-copy")
        .arg("--help")
        .output()
        .is_ok_and(|o| {
            [o.stdout, o.stderr]
                .iter()
                .any(|text| String::from_utf8_lossy(text).contains("--sensitive"))
        })
}

fn cosmic_config_dir() -> Option<PathBuf> {
    std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| std::env::home_dir().map(|home| home.join(".config")))
        .map(|config| config.join("cosmic"))
}

/// The window's "Clear copied secrets", from where cosmic-config keeps it:
/// one file per setting, holding a bare number.
fn clear_after(cosmic: &Path) -> u64 {
    std::fs::read_to_string(cosmic.join("com.magnetaros.Locket/v1/clipboard_clear_seconds"))
        .ok()
        .and_then(|text| text.trim().parse().ok())
        .unwrap_or(CLIPBOARD_CLEAR_SECS)
}

#[cfg(test)]
mod tests {
    use super::*;

    const UNLOCKED: Option<Status> = Some(Status {
        locked: false,
        items: 1,
    });

    #[test]
    fn a_locked_vault_is_one_row_that_offers_to_unlock() {
        let status = Some(Status {
            locked: true,
            items: 0,
        });
        let rows = rows(status, &[], &[]);
        assert_eq!(rows["items"].as_array().unwrap().len(), 1);
        assert_eq!(rows["items"][0]["arg"], UNLOCK);
    }

    #[test]
    fn rows_that_do_nothing_cannot_be_chosen() {
        assert_eq!(rows(None, &[], &[])["items"][0]["valid"], false);
        assert_eq!(rows(UNLOCKED, &[], &[])["items"][0]["valid"], false);
    }

    #[test]
    fn a_row_carries_the_path_and_not_the_secret() {
        let entry = Entry {
            path: "/org/freedesktop/secrets/collection/c1/i1".into(),
            label: "GitHub \"work\"".into(),
            subtitle: "ada".into(),
        };
        let entries = std::slice::from_ref(&entry);
        assert!(rows(UNLOCKED, entries, &[])["items"][0]["mods"].is_null());
        let rows = rows(UNLOCKED, entries, std::slice::from_ref(&entry.path));
        assert_eq!(
            rows["items"][0]["mods"]["ctrl"]["arg"],
            format!("code:{}", entry.path)
        );
        assert_eq!(rows["items"][0]["title"], entry.label);
        assert_eq!(rows["items"][0]["arg"], entry.path);
    }

    #[test]
    fn the_windows_clipboard_setting_applies_here_too() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(clear_after(dir.path()), CLIPBOARD_CLEAR_SECS);
        let settings = dir.path().join("com.magnetaros.Locket/v1");
        std::fs::create_dir_all(&settings).unwrap();
        std::fs::write(settings.join("clipboard_clear_seconds"), "10").unwrap();
        assert_eq!(clear_after(dir.path()), 10);
    }
}
