//! Keeping a vault in step with other machines through a sync server.
//!
//! With locket-hibp, the only crate in the workspace that talks to the
//! network, and like it only when somebody turned it on: [`Login::begin`] is
//! given a server by the person.
//!
//! What it sends is the vault file as it is on disk, which is sealed, and what
//! it brings is another machine's copy of the same. It never holds the vault's
//! key. Bringing the two together is the work of whoever does — `locketd`, or
//! the macOS app — through [`locket_core::Vault::reconcile`], and [`sync`]
//! asks them to.
//!
//! The server keeps one file. Every write names the version it replaces, so of
//! two machines writing at once the second is refused, takes in what the first
//! wrote, and tries again.

#![forbid(unsafe_code)]

use std::path::Path;
use std::time::Duration;

use locket_core::Vault;
use reqwest::header::{ETAG, IF_MATCH, IF_NONE_MATCH};
use reqwest::{Response, StatusCode};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use url::Url;
use zeroize::Zeroizing;

const CLIENT_ID: &str = "locket";
const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";
/// More than the server stores: what comes back larger than this is not a
/// vault.
const MAX_BYTES: usize = 64 * 1024 * 1024;
/// How often a write that lost to another machine is tried again.
const ATTEMPTS: usize = 5;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{0} is not the address of a sync server; it starts with https://")]
    Address(String),
    #[error("could not reach the sync server: {0}")]
    Http(#[from] reqwest::Error),
    #[error("this machine is signed out of the sync server; sign in again")]
    SignedOut,
    #[error("the request to connect this machine was refused")]
    Refused,
    #[error("the code was not approved in time")]
    Expired,
    #[error("the sync server answered {status}: {message}")]
    Server { status: StatusCode, message: String },
    #[error("the sync server's answer makes no sense")]
    Malformed,
    #[error("other machines kept writing first; it will be tried again")]
    Busy,
    #[error("{0}")]
    Vault(#[from] locket_core::Error),
    #[error("could not merge the other copy: {0}")]
    Merge(String),
    #[error("could not keep the sync settings: {0}")]
    Settings(#[from] std::io::Error),
}

/// A server this machine is signed in to. Kept in a file of its own, outside
/// the vault and its folder: it is this machine's and must not sync.
#[derive(Clone, Serialize, Deserialize)]
pub struct Account {
    pub server: Url,
    token: Zeroizing<String>,
    /// Where the last sync ended, so that one with nothing to do is one small
    /// request and needs no open vault.
    #[serde(default)]
    last: Option<Synced>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Synced {
    /// The server's version of the file.
    version: String,
    /// SHA-256 of ours.
    ours: String,
}

impl Account {
    /// `None` when this machine is not signed in anywhere.
    pub fn load(path: &Path) -> Result<Option<Self>, Error> {
        let raw = match std::fs::read(path) {
            Ok(raw) => Zeroizing::new(raw),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        serde_json::from_slice(&raw)
            .map(Some)
            .map_err(|e| std::io::Error::other(format!("{}: {e}", path.display())).into())
    }

    /// Readable by this user only.
    pub fn save(&self, path: &Path) -> Result<(), Error> {
        use std::io::Write as _;
        use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
        if let Some(dir) = path.parent() {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)?;
        }
        let raw = Zeroizing::new(serde_json::to_vec(self).map_err(std::io::Error::other)?);
        let new = path.with_extension("new");
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&new)?;
        file.write_all(&raw)?;
        std::fs::rename(&new, path)?;
        Ok(())
    }

    /// Give the token back, and forget the server. The vault stays, here and
    /// there. The file goes even when the server cannot be told.
    pub async fn sign_out(self, path: &Path) -> Result<(), Error> {
        std::fs::remove_file(path)?;
        let answer = client()?
            .post(address(&self.server, "api/auth/sign-out"))
            .bearer_auth(self.token.as_str())
            .json(&serde_json::json!({}))
            .send()
            .await?;
        match checked(answer).await {
            Ok(_) | Err(Error::SignedOut) => Ok(()),
            Err(e) => Err(e),
        }
    }
}

/// Signing in: a code the person approves on the server's page, in whatever
/// browser they like. No password passes through here.
#[derive(Debug, Clone)]
pub struct Login {
    pub code: String,
    /// The page to approve it on, with the code filled in.
    pub page: String,
    server: Url,
    device_code: Zeroizing<String>,
    interval: Duration,
    expires: Duration,
}

impl Login {
    pub async fn begin(server: &str) -> Result<Self, Error> {
        #[derive(Deserialize)]
        struct Codes {
            device_code: String,
            user_code: String,
            verification_uri_complete: Url,
            #[serde(default = "five")]
            interval: u64,
            expires_in: u64,
        }
        fn five() -> u64 {
            5
        }
        let server = server_address(server)?;
        let answer = client()?
            .post(address(&server, "api/auth/device/code"))
            .json(&serde_json::json!({ "client_id": CLIENT_ID }))
            .send()
            .await?;
        let codes: Codes = checked(answer)
            .await?
            .json()
            .await
            .map_err(|_| Error::Malformed)?;
        // It is about to be opened in a browser.
        if codes.verification_uri_complete.origin() != server.origin() {
            return Err(Error::Malformed);
        }
        Ok(Self {
            code: codes.user_code,
            page: codes.verification_uri_complete.into(),
            server,
            device_code: codes.device_code.into(),
            interval: Duration::from_secs(codes.interval.clamp(1, 60)),
            expires: Duration::from_secs(codes.expires_in),
        })
    }

    /// Wait for the person to approve the code.
    pub async fn finish(&self) -> Result<Account, Error> {
        #[derive(Deserialize)]
        struct Token {
            access_token: Zeroizing<String>,
        }
        #[derive(Deserialize)]
        struct Pending {
            error: String,
        }
        let client = client()?;
        let start = std::time::Instant::now();
        let mut interval = self.interval;
        while start.elapsed() < self.expires {
            tokio::time::sleep(interval).await;
            let answer = client
                .post(address(&self.server, "api/auth/device/token"))
                .json(&serde_json::json!({
                    "grant_type": DEVICE_GRANT,
                    "device_code": *self.device_code,
                    "client_id": CLIENT_ID,
                }))
                .send()
                .await?;
            if answer.status().is_success() {
                let token: Token = answer.json().await.map_err(|_| Error::Malformed)?;
                return Ok(Account {
                    server: self.server.clone(),
                    token: token.access_token,
                    last: None,
                });
            }
            if answer.status() == StatusCode::TOO_MANY_REQUESTS {
                interval += Duration::from_secs(5);
                continue;
            }
            let pending: Pending = answer.json().await.map_err(|_| Error::Malformed)?;
            match pending.error.as_str() {
                "authorization_pending" => {}
                "slow_down" => interval += Duration::from_secs(5),
                "access_denied" => return Err(Error::Refused),
                "expired_token" => return Err(Error::Expired),
                _ => return Err(Error::Malformed),
            }
        }
        Err(Error::Expired)
    }
}

/// How a [`sync`] ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Neither side had changed since the last one.
    UpToDate,
    /// The two were brought together, or found to be the same.
    Synced,
    /// There was no vault here, and now there is the server's.
    Fetched,
    /// Something changed and the vault is locked. Merging takes its key.
    Locked,
}

/// Bring the vault at `vault` and the server's copy together.
///
/// `reconcile` hands the server's copy to whoever has the vault open, who
/// merges and saves; its answer is whether the server's copy is now behind, or
/// `None` when the vault is locked. `settings` is where `account` is kept.
pub async fn sync(
    account: &mut Account,
    settings: &Path,
    vault: &Path,
    mut reconcile: impl AsyncFnMut(Vec<u8>) -> Result<Option<bool>, String>,
) -> Result<Outcome, Error> {
    let client = client()?;
    let place = address(&account.server, "v1/vault");
    let token = account.token.clone();

    for _ in 0..ATTEMPTS {
        let ours = if Vault::exists(vault) {
            Some(Vault::read_copy(vault)?)
        } else {
            None
        };
        // Only a vault that is as the last sync left it can be up to date.
        let known = account
            .last
            .as_ref()
            .filter(|last| ours.as_deref().map(digest).as_deref() == Some(&last.ours));

        let mut request = client.get(place.clone()).bearer_auth(token.as_str());
        if let Some(last) = known {
            request = request.header(IF_NONE_MATCH, &last.version);
        }
        let answer = request.send().await?;
        if answer.status() == StatusCode::NOT_MODIFIED {
            return Ok(Outcome::UpToDate);
        }

        let (upload, version) = if answer.status() == StatusCode::NOT_FOUND {
            let Some(ours) = ours else {
                return Err(Error::Server {
                    status: StatusCode::NOT_FOUND,
                    message: "there is no vault here and none on the server".into(),
                });
            };
            (ours, None)
        } else {
            let answer = checked(answer).await?;
            let version = version_of(&answer)?;
            let theirs = body(answer).await?;
            if ours.is_none() {
                Vault::install_copy(vault, &theirs)?;
                account.remember(settings, version, &theirs)?;
                return Ok(Outcome::Fetched);
            }
            match reconcile(theirs).await.map_err(Error::Merge)? {
                None => return Ok(Outcome::Locked),
                Some(behind) => {
                    let merged = Vault::read_copy(vault)?;
                    if !behind {
                        account.remember(settings, version, &merged)?;
                        return Ok(Outcome::Synced);
                    }
                    (merged, Some(version))
                }
            }
        };

        let request = client.put(place.clone()).bearer_auth(token.as_str());
        let request = match &version {
            Some(version) => request.header(IF_MATCH, version),
            None => request.header(IF_NONE_MATCH, "*"),
        };
        let answer = request.body(upload.clone()).send().await?;
        if answer.status() == StatusCode::PRECONDITION_FAILED {
            continue;
        }
        let stored = version_of(&checked(answer).await?)?;
        account.remember(settings, stored, &upload)?;
        return Ok(Outcome::Synced);
    }
    Err(Error::Busy)
}

impl Account {
    fn remember(&mut self, path: &Path, version: String, ours: &[u8]) -> Result<(), Error> {
        self.last = Some(Synced {
            version,
            ours: digest(ours),
        });
        self.save(path)
    }
}

fn digest(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn client() -> Result<reqwest::Client, Error> {
    Ok(reqwest::Client::builder()
        .user_agent(concat!("locket/", env!("CARGO_PKG_VERSION")))
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(120))
        // The server has one address. Anywhere else it might send us is
        // somewhere the token was not meant for.
        .redirect(reqwest::redirect::Policy::none())
        .build()?)
}

/// `https://`, or plain `http://` to this very machine, for trying it out.
fn server_address(given: &str) -> Result<Url, Error> {
    let wrong = || Error::Address(given.to_owned());
    let mut url = Url::parse(given.trim()).map_err(|_| wrong())?;
    let here = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    if !(url.scheme() == "https" || url.scheme() == "http" && here) || url.host_str().is_none() {
        return Err(wrong());
    }
    url.set_path("/");
    url.set_query(None);
    url.set_fragment(None);
    Ok(url)
}

fn address(server: &Url, path: &str) -> Url {
    let mut url = server.clone();
    url.set_path(path);
    url
}

fn version_of(answer: &Response) -> Result<String, Error> {
    answer
        .headers()
        .get(ETAG)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
        .ok_or(Error::Malformed)
}

async fn body(mut answer: Response) -> Result<Vec<u8>, Error> {
    let mut whole = Vec::new();
    while let Some(chunk) = answer.chunk().await? {
        if whole.len() + chunk.len() > MAX_BYTES {
            return Err(Error::Malformed);
        }
        whole.extend_from_slice(&chunk);
    }
    Ok(whole)
}

async fn checked(answer: Response) -> Result<Response, Error> {
    #[derive(Deserialize)]
    struct Reason {
        message: String,
    }
    let status = answer.status();
    if status.is_success() {
        return Ok(answer);
    }
    if status == StatusCode::UNAUTHORIZED {
        return Err(Error::SignedOut);
    }
    let message = match answer.json::<Reason>().await {
        Ok(reason) => reason.message,
        Err(_) => "no reason given".into(),
    };
    Err(Error::Server { status, message })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_server_is_reached_over_tls_or_on_this_machine() {
        for good in ["https://sync.example.com", "http://127.0.0.1:8787/x?y"] {
            assert_eq!(server_address(good).unwrap().path(), "/", "{good}");
        }
        for bad in [
            "http://sync.example.com",
            "sync.example.com",
            "file:///etc",
            "",
        ] {
            assert!(server_address(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_token_is_kept_for_this_user_only() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("locket/sync.json");
        assert!(Account::load(&path).unwrap().is_none());
        let account = Account {
            server: Url::parse("https://sync.example.com").unwrap(),
            token: "secret".to_owned().into(),
            last: None,
        };
        account.save(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        assert_eq!(*Account::load(&path).unwrap().unwrap().token, "secret");
    }
}
