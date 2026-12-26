//! The open vault, and what the browser extension may have from it.

use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use locket_core::crypto::KdfParams;
use locket_core::model::Item;
use locket_core::{Error, Vault};
use locket_web::passkey::{Assertion, CreateRequest, GetRequest, Outcome, Registration};
use locket_web::protocol::{Match, Request, Response, origin_of};
use locket_web::{Question, login};
use uuid::Uuid;

/// How long a vault nobody uses stays open. What `locketd` is started with on
/// Linux.
pub const IDLE_LIMIT: Duration = Duration::from_secs(15 * 60);

/// Puts a question to the person at the keyboard and waits for the answer:
/// which of its choices they allowed, or `None` for no.
pub type Ask = Box<dyn Fn(&Question) -> Option<usize> + Send + Sync>;

pub struct Engine {
    path: PathBuf,
    ask: Ask,
    /// Held while a question is up, so that there is one at a time: a page can
    /// ask as often as it likes, and a second dialog under the first is one
    /// answered by accident.
    asking: Mutex<()>,
    open: Mutex<Open>,
}

struct Open {
    vault: Option<Vault>,
    used: Instant,
}

impl Engine {
    pub fn new(path: PathBuf, ask: Ask) -> Self {
        Self {
            path,
            ask,
            asking: Mutex::new(()),
            open: Mutex::new(Open {
                vault: None,
                used: Instant::now(),
            }),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn is_unlocked(&self) -> bool {
        self.open().vault.is_some()
    }

    pub fn unlock(&self, passphrase: &str) -> Result<(), Error> {
        // Argon2id takes its time. Not under the lock, where a page asking for
        // the status would wait it out too.
        self.install(Vault::open(&self.path, passphrase)?);
        Ok(())
    }

    /// Make a new vault where there is none, and leave it open.
    pub fn create(&self, passphrase: &str) -> Result<(), Error> {
        self.install(Vault::create(&self.path, passphrase, KdfParams::default())?);
        Ok(())
    }

    fn install(&self, vault: Vault) {
        let mut open = self.open();
        open.used = Instant::now();
        open.vault = Some(vault);
    }

    /// Drop the key and everything decrypted with it.
    pub fn lock(&self) {
        self.open().vault = None;
    }

    /// What has to happen now and then: lock a vault nobody is using, and take
    /// in what a file synchroniser brought.
    pub fn tick(&self, idle_limit: Duration) -> Result<(), Error> {
        let mut open = self.open();
        if open.used.elapsed() >= idle_limit {
            open.vault = None;
        }
        let Some(vault) = open.vault.as_mut() else {
            return Ok(());
        };
        if vault.changed_on_disk() {
            vault.reload()?;
        }
        // A fork stays where it is once its edits are in: it is not ours to
        // delete, and merging it again changes nothing.
        let mut failed = None;
        for fork in vault.sync_conflict_siblings() {
            let merged = std::fs::read(&fork)
                .map_err(Error::from)
                .and_then(|bytes| vault.reconcile(&bytes));
            match merged {
                Ok(done) if done.report.changed() => {
                    tracing::info!("merged {}: {}", fork.display(), done.report);
                }
                Ok(_) => {}
                Err(e) => {
                    failed = Some(Error::Other(format!(
                        "could not merge {}: {e}",
                        fork.display()
                    )));
                }
            }
        }
        failed.map_or(Ok(()), Err)
    }

    /// Merge another machine's copy of the vault, and say whether that copy is
    /// now behind. `None` when the vault is locked. Not a use of the vault: it
    /// happens every minute, and would keep it from ever locking.
    pub fn reconcile(&self, copy: &[u8]) -> Result<Option<bool>, Error> {
        match self.open().vault.as_mut() {
            Some(vault) => {
                let done = vault.reconcile(copy)?;
                tracing::info!("reconciled with another copy: {}", done.report);
                Ok(Some(done.other_is_behind))
            }
            None => Ok(None),
        }
    }

    /// Answer the browser extension.
    pub fn answer(&self, request: Request) -> Response {
        if request == Request::Status {
            return Response::Status {
                unlocked: self.is_unlocked(),
                daemon: true,
            };
        }
        // Unlocking is the app's business, not a web page's: nothing here
        // even puts the unlock window up.
        if !self.is_unlocked() {
            return Response::Locked;
        }
        let answered = match request {
            Request::Status => unreachable!("handled above"),
            Request::Search { url } => self.search(&url),
            Request::Get { id, url } => self.get(&id, &url),
            Request::Save {
                url,
                username,
                password,
            } => self.save(&url, &username, &password),
            Request::PasskeyCreate { request } => Ok(Response::Passkey {
                result: self.create_passkey(request).unwrap_or_else(|ended| ended),
            }),
            Request::PasskeyGet { request } => Ok(Response::Passkey {
                result: self.use_passkey(request).unwrap_or_else(|ended| ended),
            }),
        };
        answered.unwrap_or_else(|e| match e {
            Error::Locked => Response::Locked,
            e => Response::Error {
                message: e.to_string(),
            },
        })
    }

    fn search(&self, url: &str) -> Result<Response, Error> {
        self.read(|vault| {
            Ok(Response::Matches {
                items: logins_for(vault, url)
                    .map(|(item, stored)| Match {
                        id: item.id.to_string(),
                        label: item.label.clone(),
                        username: login::username(login::attributes_of(item)).to_owned(),
                        url: stored.to_owned(),
                    })
                    .collect(),
            })
        })
    }

    fn get(&self, id: &str, url: &str) -> Result<Response, Error> {
        let id = Uuid::parse_str(id).map_err(|_| Error::Other("not a valid item id".into()))?;
        // Checked against the page the secret is going into, at the moment it
        // would go: the id is not an authorisation.
        let find = |vault: &Vault| -> Result<Item, Error> {
            let item = vault.item(id).ok_or(Error::NoSuchItem(id))?;
            login::saved_for(login::attributes_of(item), &item.label, url)
                .ok_or_else(|| Error::Other("that entry is not saved for this site".into()))?;
            Ok(item.clone())
        };
        let entry = self.read(|vault| find(vault).map(|item| item.label))?;
        let question = Question::Fill {
            site: origin_of(url),
            entry,
        };
        if self.choose(&question).is_none() {
            return Ok(Response::Refused);
        }
        // Read again: the vault may have locked, or the entry changed, behind
        // the dialog.
        let item = self.read(find)?;
        let password = String::from_utf8(item.secret_bytes().to_vec()).map_err(|_| {
            Error::Other(
                "that entry's secret is not text, so it cannot be typed into a page".into(),
            )
        })?;
        Ok(Response::Secret {
            id: id.to_string(),
            password,
        })
    }

    /// Update the login already saved for this site and username, or add one.
    fn save(&self, url: &str, username: &str, password: &str) -> Result<Response, Error> {
        self.write(|vault| {
            let existing = logins_for(vault, url)
                .find(|(item, _)| login::username(login::attributes_of(item)) == username)
                .map(|(item, _)| {
                    let same = item.secret_bytes().as_slice() == password.as_bytes();
                    (item.id, same)
                });
            match existing {
                Some((_, true)) => Ok(Response::Unchanged),
                Some((id, false)) => {
                    // An edit, so the password it replaces is in the history.
                    vault.edit_item(id, |item| item.set_secret_bytes(password.as_bytes()))?;
                    Ok(Response::Saved { updated: true })
                }
                None => {
                    let item = login::new_login(url, username, password)
                        .ok_or_else(|| Error::Other("the page has no usable origin".into()))?;
                    vault.add_item_default(item);
                    Ok(Response::Saved { updated: false })
                }
            }
        })
    }

    fn create_passkey(&self, request: CreateRequest) -> Result<Outcome, Outcome> {
        let registration = Registration::new(request)?;
        self.choose(&registration.question())
            .ok_or(Outcome::Refused)?;
        self.write(|vault| Ok(registration.store(vault)))
            .map_err(ended)?
    }

    fn use_passkey(&self, request: GetRequest) -> Result<Outcome, Outcome> {
        let assertion = Assertion::new(request)?;
        let (ids, question) = self
            .read(|vault| Ok(assertion.candidates(vault)))
            .map_err(ended)??;
        let choice = self.choose(&question).ok_or(Outcome::Refused)?;
        let id = *ids.get(choice).ok_or(Outcome::Refused)?;
        self.read(|vault| Ok(assertion.answer(vault, id)))
            .map_err(ended)?
    }

    fn choose(&self, question: &Question) -> Option<usize> {
        let _asking = match self.asking.try_lock() {
            Ok(guard) => guard,
            Err(std::sync::TryLockError::Poisoned(e)) => e.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => {
                tracing::info!("refused a request while another is being answered");
                return None;
            }
        };
        (self.ask)(question)
    }

    fn read<R>(&self, f: impl FnOnce(&Vault) -> Result<R, Error>) -> Result<R, Error> {
        let mut open = self.open();
        f(open.fresh()?)
    }

    /// Change the vault and save it. A change that does not reach the disk is
    /// an error and is not kept: what is in memory is what is in the file.
    fn write<R>(&self, f: impl FnOnce(&mut Vault) -> Result<R, Error>) -> Result<R, Error> {
        let mut open = self.open();
        let vault = open.fresh()?;
        let done = f(vault).and_then(|answer| {
            if vault.is_dirty() {
                vault.save()?;
            }
            Ok(answer)
        });
        if done.is_err()
            && vault.is_dirty()
            && let Err(e) = vault.reload()
        {
            tracing::error!("could not reload the vault after a failed change ({e}); locking it");
            open.vault = None;
        }
        done
    }

    fn open(&self) -> MutexGuard<'_, Open> {
        // A panic while the vault was held says nothing about the vault: the
        // file is replaced whole or not at all.
        self.open.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Open {
    /// The open vault as the file has it now.
    fn fresh(&mut self) -> Result<&mut Vault, Error> {
        self.used = Instant::now();
        let vault = self.vault.as_mut().ok_or(Error::Locked)?;
        if vault.changed_on_disk() {
            vault.reload()?;
        }
        Ok(vault)
    }
}

/// The logins saved for the page at `url`, with the site each recorded.
fn logins_for<'a>(vault: &'a Vault, url: &str) -> impl Iterator<Item = (&'a Item, &'a str)> {
    vault.data().all_items().filter_map(move |(_, item)| {
        let stored = login::saved_for(login::attributes_of(item), &item.label, url)?;
        Some((item, stored))
    })
}

fn ended(error: Error) -> Outcome {
    match error {
        Error::Locked => Outcome::Locked,
        e => Outcome::invalid(e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const SITE: &str = "https://example.com/login";

    struct Setup {
        engine: Arc<Engine>,
        asked: Arc<AtomicUsize>,
        _dir: tempfile::TempDir,
    }

    /// An open vault, and a person who always gives the same answer.
    fn setup(answer: Option<usize>) -> Setup {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.vault");
        Vault::create(&path, "pw", KdfParams::insecure_fast()).unwrap();
        let asked = Arc::new(AtomicUsize::new(0));
        let count = asked.clone();
        let engine = Engine::new(
            path,
            Box::new(move |_| {
                count.fetch_add(1, Ordering::SeqCst);
                answer
            }),
        );
        engine.unlock("pw").unwrap();
        Setup {
            engine: Arc::new(engine),
            asked,
            _dir: dir,
        }
    }

    fn save(engine: &Engine, password: &str) -> Response {
        engine.answer(Request::Save {
            url: SITE.into(),
            username: "ada".into(),
            password: password.into(),
        })
    }

    fn found(engine: &Engine, url: &str) -> Vec<Match> {
        match engine.answer(Request::Search { url: url.into() }) {
            Response::Matches { items } => items,
            other => panic!("{other:?}"),
        }
    }

    fn get(engine: &Engine, url: &str) -> Response {
        let id = found(engine, SITE)[0].id.clone();
        engine.answer(Request::Get {
            id,
            url: url.into(),
        })
    }

    #[test]
    fn a_saved_password_is_offered_on_its_site_and_filled_after_a_yes() {
        let s = setup(Some(0));
        assert_eq!(save(&s.engine, "one"), Response::Saved { updated: false });
        assert_eq!(save(&s.engine, "one"), Response::Unchanged);
        assert_eq!(save(&s.engine, "two"), Response::Saved { updated: true });
        assert_eq!(found(&s.engine, SITE)[0].username, "ada");
        assert!(found(&s.engine, "https://notexample.com").is_empty());
        assert_eq!(s.asked.load(Ordering::SeqCst), 0);
        assert!(
            matches!(get(&s.engine, SITE), Response::Secret { password, .. } if password == "two")
        );
        assert_eq!(s.asked.load(Ordering::SeqCst), 1);
        // On disk, with the first password in the history.
        let vault = Vault::open(s.engine.path(), "pw").unwrap();
        let (_, item) = vault.data().all_items().next().unwrap();
        assert_eq!(item.history[0].item.secret.expose(), "one");
    }

    #[test]
    fn a_password_stays_put_without_a_yes_or_for_another_site() {
        let s = setup(None);
        save(&s.engine, "one");
        assert_eq!(get(&s.engine, SITE), Response::Refused);
        assert!(matches!(
            get(&s.engine, "https://evil.test"),
            Response::Error { .. }
        ));
        assert_eq!(
            s.asked.load(Ordering::SeqCst),
            1,
            "the wrong site is not even asked about"
        );
    }

    #[test]
    fn a_locked_vault_answers_nothing_and_asks_nothing() {
        let s = setup(Some(0));
        save(&s.engine, "one");
        s.engine.lock();
        assert_eq!(save(&s.engine, "two"), Response::Locked);
        assert_eq!(
            s.engine.answer(Request::Search { url: SITE.into() }),
            Response::Locked
        );
        assert_eq!(s.asked.load(Ordering::SeqCst), 0);
        assert!(s.engine.unlock("wrong").is_err());
        assert!(!s.engine.is_unlocked());
    }

    #[test]
    fn a_vault_that_locks_behind_the_dialog_gives_nothing_out() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.vault");
        Vault::create(&path, "pw", KdfParams::insecure_fast()).unwrap();
        let engine = Arc::new_cyclic(|weak: &std::sync::Weak<Engine>| {
            let weak = weak.clone();
            Engine::new(
                path,
                Box::new(move |_| {
                    weak.upgrade().unwrap().lock();
                    Some(0)
                }),
            )
        });
        engine.unlock("pw").unwrap();
        save(&engine, "one");
        assert_eq!(get(&engine, SITE), Response::Locked);
    }

    fn creation() -> CreateRequest {
        serde_json::from_value(serde_json::json!({
            "origin": "https://example.com", "rp_id": null, "rp_name": "Example",
            "user_id": "dXNlcg", "user_name": "ada", "challenge": "Y2hhbGxlbmdl",
            "algorithms": [-7], "exclude": []
        }))
        .unwrap()
    }

    fn sign_in() -> GetRequest {
        serde_json::from_value(serde_json::json!({
            "origin": "https://example.com", "rp_id": null,
            "challenge": "Y2hhbGxlbmdl", "allow": []
        }))
        .unwrap()
    }

    #[test]
    fn a_passkey_is_made_kept_and_used_and_each_takes_a_yes() {
        let s = setup(Some(0));
        let made = s.engine.answer(Request::PasskeyCreate {
            request: creation(),
        });
        assert!(
            matches!(
                &made,
                Response::Passkey {
                    result: Outcome::Created { .. }
                }
            ),
            "{made:?}"
        );
        s.engine.lock();
        s.engine.unlock("pw").unwrap();
        let signed = s.engine.answer(Request::PasskeyGet { request: sign_in() });
        assert!(
            matches!(
                &signed,
                Response::Passkey {
                    result: Outcome::Asserted { .. }
                }
            ),
            "{signed:?}"
        );
        assert_eq!(s.asked.load(Ordering::SeqCst), 2);

        let s = setup(None);
        let refused = s.engine.answer(Request::PasskeyCreate {
            request: creation(),
        });
        assert_eq!(
            refused,
            Response::Passkey {
                result: Outcome::Refused
            }
        );
        let none = s.engine.answer(Request::PasskeyGet { request: sign_in() });
        assert_eq!(
            none,
            Response::Passkey {
                result: Outcome::NoMatch
            }
        );
    }

    #[test]
    fn what_a_synchroniser_brings_is_taken_in() {
        let s = setup(Some(0));
        save(&s.engine, "ours");
        let path = s.engine.path().to_owned();
        let fork = path.with_file_name("test.sync-conflict-20261226-120000-ABCDEFG.vault");
        std::fs::copy(&path, &fork).unwrap();
        let mut other = Vault::open(&fork, "pw").unwrap();
        other.add_item_default(login::new_login("https://fork.test", "b", "pw").unwrap());
        other.save().unwrap();
        // And the file itself replaced, as a clean sync does.
        let mut direct = Vault::open(&path, "pw").unwrap();
        direct.add_item_default(login::new_login("https://direct.test", "c", "pw").unwrap());
        direct.save().unwrap();

        s.engine.tick(IDLE_LIMIT).unwrap();
        for url in [SITE, "https://fork.test", "https://direct.test"] {
            assert_eq!(found(&s.engine, url).len(), 1, "{url}");
        }
        let settled = std::fs::read(&path).unwrap();
        s.engine.tick(IDLE_LIMIT).unwrap();
        assert_eq!(
            std::fs::read(&path).unwrap(),
            settled,
            "a fork is merged once"
        );
    }

    #[test]
    fn a_sync_is_not_a_use() {
        let s = setup(None);
        let copy = Vault::read_copy(s.engine.path()).unwrap();
        let idle = Duration::from_millis(40);
        std::thread::sleep(idle);
        assert_eq!(s.engine.reconcile(&copy).unwrap(), Some(false));
        s.engine.tick(idle).unwrap();
        assert_eq!(s.engine.reconcile(&copy).unwrap(), None, "it locked");
    }

    #[test]
    fn a_vault_nobody_uses_locks() {
        let s = setup(Some(0));
        s.engine.tick(IDLE_LIMIT).unwrap();
        assert!(s.engine.is_unlocked());
        s.engine.tick(Duration::ZERO).unwrap();
        assert!(!s.engine.is_unlocked());
    }
}
