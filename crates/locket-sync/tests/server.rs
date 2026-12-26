//! Two machines, and the sync server as it is deployed, run by `wrangler dev`.
//!
//! Ignored by default: it needs Node and `pnpm install` in `sync-server/`.
//! `cargo test -p locket-sync -- --ignored` runs it, and so does CI.

use std::io::{BufRead as _, BufReader, Write as _};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use locket_core::Vault;
use locket_core::crypto::KdfParams;
use locket_core::model::{Item, ItemKind};
use locket_sync::{Account, Error, Login, Outcome, sync};
use tokio::sync::{Mutex, MutexGuard};

/// One server at a time. Wrangler looks for a free port and only then takes
/// it, so two starting together can settle on the same one.
static TURN: Mutex<()> = Mutex::const_new(());

struct Server {
    child: Child,
    input: Option<ChildStdin>,
    output: BufReader<ChildStdout>,
    url: String,
    _turn: MutexGuard<'static, ()>,
}

impl Server {
    async fn start() -> Self {
        let turn = TURN.lock().await;
        let folder = concat!(env!("CARGO_MANIFEST_DIR"), "/../../sync-server");
        let mut child = Command::new("node")
            .arg("test/serve.ts")
            .current_dir(folder)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("start node");
        let mut server = Self {
            input: child.stdin.take(),
            output: BufReader::new(child.stdout.take().unwrap()),
            child,
            url: String::new(),
            _turn: turn,
        };
        server.url = server.line();
        assert!(server.url.starts_with("http"), "{:?}", server.url);
        server
    }

    fn line(&mut self) -> String {
        let mut line = String::new();
        self.output.read_line(&mut line).unwrap();
        line.trim().to_owned()
    }

    fn decide(&mut self, decision: &str, code: &str) {
        writeln!(self.input.as_mut().unwrap(), "{decision} {code}").unwrap();
        assert_eq!(self.line(), "200");
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        // Closing its input is what stops it, and the Worker under it.
        drop(self.input.take());
        let _ = self.child.wait();
    }
}

struct Machine {
    dir: tempfile::TempDir,
    account: Account,
    vault: Option<Vault>,
}

impl Machine {
    async fn sign_in(server: &mut Server) -> Self {
        let login = Login::begin(&server.url).await.unwrap();
        assert!(login.page.contains(&login.code));
        server.decide("approve", &login.code);
        Self {
            dir: tempfile::tempdir().unwrap(),
            account: login.finish().await.unwrap(),
            vault: None,
        }
    }

    fn path(&self) -> PathBuf {
        self.dir.path().join("default.vault")
    }

    fn settings(&self) -> PathBuf {
        self.dir.path().join("sync.json")
    }

    fn unlock(&mut self, passphrase: &str) {
        self.vault = Some(Vault::open(self.path(), passphrase).unwrap());
    }

    fn add(&mut self, label: &str) {
        let vault = self.vault.as_mut().unwrap();
        vault.add_item_default(Item::new(ItemKind::Login, label).with_secret("a secret"));
        vault.save().unwrap();
    }

    fn labels(&self) -> Vec<String> {
        let data = self.vault.as_ref().unwrap().data();
        let mut labels: Vec<_> = data.all_items().map(|(_, i)| i.label.clone()).collect();
        labels.sort();
        labels
    }

    async fn sync(&mut self) -> Result<Outcome, Error> {
        let (path, settings) = (self.path(), self.settings());
        let vault = &mut self.vault;
        sync(&mut self.account, &settings, &path, async |copy| {
            let Some(vault) = vault.as_mut() else {
                return Ok(None);
            };
            let done = vault.reconcile(&copy).map_err(|e| e.to_string())?;
            Ok(Some(done.other_is_behind))
        })
        .await
    }
}

#[tokio::test]
#[ignore = "needs node, and `pnpm install` in sync-server/"]
async fn two_machines_stay_in_step_through_the_server() {
    let mut server = Server::start().await;
    let mut a = Machine::sign_in(&mut server).await;
    let mut b = Machine::sign_in(&mut server).await;

    let nothing = a.sync().await;
    assert!(matches!(nothing, Err(Error::Server { .. })), "{nothing:?}");

    a.vault = Some(Vault::create(a.path(), "pw", KdfParams::insecure_fast()).unwrap());
    a.add("first");
    assert_eq!(a.sync().await.unwrap(), Outcome::Synced);
    assert_eq!(a.sync().await.unwrap(), Outcome::UpToDate);
    assert_eq!(b.sync().await.unwrap(), Outcome::Fetched);
    b.unlock("pw");
    assert_eq!(b.labels(), ["first"]);

    // Both change before either syncs.
    a.add("from a");
    b.add("from b");
    assert_eq!(a.sync().await.unwrap(), Outcome::Synced);
    assert_eq!(b.sync().await.unwrap(), Outcome::Synced);
    assert_eq!(a.sync().await.unwrap(), Outcome::Synced);
    assert_eq!(a.labels(), ["first", "from a", "from b"]);
    assert_eq!(b.labels(), a.labels());
    assert_eq!(a.sync().await.unwrap(), Outcome::UpToDate);
    assert_eq!(b.sync().await.unwrap(), Outcome::UpToDate);

    // A locked vault is left for later, and nothing is lost meanwhile.
    b.add("more from b");
    b.sync().await.unwrap();
    let open = a.vault.take();
    assert_eq!(a.sync().await.unwrap(), Outcome::Locked);
    a.vault = open;
    assert_eq!(a.sync().await.unwrap(), Outcome::Synced);
    assert_eq!(a.labels(), b.labels());

    // A passphrase changed on one opens the vault on the other.
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let vault = a.vault.as_mut().unwrap();
    vault
        .change_passphrase("changed", KdfParams::insecure_fast())
        .unwrap();
    a.sync().await.unwrap();
    b.sync().await.unwrap();
    b.unlock("changed");
    assert_eq!(b.labels(), a.labels());

    // The one that writes second between another's read and write.
    a.add("race a");
    let (path, settings) = (a.path(), a.settings());
    let vault = a.vault.as_mut().unwrap();
    let mut raced = false;
    let other = &mut b;
    let ended = sync(&mut a.account, &settings, &path, async |copy| {
        if !raced {
            raced = true;
            other.add("race b");
            other.sync().await.map_err(|e| e.to_string())?;
        }
        let done = vault.reconcile(&copy).map_err(|e| e.to_string())?;
        Ok(Some(done.other_is_behind))
    })
    .await
    .unwrap();
    assert_eq!(ended, Outcome::Synced);
    b.sync().await.unwrap();
    assert!(a.labels().contains(&"race b".to_owned()));
    assert_eq!(a.labels(), b.labels());

    // Signed out, a token is worth nothing.
    let kept = a.account.clone();
    a.account.clone().sign_out(&a.settings()).await.unwrap();
    assert!(!a.settings().exists());
    a.account = kept;
    a.add("after");
    assert!(matches!(a.sync().await, Err(Error::SignedOut)));
}

#[tokio::test]
#[ignore = "needs node, and `pnpm install` in sync-server/"]
async fn a_refused_code_signs_nobody_in() {
    let mut server = Server::start().await;
    let login = Login::begin(&server.url).await.unwrap();
    server.decide("deny", &login.code);
    assert!(matches!(login.finish().await, Err(Error::Refused)));
}
