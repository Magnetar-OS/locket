//! The vault and a sync server, from an app that has no async runtime.

use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use locket_sync::{Account, Login, sync};
use tokio::runtime::Runtime;
use tokio::sync::Notify;

use crate::engine::Engine;

/// Calls block until the network has answered. They are for a thread that may.
pub struct Sync {
    engine: Arc<Engine>,
    settings: PathBuf,
    runtime: Runtime,
    login: Mutex<Option<Login>>,
    cancelled: Notify,
    /// One at a time, signing out included: a sync that ended after it would
    /// write the token back.
    busy: Mutex<()>,
}

impl Sync {
    pub fn new(engine: Arc<Engine>, settings: PathBuf) -> Result<Self, String> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .thread_name("locket-sync")
            .enable_all()
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Self {
            engine,
            settings,
            runtime,
            login: Mutex::new(None),
            cancelled: Notify::new(),
            busy: Mutex::new(()),
        })
    }

    /// The server this Mac is signed in to.
    pub fn server(&self) -> Option<String> {
        let account = Account::load(&self.settings).ok()??;
        Some(account.server.to_string())
    }

    /// The code to show, and the page to approve it on.
    pub fn begin(&self, server: &str) -> Result<(String, String), String> {
        let login = self
            .runtime
            .block_on(Login::begin(server))
            .map_err(|e| e.to_string())?;
        let shown = (login.code.clone(), login.page.clone());
        *held(&self.login) = Some(login);
        Ok(shown)
    }

    /// Wait for the person to approve the code.
    pub fn finish(&self) -> Result<(), String> {
        let login = held(&self.login).take().ok_or("no sign-in was started")?;
        let account = self.runtime.block_on(async {
            tokio::select! {
                account = login.finish() => account.map_err(|e| e.to_string()),
                () = self.cancelled.notified() => Err("cancelled".into()),
            }
        })?;
        let _busy = held(&self.busy);
        account.save(&self.settings).map_err(|e| e.to_string())
    }

    pub fn cancel(&self) {
        self.cancelled.notify_waiters();
    }

    /// Sync once, if signed in.
    pub fn run(&self) -> Result<(), String> {
        let _busy = held(&self.busy);
        let Some(mut account) = Account::load(&self.settings).map_err(|e| e.to_string())? else {
            return Ok(());
        };
        let merge = async |copy: Vec<u8>| self.engine.reconcile(&copy).map_err(|e| e.to_string());
        self.runtime
            .block_on(sync(
                &mut account,
                &self.settings,
                self.engine.path(),
                merge,
            ))
            .map(|ended| tracing::debug!("sync: {ended:?}"))
            .map_err(|e| e.to_string())
    }

    pub fn sign_out(&self) -> Result<(), String> {
        let _busy = held(&self.busy);
        match Account::load(&self.settings).map_err(|e| e.to_string())? {
            Some(account) => self
                .runtime
                .block_on(account.sign_out(&self.settings))
                .map_err(|e| e.to_string()),
            None => Ok(()),
        }
    }
}

fn held<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}
