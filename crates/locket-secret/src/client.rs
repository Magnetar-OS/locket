//! Client side of `org.locket.Manager1`.
//!
//! Shared by the GUI and the panel applet so there is one definition of the
//! interface rather than a copy per frontend — a drifting proxy is the kind of
//! bug that only shows up as "the applet says locked but the window says
//! unlocked".

use zbus::Connection;

/// Bus names to look for, in order. The daemon defaults to the locket name so
/// it does not displace gnome-keyring, but takes the freedesktop name when
/// started with `--replace-keyring`.
pub const BUS_NAMES: &[&str] = &[crate::WELL_KNOWN_NAME, crate::DEV_NAME];

pub const MANAGER_PATH: &str = "/org/locket/Manager";

#[zbus::proxy(interface = "org.locket.Manager1", assume_defaults = false)]
pub trait Manager {
    fn unlock(&self, passphrase: &str) -> zbus::Result<bool>;
    /// Unlock with the key of a hardware slot: `factor` is `tpm2` or `fido2`.
    fn unlock_with_key(&self, factor: &str, key: &[u8]) -> zbus::Result<bool>;
    fn lock(&self) -> zbus::Result<()>;
    /// The person dismissed the unlock dialog.
    fn cancel_unlock(&self) -> zbus::Result<()>;
    /// Tell the daemon its copy of the vault file is out of date.
    fn reload(&self) -> zbus::Result<bool>;
    /// Merge another machine's copy of the vault file into the vault: whether
    /// that copy is now behind, and what the merge did.
    fn reconcile(&self, copy: &[u8]) -> zbus::Result<(bool, String)>;
    /// Set the daemon's idle timeout, in seconds. 0 turns it off.
    fn set_auto_lock(&self, seconds: u64) -> zbus::Result<()>;

    /// Make a passkey; see [`locket_web::passkey`] for the JSON both ways.
    fn create_passkey(&self, request: &str) -> zbus::Result<String>;
    /// Sign in with a passkey.
    fn use_passkey(&self, request: &str) -> zbus::Result<String>;
    /// Object paths of the items that have one-time codes.
    fn items_with_codes(&self) -> zbus::Result<Vec<String>>;
    /// One item's current code, once the person allows it.
    fn one_time_code(&self, path: &str) -> zbus::Result<String>;

    #[zbus(property)]
    fn locked(&self) -> zbus::Result<bool>;

    #[zbus(property)]
    fn item_count(&self) -> zbus::Result<u32>;

    #[zbus(property)]
    fn vault_path(&self) -> zbus::Result<String>;

    #[zbus(signal)]
    fn unlock_requested(&self) -> zbus::Result<()>;

    /// The vault locked. `reason` is one of `request`, `idle`, `session`,
    /// `suspend`, `shutdown`, `error`.
    #[zbus(signal)]
    fn vault_locked(&self, reason: String) -> zbus::Result<()>;
}

/// Connect to whichever bus name the daemon holds.
///
/// The connection is returned alongside the proxy because dropping it would
/// take the proxy's signal stream with it.
pub async fn connect() -> Option<(Connection, ManagerProxy<'static>)> {
    let connection = Connection::session().await.ok()?;
    let proxy = manager_on(&connection).await?;
    Some((connection, proxy))
}

/// The daemon's manager on `connection`, on whichever of [`BUS_NAMES`] it
/// answers. Anything that shows the daemon's state and then acts on its
/// vault — the applet's quick search — must use this one name for both.
pub async fn manager_on(connection: &Connection) -> Option<ManagerProxy<'static>> {
    for name in BUS_NAMES {
        let Ok(proxy) = ManagerProxy::builder(connection)
            .destination(*name)
            .path(MANAGER_PATH)
            .build()
            .await
        else {
            continue;
        };
        // Building a proxy succeeds even for an absent service, so probe a
        // property to find out whether anybody is actually there.
        if proxy.locked().await.is_ok() {
            tracing::debug!("connected to locketd on {name}");
            return Some(proxy);
        }
    }
    None
}

/// Tell a daemon that is already running that `vault` was just written, so it
/// re-reads the file instead of serving what it read before.
///
/// For a writer that has to work with no daemon at all — the command line.
/// `None` means there was nobody to tell: no session bus, no daemon on it, or
/// a daemon serving a different file. Otherwise the result of `Reload`.
///
/// Unlike [`connect`], this never starts a daemon. It asks the bus who owns
/// the name before calling it, because a call to a name nobody owns is what
/// makes the bus activate the service registered for it — and a recovery tool
/// run because the daemon will not start must not sit waiting for it to.
pub async fn reload_running(vault: &std::path::Path) -> Option<zbus::Result<bool>> {
    let connection = Connection::session().await.ok()?;
    let bus = zbus::fdo::DBusProxy::new(&connection).await.ok()?;
    for name in BUS_NAMES {
        let Ok(bus_name) = zbus::names::BusName::try_from(*name) else {
            continue;
        };
        if !bus.name_has_owner(bus_name).await.unwrap_or(false) {
            continue;
        }
        let Ok(proxy) = ManagerProxy::builder(&connection)
            .cache_properties(zbus::proxy::CacheProperties::No)
            .destination(*name)
            .path(MANAGER_PATH)
            .build()
            .await
        else {
            continue;
        };
        // Something else may own the name — gnome-keyring, on the freedesktop
        // one — and a locketd may be serving another vault.
        let Ok(served) = proxy.vault_path().await else {
            continue;
        };
        if !same_file(std::path::Path::new(&served), vault) {
            continue;
        }
        return Some(proxy.reload().await);
    }
    None
}

/// Whether two paths name one file, however each was spelled.
fn same_file(a: &std::path::Path, b: &std::path::Path) -> bool {
    match (a.canonicalize(), b.canonicalize()) {
        (Ok(a), Ok(b)) => a == b,
        _ => a == b,
    }
}

/// A snapshot of the daemon's state, for status displays.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Status {
    pub locked: bool,
    pub items: u32,
}

/// Read the daemon's current state. `None` means no daemon is running.
pub async fn status() -> Option<Status> {
    let (_connection, proxy) = connect().await?;
    Some(Status {
        locked: proxy.locked().await.ok()?,
        // An unlocked daemon knows its item count; a locked one reports zero.
        items: proxy.item_count().await.unwrap_or(0),
    })
}

/// Ask the daemon to lock. Returns whether it was reached.
pub async fn lock() -> bool {
    match connect().await {
        Some((_c, proxy)) => proxy.lock().await.is_ok(),
        None => false,
    }
}

/// Hand a passphrase to the daemon. `false` covers both "refused" and "no
/// daemon", because running without one is a supported configuration rather
/// than an error.
pub async fn unlock(passphrase: &str) -> bool {
    match connect().await {
        Some((_c, proxy)) => proxy.unlock(passphrase).await.unwrap_or(false),
        None => false,
    }
}
