//! The COSMIC frontend.
//!
//! Layout follows the shape COSMIC apps use: a nav bar for categories, a
//! search-filtered list in the content area, and item details in a context
//! drawer — the same pattern `cosmic-files` uses for its preview pane.

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use cosmic::app::{Core, Task};
use cosmic::iced::core::text::Wrapping;
use cosmic::iced::keyboard::{Key, Modifiers, key::Physical};
use cosmic::iced::{Alignment, Length, Subscription};
use cosmic::prelude::*;
use cosmic::widget::{self, menu, nav_bar};
use cosmic_ext_widgets::search_field;
use locket_core::{
    SecretString, Totp, Vault,
    crypto::KdfParams,
    generator::{self, PasswordRecipe},
    model::{FieldKind, Item, ItemKind, Timestamp, field_names},
};
use uuid::Uuid;

use std::sync::LazyLock;

use crate::config::{self, Settings};
use crate::daemon::{self, DaemonEvent};
use crate::editor::{Editor, EditorMessage, Outcome};
use crate::fl;
use crate::import;
use crate::labels;
use crate::preferences::{self, Status};
use crate::prompt::{self, Prompt};
use crate::security::{self, Security};

/// The application icon, for the About page.
///
/// Embedded rather than looked up by name so it is there in an uninstalled
/// build, where nothing has been written into an icon theme yet.
const APP_ICON: &[u8] =
    include_bytes!("../../../res/icons/hicolor/scalable/apps/com.magnetaros.Locket.svg");

/// Id of the search box, so a shortcut can focus it.
static SEARCH_ID: LazyLock<widget::Id> = LazyLock::new(|| widget::Id::new("locket-search"));
/// The unlock screen's passphrase field.
///
/// Focused whenever that screen appears. Without it the window opens with
/// nothing focused: there is no focus ring to show where typing would land,
/// and the placeholder reads like a label that refuses to clear because the
/// user has not actually typed into anything yet.
static PASSPHRASE_ID: LazyLock<widget::Id> = LazyLock::new(|| widget::Id::new("locket-passphrase"));

/// Sidebar entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Category {
    All,
    Favorites,
    Kind(ItemKind),
    /// Logins that are a passkey rather than a password.
    Passkeys,
    /// Soft-deleted items, restorable until purged.
    Trash,
    /// The password health report: weak, reused, old, expiring.
    Health,
    /// Unlock factors: passphrase, TPM PIN, security key.
    Security,
    /// Preferences, and whether the desktop integration is actually working.
    Settings,
}

impl Category {
    fn label(self) -> String {
        match self {
            Category::All => fl!("category-all"),
            Category::Favorites => fl!("category-favorites"),
            Category::Passkeys => fl!("category-passkeys"),
            Category::Trash => fl!("category-trash"),
            Category::Health => fl!("category-health"),
            Category::Security => fl!("category-security"),
            Category::Settings => fl!("category-settings"),
            // A category is the plural of its kind, and the plural is its own
            // string: appending an "s" only ever worked in English.
            Category::Kind(k) => labels::kind_plural(k),
        }
    }

    fn icon_name(self) -> &'static str {
        match self {
            Category::All => "view-grid-symbolic",
            Category::Favorites => "starred-symbolic",
            Category::Passkeys => "channel-secure-symbolic",
            Category::Trash => "user-trash-symbolic",
            Category::Health => "emblem-default-symbolic",
            Category::Security => "security-high-symbolic",
            Category::Settings => "preferences-system-symbolic",
            Category::Kind(k) => k.icon_name(),
        }
    }

    fn matches(self, item: &Item) -> bool {
        match self {
            Category::All => true,
            Category::Favorites => item.favorite,
            // None of these screens list live items: Trash and Health draw
            // their own lists rather than filtering this one.
            Category::Trash | Category::Health | Category::Security | Category::Settings => false,
            Category::Passkeys => item.is_passkey(),
            Category::Kind(k) => item.kind == k && !item.is_passkey(),
        }
    }
}

#[derive(Clone, Debug)]
pub enum Message {
    PassphraseChanged(SecretString),
    ConfirmChanged(SecretString),
    ToggleShowPassphrase,
    /// Unlock with a hardware factor instead of the passphrase, or go back.
    UnlockWith(Option<security::Factor>),
    UnlockSubmit,
    /// The vault-opening task finished. The vault travels in a shared slot
    /// because `Vault` is deliberately not `Clone` and messages must be.
    /// The last part is how the daemon took the same passphrase.
    VaultOpened(Arc<Mutex<Option<Vault>>>, Option<String>, daemon::Reply),
    Lock,
    SearchChanged(String),
    Select(Uuid),
    ToggleReveal(String),
    /// Show or hide the `otpauth://` QR for a one-time-code field.
    ToggleQr(String),
    /// Put this value on the clipboard; the first part says what it is.
    CopyValue(String, SecretString),
    /// The clear timer for the copy with this number fired.
    ClearClipboard(u64),
    /// What the clipboard held when the clear timer fired.
    ClipboardChecked(Option<SecretString>),
    /// The vault file changed underneath us; pick the change up.
    ReloadVaultFile,
    /// The settings store changed somewhere else; take the new values.
    SettingsChanged(Settings),
    CloseContext,
    ToggleFavorite(Uuid),
    Tick,
    CloseToast(widget::ToastId),
    // -- editing --
    NewItem,
    EditSelected,
    Editor(EditorMessage),
    RequestDelete(Uuid),
    ConfirmDelete,
    CancelDelete,
    // -- trash --
    RestoreTrashed(Uuid),
    RetentionSelected(usize),
    RequestPurge(PurgeTarget),
    ConfirmPurge,
    CancelPurge,
    // -- history --
    RestoreRevision(usize),
    RequestForgetHistory,
    ConfirmForgetHistory,
    CancelForgetHistory,
    // -- attachments --
    AttachmentAdd,
    /// The picked file, read off the UI thread: name and bytes, or `None`
    /// when the dialog was cancelled, or an error string.
    /// Carries the item it is for: the picker is its own window, and the
    /// selection can move while it is open.
    AttachmentLoaded(Uuid, Option<Result<(String, Vec<u8>), String>>),
    AttachmentSave(Uuid),
    /// Where to write attachment `0`, or `None` when cancelled.
    AttachmentWrite(Uuid, Uuid, Option<PathBuf>),
    /// The write finished: the path on success, the error otherwise.
    AttachmentWritten(Result<String, String>),
    AttachmentRemove(Uuid),
    // -- vaults and merging --
    OpenVaultDialog,
    VaultPicked(Option<PathBuf>),
    MergeDialog,
    MergePicked(Option<PathBuf>),
    DismissConflict,
    MergeConflict,
    // -- export --
    /// A format was picked from the menu; plaintext ones detour through a
    /// warning dialog, kdbx through a passphrase dialog.
    ExportRequest(ExportFormat),
    /// The warning/passphrase dialog was accepted; open the save dialog.
    ExportContinue,
    ExportCancel,
    ExportKdbxPassphrase(SecretString),
    ExportKdbxConfirm(SecretString),
    /// Where to write, or `None` when the save dialog was cancelled.
    ExportPicked(ExportFormat, Option<PathBuf>),
    /// A kdbx export finished off-thread; the vault comes home in the slot,
    /// the result carries (count, path) or the error.
    ExportFinished(Arc<Mutex<Option<Vault>>>, Result<(usize, String), String>),
    // -- auto-type --
    AutoType,
    AutoTyped(Result<String, String>),
    // -- health --
    /// The report finished on its worker thread.
    HealthReady(Box<locket_core::health::HealthReport>),
    /// The report's worker died; carries why.
    HealthFailed(String),
    CheckBreaches,
    /// The breach check finished: per item, how often its secret appears in
    /// known breaches (zero-count items are omitted); or the error.
    BreachesChecked(Result<Vec<(Uuid, u64)>, String>),
    // -- daemon --
    Daemon(DaemonEvent),
    /// How the daemon answered being asked to lock with this window.
    DaemonLocked(daemon::Reply),
    /// The small window an application's unlock request raises.
    Prompt(prompt::Message),
    // -- unlock factors --
    Security(security::Message),
    /// Move focus to the search box.
    FocusSearch,
    /// A key was pressed while no widget wanted it.
    Key(Modifiers, Physical, Key),
    /// Show the About section, which lives at the foot of Settings.
    OpenAbout,
    FocusPassphrase,
    /// The idle timer fired; lock if nothing has happened for long enough.
    IdleCheck,
    /// The window lost focus. Re-conceals revealed secrets when configured to.
    WindowUnfocused,
    /// A window of ours took the keyboard; which one decides where the caret
    /// goes.
    WindowFocused(cosmic::iced::window::Id),
    /// The compositor asked for a window to close.
    WindowCloseRequested(cosmic::iced::window::Id),
    Preferences(preferences::Message),
    OpenImport,
    Import(import::Message),
    /// The vault comes back with the import's result; it was moved out for
    /// the duration so the work could run off the UI thread.
    ImportFinished(Arc<Mutex<Option<Vault>>>, import::Outcome),
    PassphraseFocus(bool),
    ConfirmFocus(bool),
    /// Enrolment finished; the vault comes back in the shared slot because it
    /// was moved into a blocking worker to keep the UI responsive.
    SecurityEnrolled(Arc<Mutex<Option<Vault>>>, Option<String>),
    /// The passphrase change finished; same shared-slot arrangement — the
    /// vault was in a worker for the Argon2 work.
    PassphraseRotated(Arc<Mutex<Option<Vault>>>, Option<String>),
}

impl Message {
    /// Whether this message is the person doing something, which is what the
    /// idle timer measures the absence of.
    ///
    /// Everything listed arrives on its own: a timer, a poll, another process,
    /// or work finishing that was started earlier. The vault-file poll is the
    /// one that matters most — it fires every few seconds for as long as the
    /// vault is open, so counting it would mean the window never went idle.
    fn is_user_activity(&self) -> bool {
        !matches!(
            self,
            Message::Tick
                | Message::IdleCheck
                | Message::Daemon(_)
                | Message::DaemonLocked(_)
                | Message::CloseToast(_)
                | Message::ReloadVaultFile
                | Message::SettingsChanged(_)
                | Message::ClearClipboard(_)
                | Message::ClipboardChecked(_)
                | Message::WindowUnfocused
                | Message::HealthReady(_)
                | Message::HealthFailed(_)
                | Message::BreachesChecked(_)
                | Message::AutoTyped(_)
                | Message::AttachmentWritten(_)
                | Message::ImportFinished(..)
                | Message::ExportFinished(..)
                | Message::SecurityEnrolled(..)
                | Message::PassphraseRotated(..)
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Screen {
    Locked,
    Unlocking,
    Browsing,
}

/// What a purge confirmation is about to destroy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PurgeTarget {
    One(Uuid),
    All,
}

pub use locket_import::export::Format as ExportFormat;

/// The retention windows the trash screen offers, parallel to
/// [`RETENTION_LABELS`]. `None` keeps trash until emptied by hand.
const RETENTION: &[Option<u32>] = &[Some(7), Some(30), Some(90), None];

static RETENTION_LABELS: LazyLock<Vec<String>> = LazyLock::new(|| {
    vec![
        fl!("retention-7d"),
        fl!("retention-30d"),
        fl!("retention-90d"),
        fl!("retention-never"),
    ]
});

/// The export flow's dialog state.
#[derive(Default)]
struct ExportFlow {
    /// The format awaiting its warning (plaintext) or passphrase (kdbx)
    /// dialog. `None` when no export is in flight.
    pending: Option<ExportFormat>,
    kdbx_passphrase: SecretString,
    kdbx_confirm: SecretString,
    error: Option<String>,
}

pub struct Flags {
    pub vault_path: PathBuf,
    /// Set when this process was started only to answer an application's
    /// unlock request. Held as the action name a second `locket --prompt`
    /// forwards, because that is what [`CosmicFlags::action`] hands over.
    prompt: Option<String>,
}

/// The action name `--prompt` travels under between instances.
const PROMPT_ACTION: &str = "prompt";

impl Flags {
    pub fn new(vault_path: PathBuf, prompt: bool) -> Self {
        Self {
            vault_path,
            prompt: prompt.then(|| PROMPT_ACTION.to_owned()),
        }
    }

    /// Whether this start is only here to raise the unlock dialog.
    fn is_prompt(&self) -> bool {
        self.prompt.is_some()
    }
}

/// What a second `locket` forwards to the instance already running.
///
/// Only whether it was started to prompt. The vault path is not worth passing
/// because switching an unlocked window to another vault mid-session is not
/// something the app can do, so a bare activation just raises the window —
/// but a `--prompt` start that finds an instance already running must not do
/// that, or a daemon racing a running frontend would throw the whole window
/// at someone who was only asked for a passphrase.
impl cosmic::app::CosmicFlags for Flags {
    type SubCommand = String;
    type Args = Vec<String>;

    fn action(&self) -> Option<&String> {
        self.prompt.as_ref()
    }
}

/// The main window's initial size, and the floor it can be resized to.
///
/// Here rather than in `main` alone because a `--prompt` start opens that
/// window by hand later; two places deciding how big it is would disagree the
/// first time one of them changed.
pub const WINDOW_SIZE: cosmic::iced::Size = cosmic::iced::Size::new(1100.0, 760.0);
pub const WINDOW_MIN_SIZE: cosmic::iced::Size = cosmic::iced::Size::new(560.0, 400.0);

/// What the menu bar and the keyboard can ask for.
///
/// Actions rather than messages because `menu::items` looks an action up in
/// the key-bind table to print its shortcut beside the item — which is the
/// only way anybody discovers a shortcut exists.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MenuAction {
    NewItem,
    Import,
    ExportJson,
    ExportCsv,
    ExportKdbx,
    OpenVault,
    MergeCopy,
    Lock,
    Search,
    About,
}

impl menu::action::MenuAction for MenuAction {
    type Message = Message;

    fn message(&self) -> Self::Message {
        match self {
            MenuAction::NewItem => Message::NewItem,
            MenuAction::Import => Message::OpenImport,
            MenuAction::ExportJson => Message::ExportRequest(ExportFormat::Json),
            MenuAction::ExportCsv => Message::ExportRequest(ExportFormat::Csv),
            MenuAction::ExportKdbx => Message::ExportRequest(ExportFormat::Kdbx),
            MenuAction::OpenVault => Message::OpenVaultDialog,
            MenuAction::MergeCopy => Message::MergeDialog,
            MenuAction::Lock => Message::Lock,
            MenuAction::Search => Message::FocusSearch,
            MenuAction::About => Message::OpenAbout,
        }
    }
}

/// The shortcuts, in one table.
///
/// `KeyBind::matches` compares the whole modifier set and falls back to the
/// physical key, so Ctrl+N is Ctrl+N on a Greek or Cyrillic layout too — where
/// matching `Key::Character("n")` by hand matches nothing at all.
fn key_binds() -> std::collections::HashMap<menu::KeyBind, MenuAction> {
    use menu::key_bind::{KeyBind, Modifier};

    let mut binds = std::collections::HashMap::new();
    let mut bind = |modifiers: Vec<Modifier>, key: &str, action| {
        binds.insert(
            KeyBind {
                modifiers,
                key: Key::Character(key.into()),
            },
            action,
        );
    };
    bind(vec![Modifier::Ctrl], "n", MenuAction::NewItem);
    bind(vec![Modifier::Ctrl], "i", MenuAction::Import);
    bind(vec![Modifier::Ctrl], "l", MenuAction::Lock);
    // Ctrl+F is also delivered by libcosmic's own keyboard navigation, which
    // calls `on_search`; it is in the table so the menu can print it.
    bind(vec![Modifier::Ctrl], "f", MenuAction::Search);
    binds
}

pub struct App {
    core: Core,
    nav: nav_bar::Model,
    key_binds: std::collections::HashMap<menu::KeyBind, MenuAction>,
    vault_path: PathBuf,
    vault_exists: bool,
    vault: Option<Vault>,
    screen: Screen,

    /// The hardware factors the vault file says it can be unlocked with,
    /// read from its header whenever the unlock screen is about to show.
    hardware: Vec<security::Factor>,
    /// The one the unlock screen is using; `None` is the passphrase.
    unlock_with: Option<security::Factor>,
    /// What is typed on the unlock screen: the passphrase, or the PIN of the
    /// factor above.
    passphrase: SecretString,
    confirm: SecretString,
    show_passphrase: bool,
    /// Whether each unlock field holds focus, so its placeholder can clear.
    passphrase_focused: bool,
    confirm_focused: bool,
    error: Option<String>,

    search: String,
    selected: Option<Uuid>,
    revealed: HashSet<String>,

    settings: Settings,
    /// The backing store the preferences screen writes through. `None` when
    /// `cosmic-config` is unavailable, which leaves settings usable for the
    /// session but not persisted.
    config: Option<cosmic::cosmic_config::Config>,
    toasts: widget::Toasts<Message>,

    /// `Some` while the item editor is open.
    editor: Option<Editor>,
    /// The import screen, shown in place of the item list while open.
    import: Option<import::Import>,
    /// When the user last interacted, for auto-lock. Reset by any message
    /// that represents a deliberate action rather than a background tick.
    last_activity: std::time::Instant,
    /// Observed integration state, refreshed when the screen is opened.
    status: Option<Status>,
    /// Item awaiting a delete confirmation.
    pending_delete: Option<Uuid>,
    /// Trash awaiting a permanent-delete confirmation.
    pending_purge: Option<PurgeTarget>,
    /// An item whose history is about to be dropped for good.
    pending_forget: Option<Uuid>,
    /// A synchroniser's fork found beside the vault, awaiting a decision.
    sync_conflict: Option<PathBuf>,
    /// Forks the user said "not now" to, so the dialog does not nag every
    /// unlock of this session.
    conflict_dismissed: HashSet<PathBuf>,
    /// The export flow's dialogs, when one is open.
    export: ExportFlow,
    /// The health report, computed when the Health screen is opened rather
    /// than per frame — zxcvbn over a whole vault is not redraw-priced work.
    health: Option<locket_core::health::HealthReport>,
    /// Breach-check outcome: item id → occurrence count. `None` until the
    /// user explicitly runs it; it is the one thing here that goes online.
    breaches: Option<Result<Vec<(Uuid, u64)>, String>>,
    checking_breaches: bool,
    /// The running breach check; dropping it aborts the requests.
    breach_check: Option<cosmic::iced::task::Handle>,
    /// Cleared to stop an auto-type that has not finished typing.
    autotype: Option<Arc<AtomicBool>>,

    /// Set when the daemon asked for an unlock on an application's behalf, so
    /// the unlock screen can say why it appeared.
    security: Security,
    unlock_requested_by_app: bool,
    /// The secret we last put on the clipboard, so the clear timer can check
    /// it is still ours before wiping it.
    ///
    /// Held wiping: it is a secret, and it outlives a lock on purpose so that
    /// the clear timer still clears.
    clipboard_copy: Option<SecretString>,
    /// The clear timer fired while no locket window had the keyboard, so the
    /// clipboard could not be read or written; it runs again when one does.
    clipboard_due: bool,
    /// Counts copies, so each clear timer knows whether it is still current.
    clipboard_generation: u64,
    /// The dialog raised by an application's unlock request, while one is up.
    prompt: Option<Prompt>,

    /// The one-time-code field currently shown as a QR, with its encoded
    /// image. Held rather than rebuilt per frame because the widget borrows
    /// the data, and because re-encoding a seed on every redraw is work for
    /// nothing.
    qr: Option<(String, widget::qr_code::Data)>,
    /// Name, version and links for the About section of Settings.
    about: widget::about::About,
    /// libcosmic's nav state was switched off by `sync_nav`, not by the
    /// user, and is switched back on when the sidebar returns.
    nav_hidden: bool,
}

impl App {
    /// Tell the daemon what the idle timeout is now.
    ///
    /// One setting, one meaning: the same number that locks this window also
    /// locks the daemon, which is the process actually holding the key.
    fn push_auto_lock(&self) -> Task<Message> {
        let seconds = self.settings.auto_lock_seconds;
        cosmic::task::future(async move {
            daemon::set_auto_lock(seconds).await;
            Message::Tick
        })
    }

    /// Close the vault in this window: drop it, and everything it put on
    /// screen or that was typed beside it.
    ///
    /// Every way the window locks comes through here — the button, idle, a
    /// file whose key changed underneath us, switching vaults, a worker that
    /// died holding the vault — so none of them can leave a draft or a
    /// half-typed passphrase behind for the next unlock.
    fn lock_state(&mut self) {
        self.vault = None;
        self.screen = Screen::Locked;
        self.core.set_show_context(false);
        Exposed {
            selected: &mut self.selected,
            revealed: &mut self.revealed,
            qr: &mut self.qr,
            search: &mut self.search,
            editor: &mut self.editor,
            import: &mut self.import,
            export: &mut self.export,
            security: &mut self.security,
            health: &mut self.health,
            breaches: &mut self.breaches,
            checking_breaches: &mut self.checking_breaches,
            breach_check: &mut self.breach_check,
            autotype: &mut self.autotype,
            pending_delete: &mut self.pending_delete,
            pending_purge: &mut self.pending_purge,
            pending_forget: &mut self.pending_forget,
        }
        .forget();
        self.offer_unlock_factors();
        self.sync_nav();
    }

    /// Start the unlock screen from the passphrase, offering whatever
    /// hardware factors the vault file has now — one may have been added or
    /// removed while it was open, or the file may be a different one.
    fn offer_unlock_factors(&mut self) {
        self.unlock_with = None;
        self.hardware = security::enrolled(&self.vault_path);
    }

    /// Lock this window and put the caret in the passphrase field.
    fn lock_window(&mut self) -> Task<Message> {
        self.lock_state();
        self.unlock_requested_by_app = false;
        self.passphrase_focused = true;
        Task::batch([
            self.update_title(),
            widget::text_input::focus(PASSPHRASE_ID.clone()),
        ])
    }

    /// Pick up an edit another process made to the vault file.
    ///
    /// The daemon writes the same file whenever a `libsecret` client stores
    /// something, so our copy goes stale without anyone doing anything wrong.
    /// Returns true if a reload happened.
    fn reload_if_changed(&mut self) -> bool {
        let Some(vault) = self.vault.as_mut() else {
            return false;
        };
        if !vault.changed_on_disk() {
            return false;
        }
        match vault.reload() {
            Ok(()) => {
                tracing::info!("the vault file changed; reloaded it");
                true
            }
            Err(e) => {
                // The key material changed — someone changed the passphrase.
                // Our DEK is useless against that file, so the only honest
                // move is back to the unlock screen.
                tracing::warn!("could not reload the changed vault: {e}");
                self.lock_state();
                self.error = Some(fl!("error-changed-elsewhere"));
                false
            }
        }
    }

    /// Persist, and tell the daemon its copy is now behind.
    ///
    /// Without that last part the daemon would keep serving the secrets it had
    /// before this edit, and would refuse its own next save for conflicting
    /// with a file it does not know changed.
    fn save_vault(&mut self) -> Result<Task<Message>, String> {
        let Some(vault) = self.vault.as_mut() else {
            return Ok(Task::none());
        };
        let saved = match vault.save() {
            Ok(()) => Ok(Self::daemon_catch_up()),
            Err(locket_core::Error::ChangedOnDisk { .. }) => Err(fl!("error-save-conflict")),
            Err(e) => Err(fl!("error-save-failed", error = e.to_string())),
        };
        // A save while the Health screen is up means its numbers may have
        // just changed — an edit from the drawer, a restored revision. The
        // recomputation rides along with the save's own task.
        if saved.is_ok() && self.category() == Category::Health {
            let recompute = self.refresh_health();
            return saved.map(|task| Task::batch([task, recompute]));
        }
        saved
    }

    /// Write what opening the vault changed in memory, now that it is open
    /// in this window.
    fn settle_opened(&mut self) -> Task<Message> {
        let Some(vault) = self.vault.as_mut() else {
            return Task::none();
        };
        match persist_opening(vault) {
            Ok(true) => Self::daemon_catch_up(),
            Ok(false) => Task::none(),
            // Another process wrote the file since we read it. The poll
            // reloads that copy, and this purge runs again on the next open.
            Err(locket_core::Error::ChangedOnDisk { .. }) => Task::none(),
            Err(e) => self.toast(fl!("error-save-failed", error = e.to_string())),
        }
    }

    /// Tell the daemon the vault file changed, so it re-reads it.
    ///
    /// Needed after every write this window makes, not only the ones through
    /// [`App::save_vault`]: the daemon re-reads before it writes but not
    /// before it reads, so without this an import or a new factor stays
    /// invisible to libsecret applications, the browser extension and the SSH
    /// agent until something else happens to write the file.
    fn daemon_catch_up() -> Task<Message> {
        cosmic::task::future(async {
            daemon::reload().await;
            Message::Tick
        })
    }

    /// Recompute the health report from the vault as it stands, dropping any
    /// breach results with it — they described the previous state.
    ///
    /// Off the UI thread: zxcvbn over every secret is 1.7 seconds on a
    /// 10,000-item vault (`cargo run --release -p locket-core --example
    /// bench`), which as a synchronous call is a frozen window. The data is
    /// cloned rather than the vault moved, because the clone costs
    /// milliseconds and leaves every other screen usable while the report
    /// runs.
    fn refresh_health(&mut self) -> Task<Message> {
        self.breaches = None;
        let Some(vault) = self.vault.as_ref() else {
            self.health = None;
            return Task::none();
        };
        let data = vault.data().clone();
        cosmic::task::future(async move {
            health_outcome(
                tokio::task::spawn_blocking(move || {
                    locket_core::health::report(&data, locket_core::model::now())
                })
                .await,
            )
        })
    }

    /// Take every secret back off the screen.
    ///
    /// Revealed values and the QR go together: both put something on display
    /// that was meant to stay hidden, so anything that hides one hides both.
    fn conceal(&mut self) {
        self.revealed.clear();
        self.qr = None;
        // The editor shows secrets too: a generated password, a field just
        // added. Losing focus is the screen-share case, and it covers those.
        if let Some(editor) = self.editor.as_mut() {
            editor.conceal();
        }
    }

    fn category(&self) -> Category {
        self.nav
            .active_data::<Category>()
            .copied()
            .unwrap_or(Category::All)
    }

    /// Items in the active category matching the search box, favourites first.
    fn visible_items(&self) -> Vec<&Item> {
        let Some(vault) = &self.vault else {
            return Vec::new();
        };
        let category = self.category();
        let mut items: Vec<&Item> = vault
            .data()
            .all_items()
            .map(|(_, item)| item)
            // The portal's master key and anything like it: locket's, not the
            // person's, and editing it would re-key every sandboxed app.
            .filter(|item| !item.is_internal())
            .filter(|item| category.matches(item) && item.matches(&self.search))
            .collect();
        items.sort_by(|a, b| {
            b.favorite
                .cmp(&a.favorite)
                .then_with(|| a.label.to_lowercase().cmp(&b.label.to_lowercase()))
        });
        items
    }

    fn selected_item(&self) -> Option<&Item> {
        let id = self.selected?;
        self.vault.as_ref()?.item(id)
    }

    fn toast(&mut self, text: impl Into<String>) -> Task<Message> {
        self.toasts
            .push(widget::Toast::new(text.into()))
            .map(cosmic::Action::App)
    }

    /// Fold a diverged copy of the open vault into it, using the DEK already
    /// held — two forks of one vault share a key, so nobody is asked for a
    /// second passphrase. A file that does not decrypt is not a fork, and the
    /// toast says as much.
    fn merge_sibling(&mut self, path: &std::path::Path) -> Task<Message> {
        self.reload_if_changed();
        let Some(vault) = self.vault.as_mut() else {
            return Task::none();
        };
        let other = match vault.open_sibling(path) {
            Ok(data) => data,
            Err(e) => {
                return self.toast(fl!("toast-merge-failed", error = e.to_string()));
            }
        };
        let report = vault.merge_from(other);
        if !report.changed() {
            return self.toast(fl!("toast-merge-nothing"));
        }
        let saved = match self.save_vault() {
            Ok(task) => task,
            Err(e) => return self.toast(e),
        };
        let mut tasks = vec![
            saved,
            self.toast(fl!("toast-merged", report = report.to_string())),
        ];
        if report.attachments_dropped > 0 {
            tasks.push(self.toast(fl!(
                "toast-merge-attachments",
                count = report.attachments_dropped
            )));
        }
        Task::batch(tasks)
    }

    // -- the dialog an application's request raises ------------------------

    /// Settings shared by the windows this application opens for itself.
    ///
    /// `decorations: false` does not mean a bare window: every window here
    /// draws a COSMIC header bar of its own, so asking the compositor for one
    /// as well would stack two title bars on the same window.
    fn window_settings(size: cosmic::iced::Size) -> cosmic::iced::window::Settings {
        #[allow(unused_mut)]
        let mut settings = cosmic::iced::window::Settings {
            size,
            decorations: false,
            transparent: true,
            ..Default::default()
        };
        // The id the .desktop file carries, which is how the compositor finds
        // the window's icon and groups it with the rest of the application.
        #[cfg(target_os = "linux")]
        {
            settings.platform_specific.application_id =
                <Self as cosmic::Application>::APP_ID.to_owned();
        }
        settings
    }

    /// Put an application's unlock request in front of the user.
    fn raise_prompt(&mut self) -> Task<Message> {
        // No vault file yet: there is nothing to unlock, and "choose a
        // passphrase, twice, and here is how strong it is" is not a question
        // to ask in a dialog this size.
        if !self.vault_exists {
            return self.open_main_window();
        }

        // Read by the unlock screen: someone who reaches the full window from
        // here should still be told why they are being asked.
        self.unlock_requested_by_app = true;

        if let Some(prompt) = &self.prompt {
            // Already asking. Bring that window forward instead of stacking a
            // second dialog behind it.
            return Self::raise_window(prompt.window);
        }

        let hardware = security::enrolled(&self.vault_path);
        // Not resizable by the person: the dialog sizes itself to what it
        // shows (see `dialog`), and a resize handle on one field and three
        // buttons is a control nobody reaches for.
        let mut settings = Self::window_settings(crate::dialog::INITIAL_SIZE);
        settings.resizable = false;
        // Dismissing runs through `update`: the dialog may be the only window
        // this process has, and then closing it is the process ending.
        settings.exit_on_close_request = false;
        let (id, opened) = cosmic::iced::window::open(settings);
        self.prompt = Some(Prompt::new(id, hardware));
        Task::batch([
            self.set_window_title(fl!("app-title"), id),
            opened.map(|_| cosmic::Action::App(Message::Prompt(prompt::Message::Focus))),
        ])
    }

    /// Take the dialog down, and with it the process when the dialog was the
    /// only reason this one was started.
    ///
    /// The exit is decided here rather than when the window's `Closed` event
    /// comes back, because by then the dialog has been taken out of `self` and
    /// there is nothing left to recognise that id by — which is exactly how
    /// this was written first, and it left a `--prompt` process running with
    /// no window at all.
    fn close_prompt(&mut self) -> Task<Message> {
        let Some(prompt) = self.prompt.take() else {
            return Task::none();
        };
        let closed = cosmic::iced::window::close(prompt.window);
        if self.core.main_window_id().is_none() {
            return closed.chain(cosmic::iced::exit());
        }
        closed
    }

    /// The person turned the dialog down: take it away and refuse the request
    /// that raised it.
    fn dismiss_prompt(&mut self) -> Task<Message> {
        self.unlock_requested_by_app = false;
        let Some(prompt) = self.prompt.take() else {
            return Task::none();
        };
        let only_window = self.core.main_window_id().is_none();
        let mut task = Task::none();
        for step in dismissal(only_window) {
            task = task.chain(match step {
                Dismissal::Close => cosmic::iced::window::close(prompt.window),
                Dismissal::Refuse => Self::refuse_unlock(),
                Dismissal::Exit => cosmic::iced::exit(),
            });
        }
        task
    }

    /// Tell the daemon the unlock request was refused, so the application
    /// that asked hears "no" now rather than after the daemon's timeout.
    fn refuse_unlock() -> Task<Message> {
        cosmic::task::future(async {
            daemon::cancel_unlock().await;
            Message::Tick
        })
    }

    /// Ask for a window that already exists to come forward.
    ///
    /// Best effort, and the same effort libcosmic makes when a second instance
    /// hands its activation over: unminimise, then ask for focus. A Wayland
    /// compositor is within its rights to refuse the focus half — raising
    /// another window is the compositor's call, not ours — but a window that
    /// was minimised does come back.
    fn raise_window(id: cosmic::iced::window::Id) -> Task<Message> {
        cosmic::iced::window::minimize::<cosmic::Action<Message>>(id, false)
            .chain(cosmic::iced::window::gain_focus(id))
    }

    /// Bring the full window up: raise it when it is there, and open it when
    /// this process was started with `--prompt` and so has never had one.
    fn open_main_window(&mut self) -> Task<Message> {
        if let Some(id) = self.core.main_window_id() {
            return Self::raise_window(id);
        }

        let mut settings = Self::window_settings(WINDOW_SIZE);
        settings.min_size = Some(WINDOW_MIN_SIZE);
        // Closing the main window ends the process, which is what closing
        // locket has always meant; the framework does that part once this is
        // the window it knows about.
        settings.exit_on_close_request = true;
        let (id, opened) = cosmic::iced::window::open(settings);
        self.core.set_main_window_id(Some(id));
        Task::batch([opened.discard(), self.update_title()])
    }

    fn prompt_update(&mut self, message: prompt::Message) -> Task<Message> {
        match message {
            prompt::Message::PassphraseChanged(value) => {
                if let Some(prompt) = self.prompt.as_mut() {
                    prompt.passphrase = value;
                    prompt.error = None;
                }
            }

            prompt::Message::ToggleShow => {
                if let Some(prompt) = self.prompt.as_mut() {
                    prompt.show_passphrase = !prompt.show_passphrase;
                }
            }

            prompt::Message::UnlockWith(factor) => {
                if let Some(prompt) = self.prompt.as_mut().filter(|prompt| !prompt.busy) {
                    prompt.unlock_with = factor;
                    // What was typed was for the other factor.
                    prompt.passphrase = SecretString::default();
                    prompt.error = None;
                }
                return widget::text_input::focus(prompt::PASSPHRASE_ID.clone());
            }

            prompt::Message::Refused(why) => {
                if let Some(prompt) = self.prompt.as_mut() {
                    prompt.busy = false;
                    prompt.error = Some(why);
                }
                return widget::text_input::focus(prompt::PASSPHRASE_ID.clone());
            }

            prompt::Message::Focus => {
                return widget::text_input::focus(prompt::PASSPHRASE_ID.clone());
            }

            prompt::Message::Drag => {
                let window = self.prompt.as_ref().map(|prompt| prompt.window);
                return self.core.drag(window);
            }

            prompt::Message::Submit => {
                let Some(prompt) = self.prompt.as_mut() else {
                    return Task::none();
                };
                if prompt.busy {
                    return Task::none();
                }
                if let Some(missing) =
                    security::unlock_input_missing(prompt.unlock_with, &prompt.passphrase)
                {
                    prompt.error = Some(missing);
                    return Task::none();
                }
                prompt.busy = true;
                prompt.error = None;
                let unlock_with = prompt.unlock_with;
                let passphrase = prompt.take_passphrase();

                // When the window behind this dialog is locked, the same
                // passphrase opens it too. One entry unlocks the session
                // either way round: unlocking in the window already hands the
                // passphrase to the daemon, and this is that in reverse.
                let path = self.vault_path.clone();
                let here = self.vault.is_none() && self.core.main_window_id().is_some();

                if let Some(factor) = unlock_with {
                    // The device is asked once, here, and the key it releases
                    // opens both: the daemon talks to no TPM or token itself.
                    return cosmic::task::future(async move {
                        let asked = {
                            let path = path.clone();
                            tokio::task::spawn_blocking(move || {
                                security::slot_key(&path, factor, passphrase.expose())
                            })
                            .await
                        };
                        let key = match asked {
                            Ok(Ok(key)) => key,
                            Ok(Err(why)) => return Message::Prompt(prompt::Message::Refused(why)),
                            Err(e) => {
                                return Message::Prompt(prompt::Message::Refused(fl!(
                                    "error-unlock-task",
                                    error = e.to_string()
                                )));
                            }
                        };
                        let unlocked = daemon::unlock_with_key(factor.kind(), key.clone()).await
                            == daemon::Reply::Done;
                        let vault = if unlocked && here {
                            let opener = locket_core::slots::RawKeyOpener {
                                kind: factor.kind(),
                                key,
                            };
                            Vault::open_with(&path, &opener).ok()
                        } else {
                            None
                        };
                        Message::Prompt(prompt::Message::Answered(
                            unlocked,
                            Arc::new(Mutex::new(vault)),
                        ))
                    });
                }

                return cosmic::task::future(async move {
                    let for_daemon = passphrase.clone();
                    let unlocked = daemon::unlock(for_daemon).await == daemon::Reply::Done;
                    // Argon2id, again and off the UI thread: the daemon ran
                    // its own pass on its own copy of the file.
                    let vault = if unlocked && here {
                        tokio::task::spawn_blocking(move || Vault::open(&path, passphrase.expose()))
                            .await
                            .ok()
                            .and_then(Result::ok)
                    } else {
                        None
                    };
                    Message::Prompt(prompt::Message::Answered(
                        unlocked,
                        Arc::new(Mutex::new(vault)),
                    ))
                });
            }

            prompt::Message::Answered(unlocked, slot) => {
                if !unlocked {
                    if let Some(prompt) = self.prompt.as_mut() {
                        prompt.busy = false;
                        prompt.error = Some(match prompt.unlock_with {
                            None => fl!("prompt-refused"),
                            // The device released the key; it is the daemon
                            // that did not take it.
                            Some(_) => fl!("prompt-refused-daemon"),
                        });
                    }
                    return widget::text_input::focus(prompt::PASSPHRASE_ID.clone());
                }

                // The daemon holds the key now, so the application's request
                // resolves on the daemon's own poll; there is nothing left for
                // the dialog to ask.
                self.unlock_requested_by_app = false;
                let mut tasks = vec![self.close_prompt()];
                if let Some(vault) = slot.lock().ok().and_then(|mut guard| guard.take()) {
                    self.vault = Some(vault);
                    self.screen = Screen::Browsing;
                    self.error = None;
                    tasks.push(self.update_title());
                    tasks.push(self.settle_opened());
                }
                return Task::batch(tasks);
            }

            prompt::Message::Dismiss => return self.dismiss_prompt(),

            prompt::Message::OpenWindow => {
                // The dialog stays: it is the thing that can answer the
                // request, and the window may well be locked itself.
                return self.open_main_window();
            }

            // The window went away without us closing it — the compositor
            // tore it down, or the session did. Anything we closed ourselves
            // has already been forgotten by `close_prompt`.
            prompt::Message::Closed => {
                self.prompt = None;
                self.unlock_requested_by_app = false;
                if self.core.main_window_id().is_none() {
                    return Self::refuse_unlock().chain(cosmic::iced::exit());
                }
                return Self::refuse_unlock();
            }
        }

        Task::none()
    }

    // -- views --------------------------------------------------------------

    fn unlock_view(&self) -> Element<'_, Message> {
        let spacing = cosmic::theme::spacing();
        let creating = !self.vault_exists;

        let heading = if creating {
            fl!("unlock-create-title")
        } else {
            fl!("unlock-title")
        };
        // Only an existing vault has factors to choose between.
        let unlock_with = self.unlock_with.filter(|_| !creating);
        let blurb = if creating {
            fl!("unlock-create-blurb")
        } else {
            match unlock_with {
                Some(security::Factor::TpmPin) => fl!("unlock-tpm-blurb"),
                Some(security::Factor::SecurityKey) => fl!("unlock-security-key-blurb"),
                None if self.unlock_requested_by_app => fl!("unlock-app-blurb"),
                None => fl!("unlock-blurb"),
            }
        };

        let mut form = widget::column::with_capacity(6)
            .spacing(spacing.space_s)
            .max_width(420.0)
            .align_x(Alignment::Center)
            .push(widget::icon::from_name("dialog-password-symbolic").size(64))
            .push(widget::text::title2(heading))
            .push(widget::text::body(blurb).center())
            .push(
                // The placeholder clears the moment the field takes focus
                // rather than waiting for the first keystroke. On a masked
                // field you cannot tell typed text from a placeholder by
                // looking, so a word still sitting there after you have
                // clicked in reads as content the field will not let go of.
                widget::text_input::secure_input(
                    if self.passphrase_focused {
                        String::new()
                    } else {
                        security::unlock_placeholder(unlock_with)
                    },
                    self.passphrase.expose(),
                    Some(Message::ToggleShowPassphrase),
                    !self.show_passphrase,
                )
                .id(PASSPHRASE_ID.clone())
                .on_focus(Message::PassphraseFocus(true))
                .on_unfocus(Message::PassphraseFocus(false))
                .on_input(|v| Message::PassphraseChanged(v.into()))
                .on_submit(|_| Message::UnlockSubmit),
            );

        if creating {
            form = form.push(
                widget::text_input::secure_input(
                    if self.confirm_focused {
                        String::new()
                    } else {
                        fl!("unlock-confirm")
                    },
                    self.confirm.expose(),
                    Some(Message::ToggleShowPassphrase),
                    !self.show_passphrase,
                )
                .on_focus(Message::ConfirmFocus(true))
                .on_unfocus(Message::ConfirmFocus(false))
                .on_input(|v| Message::ConfirmChanged(v.into()))
                .on_submit(|_| Message::UnlockSubmit),
            );
        }

        // Creating is the one moment this passphrase can still be changed
        // for free, so it is the one moment worth estimating it out loud.
        // Scored against the application's own name, because "locket" is the
        // first thing an attacker would try.
        if creating && !self.passphrase.is_empty() {
            use locket_core::health::Strength;
            let strength =
                locket_core::health::strength(self.passphrase.expose(), &["locket", "vault"]);
            let named = match strength {
                Strength::VeryWeak => fl!("strength-label-very-weak"),
                Strength::Weak => fl!("strength-label-weak"),
                Strength::Fair => fl!("strength-label-fair"),
                Strength::Good => fl!("strength-label-good"),
                Strength::Strong => fl!("strength-label-strong"),
            };
            let caption = widget::text::caption(fl!("strength-meter", strength = named));
            form = form
                .push(widget::determinate_linear(strength.fraction()).width(Length::Fill))
                .push(if strength.is_flagged() {
                    caption.class(cosmic::theme::Text::Color(
                        cosmic::theme::active().cosmic().destructive_color().into(),
                    ))
                } else {
                    caption
                });
            if strength.is_flagged() {
                form = form.push(
                    widget::text::caption(fl!("unlock-weak-warning"))
                        .wrapping(Wrapping::WordOrGlyph)
                        .center(),
                );
            }
        }

        if let Some(error) = &self.error {
            form = form.push(
                widget::text::body(error.clone()).class(cosmic::theme::Text::Color(
                    cosmic::theme::active().cosmic().destructive_color().into(),
                )),
            );
        }

        let busy = self.screen == Screen::Unlocking;
        let action = widget::button::suggested(if creating {
            fl!("unlock-create-button")
        } else if busy && unlock_with == Some(security::Factor::SecurityKey) {
            // The one wait here that is for the person, not the machine.
            fl!("unlock-touch-key")
        } else if busy {
            fl!("unlock-working")
        } else {
            fl!("unlock-button")
        });
        form = form.push(if busy {
            action.into()
        } else {
            Element::from(action.on_press(Message::UnlockSubmit))
        });

        // The vault's other factors, when it has any: a PIN its TPM checks, a
        // security key.
        if !creating
            && !busy
            && let Some(switches) =
                security::unlock_switches(&self.hardware, unlock_with, Message::UnlockWith)
        {
            form = form.push(switches);
        }

        // The menu bar is hidden while locked, so without this there is no
        // way to reach a vault that lives somewhere else — the screen would
        // ask forever for the passphrase of a file the person does not have.
        form = form.push(
            widget::button::text(fl!("unlock-open-other")).on_press(Message::OpenVaultDialog),
        );

        widget::container(form)
            .width(Length::Fill)
            .height(Length::Fill)
            .align_x(Alignment::Center)
            .align_y(Alignment::Center)
            .into()
    }

    fn browse_view(&self) -> Element<'_, Message> {
        let spacing = cosmic::theme::spacing();
        let items = self.visible_items();

        let category = self.category();
        // Say what is being searched. "Search secrets" on a filtered category
        // implies it searches everything, which it does not.
        let search = search_field(
            fl!("search-placeholder", category = category.label()),
            &self.search,
            Message::SearchChanged(String::new()),
        )
        .id(SEARCH_ID.clone())
        .on_input(Message::SearchChanged);

        let list: Element<'_, Message> = if items.is_empty() {
            // An empty state should say which emptiness this is, and offer the
            // action that resolves it. "Nothing here yet" next to a full vault
            // — because a category filter is on — is actively misleading.
            let searching = !self.search.is_empty();
            let total = self
                .vault
                .as_ref()
                .map(|v| v.data().item_count())
                .unwrap_or(0);

            let (icon, headline, detail) = if searching {
                (
                    "system-search-symbolic",
                    fl!("empty-no-match", query = self.search.clone()),
                    match category {
                        Category::All => fl!("empty-no-match-all"),
                        other => fl!("empty-no-match-category", category = other.label()),
                    },
                )
            } else if total == 0 {
                (
                    "dialog-password-symbolic",
                    fl!("empty-vault"),
                    fl!("empty-vault-detail"),
                )
            } else {
                (
                    category.icon_name(),
                    fl!("empty-category", category = category.label().to_lowercase()),
                    fl!("empty-category-detail", count = total),
                )
            };

            let mut empty = widget::column::with_capacity(4)
                .spacing(spacing.space_xs)
                .align_x(Alignment::Center)
                .push(widget::icon::from_name(icon).size(48))
                .push(widget::text::title4(headline))
                .push(widget::text::body(detail).center());

            if searching {
                empty = empty.push(
                    widget::button::standard(fl!("clear-search"))
                        .on_press(Message::SearchChanged(String::new())),
                );
            } else if category != Category::Security {
                empty = empty
                    .push(widget::button::suggested(fl!("new-item")).on_press(Message::NewItem));
            }

            widget::container(empty)
                .width(Length::Fill)
                .height(Length::Fill)
                .align_x(Alignment::Center)
                .align_y(Alignment::Center)
                .into()
        } else {
            let mut column = widget::list_column();
            for item in items {
                let selected = self.selected == Some(item.id);
                // Compact drops the subtitle rather than shrinking the type:
                // the second line is what costs the height, and smaller text
                // would cost legibility for the same gain.
                let compact = self.settings.compact_list;
                let text: Element<'_, Message> = if compact {
                    widget::row::with_capacity(2)
                        .spacing(spacing.space_xs)
                        .align_y(Alignment::Center)
                        .push(widget::text::body(item.label.clone()))
                        .push(widget::text::caption(item.subtitle().to_owned()))
                        .width(Length::Fill)
                        .into()
                } else {
                    widget::column::with_capacity(2)
                        .push(widget::text::body(item.label.clone()))
                        .push(widget::text::caption(item.subtitle().to_owned()))
                        .width(Length::Fill)
                        .into()
                };

                let row = widget::row::with_capacity(3)
                    .spacing(if compact {
                        spacing.space_xs
                    } else {
                        spacing.space_s
                    })
                    .align_y(Alignment::Center)
                    .push(
                        widget::icon::from_name(item.kind.icon_name()).size(if compact {
                            16
                        } else {
                            24
                        }),
                    )
                    .push(text)
                    .push_maybe({
                        // Expired or expiring within 30 days: a credential
                        // about to stop working deserves a mark in the list,
                        // not only in the detail pane.
                        let now = locket_core::model::now();
                        (item.is_expired(now) || item.expires_within(now, 30 * 86_400)).then(|| {
                            widget::icon::from_name("appointment-missed-symbolic").size(16)
                        })
                    })
                    .push_maybe(
                        item.favorite
                            .then(|| widget::icon::from_name("starred-symbolic").size(16)),
                    );

                column = column.add(
                    widget::button::custom(row)
                        .width(Length::Fill)
                        .class(if selected {
                            cosmic::theme::Button::Suggested
                        } else {
                            cosmic::theme::Button::Text
                        })
                        .on_press(Message::Select(item.id)),
                );
            }
            widget::scrollable(column).height(Length::Fill).into()
        };

        widget::column::with_capacity(2)
            .spacing(spacing.space_s)
            .padding(spacing.space_s)
            .push(search)
            .push(list)
            .into()
    }

    /// One labelled value with reveal/copy affordances.
    ///
    /// Takes owned strings: callers pass computed values (a live TOTP code, a
    /// formatted label) that do not outlive the call.
    fn field_row(
        &self,
        name: String,
        display_name: String,
        value: &str,
        kind: FieldKind,
    ) -> Element<'static, Message> {
        let spacing = cosmic::theme::spacing();
        let revealed = self.revealed.contains(&name);
        let sensitive = kind.is_sensitive();

        let shown = if sensitive && !revealed {
            "•".repeat(value.chars().count().clamp(8, 24))
        } else {
            value.to_owned()
        };

        let mut controls = widget::row::with_capacity(2).spacing(spacing.space_xxs);
        if sensitive {
            controls = controls.push(
                widget::button::standard(if revealed {
                    fl!("detail-hide")
                } else {
                    fl!("detail-reveal")
                })
                .on_press(Message::ToggleReveal(name.clone())),
            );
        }
        let what = if sensitive {
            fl!("copied-kind-secret")
        } else {
            fl!("copied-kind-value")
        };
        controls = controls.push(
            widget::button::standard(fl!("detail-copy"))
                .on_press(Message::CopyValue(what, value.into())),
        );

        widget::column::with_capacity(3)
            .spacing(spacing.space_xxs)
            .push(widget::text::caption_heading(display_name))
            .push(
                widget::row::with_capacity(2)
                    .align_y(Alignment::Center)
                    .spacing(spacing.space_s)
                    .push(if sensitive && revealed {
                        // WordOrGlyph, not Word: a token or a base64 blob has
                        // no word boundaries, and unwrapped it runs under the
                        // buttons beside it.
                        Element::from(
                            widget::text::monotext(shown)
                                .wrapping(Wrapping::WordOrGlyph)
                                .width(Length::Fill),
                        )
                    } else {
                        Element::from(
                            widget::text::body(shown)
                                .wrapping(Wrapping::WordOrGlyph)
                                .width(Length::Fill),
                        )
                    })
                    .push(controls),
            )
            .push(widget::divider::horizontal::default())
            .into()
    }

    /// The health report: weak, reused, old, expiring — and, on request,
    /// breached.
    fn health_view(&self) -> Element<'_, Message> {
        use locket_core::health::Strength;
        let spacing = cosmic::theme::spacing();
        let Some(report) = &self.health else {
            return widget::container(widget::text::body(""))
                .width(Length::Fill)
                .height(Length::Fill)
                .into();
        };

        let breach_count = |id: Uuid| -> Option<u64> {
            match &self.breaches {
                Some(Ok(found)) => found.iter().find(|(i, _)| *i == id).map(|(_, n)| *n),
                _ => None,
            }
        };

        let mut column = widget::column::with_capacity(6)
            .spacing(spacing.space_s)
            .padding(spacing.space_s);

        column = column.push(widget::text::body(fl!(
            "health-summary",
            scanned = report.scanned,
            weak = report.weak,
            reused = report.reused,
            old = report.old,
            expiring = report.expiring,
            expired = report.expired
        )));

        // Items breached but otherwise unflagged still need a row: a strong,
        // unique password sitting in a breach corpus is the finding that
        // matters most. Collect them after the report's own entries.
        let breached_only: Vec<(Uuid, u64)> = match &self.breaches {
            Some(Ok(found)) => found
                .iter()
                .filter(|(id, _)| !report.entries.iter().any(|e| e.id == *id))
                .copied()
                .collect(),
            _ => Vec::new(),
        };

        if report.is_clean() && breached_only.is_empty() {
            let clean = widget::column::with_capacity(3)
                .spacing(spacing.space_xs)
                .align_x(Alignment::Center)
                .push(widget::icon::from_name("emblem-default-symbolic").size(48))
                .push(widget::text::title4(fl!("health-clean")))
                .push(widget::text::body(fl!("health-clean-detail")).center());
            column = column.push(
                widget::container(clean)
                    .width(Length::Fill)
                    .height(Length::Fill)
                    .align_x(Alignment::Center)
                    .align_y(Alignment::Center),
            );
        } else {
            let mut list = widget::list_column();
            for e in &report.entries {
                let mut reasons: Vec<String> = Vec::new();
                match e.strength {
                    Some(Strength::VeryWeak) => reasons.push(fl!("strength-very-weak")),
                    Some(Strength::Weak) => reasons.push(fl!("strength-weak")),
                    Some(Strength::Fair) => reasons.push(fl!("strength-fair")),
                    _ => {}
                }
                if e.reused_with > 0 {
                    reasons.push(fl!("health-reason-reused", count = e.reused_with));
                }
                if e.old {
                    reasons.push(fl!("health-reason-old", days = e.age_days));
                }
                if e.expired {
                    reasons.push(fl!("health-reason-expired"));
                } else if e.expiring {
                    reasons.push(fl!("health-reason-expiring"));
                }
                if let Some(count) = breach_count(e.id) {
                    reasons.push(fl!("health-breached", count = count.to_string()));
                }
                list = list.add(self.health_row(e.id, e.kind.icon_name(), &e.label, reasons));
            }
            for (id, count) in &breached_only {
                let Some(item) = self.vault.as_ref().and_then(|v| v.item(*id)) else {
                    continue;
                };
                let finding: String = fl!("health-breached", count = count.to_string());
                list = list.add(self.health_row(
                    *id,
                    item.kind.icon_name(),
                    &item.label,
                    vec![finding],
                ));
            }
            column = column.push(widget::scrollable(list).height(Length::Fill));
        }

        // The one deliberate network affordance in the application, labelled
        // with exactly what leaves the machine.
        column = column.push(
            widget::text::caption(fl!("health-breach-blurb")).wrapping(Wrapping::WordOrGlyph),
        );
        match &self.breaches {
            Some(Ok(found)) if found.is_empty() => {
                column = column.push(widget::text::body(fl!("health-no-breaches")));
            }
            Some(Err(e)) => {
                column = column.push(
                    widget::text::body(fl!("health-breach-failed", error = e.clone())).class(
                        cosmic::theme::Text::Color(
                            cosmic::theme::active().cosmic().destructive_color().into(),
                        ),
                    ),
                );
            }
            _ => {}
        }
        let check = widget::button::standard(if self.checking_breaches {
            fl!("health-checking")
        } else {
            fl!("health-check-breaches")
        });
        column = column.push(if self.checking_breaches {
            Element::from(check)
        } else {
            check.on_press(Message::CheckBreaches).into()
        });

        column.into()
    }

    /// One report row; clicking opens the item so it can be fixed there.
    fn health_row(
        &self,
        id: Uuid,
        icon: &'static str,
        label: &str,
        reasons: Vec<String>,
    ) -> Element<'static, Message> {
        let spacing = cosmic::theme::spacing();
        let row = widget::row::with_capacity(2)
            .spacing(spacing.space_s)
            .align_y(Alignment::Center)
            .push(widget::icon::from_name(icon).size(24))
            .push(
                widget::column::with_capacity(2)
                    .push(widget::text::body(label.to_owned()))
                    .push(widget::text::caption(reasons.join(" · ")))
                    .width(Length::Fill),
            );
        widget::button::custom(row)
            .width(Length::Fill)
            .class(cosmic::theme::Button::Text)
            .on_press(Message::Select(id))
            .into()
    }

    /// The trash: what waits here, when it arrived, and the two ways out.
    fn trash_view(&self) -> Element<'_, Message> {
        let spacing = cosmic::theme::spacing();
        let Some(vault) = &self.vault else {
            return widget::container(widget::text::body(""))
                .width(Length::Fill)
                .height(Length::Fill)
                .into();
        };
        let trash = &vault.data().trash;

        if trash.is_empty() {
            let empty = widget::column::with_capacity(3)
                .spacing(spacing.space_xs)
                .align_x(Alignment::Center)
                .push(widget::icon::from_name("user-trash-symbolic").size(48))
                .push(widget::text::title4(fl!("empty-trash")))
                .push(widget::text::body(fl!("empty-trash-detail")).center());
            return widget::container(empty)
                .width(Length::Fill)
                .height(Length::Fill)
                .align_x(Alignment::Center)
                .align_y(Alignment::Center)
                .into();
        }

        let mut column = widget::list_column();
        for t in trash {
            let row = widget::row::with_capacity(4)
                .spacing(spacing.space_s)
                .align_y(Alignment::Center)
                .push(widget::icon::from_name(t.item.kind.icon_name()).size(24))
                .push(
                    widget::column::with_capacity(2)
                        .push(widget::text::body(t.item.label.clone()))
                        .push(widget::text::caption(fl!(
                            "trash-deleted-on",
                            date = locket_core::model::format_date(t.deleted)
                        )))
                        .width(Length::Fill),
                )
                .push(
                    widget::button::standard(fl!("trash-restore"))
                        .on_press(Message::RestoreTrashed(t.item.id)),
                )
                .push(
                    widget::button::destructive(fl!("trash-delete-forever"))
                        .on_press(Message::RequestPurge(PurgeTarget::One(t.item.id))),
                );
            column = column.add(row);
        }

        let selected = RETENTION
            .iter()
            .position(|r| *r == vault.data().settings.trash_retention_days);

        widget::column::with_capacity(4)
            .spacing(spacing.space_s)
            .padding(spacing.space_s)
            .push(widget::scrollable(column).height(Length::Fill))
            .push(widget::settings::section().add(widget::settings::item(
                fl!("trash-retention-label"),
                widget::dropdown(
                    RETENTION_LABELS.as_slice(),
                    selected,
                    Message::RetentionSelected,
                ),
            )))
            .push(widget::text::caption(fl!("trash-retention-detail")))
            .push(
                widget::button::destructive(fl!("trash-empty-button"))
                    .on_press(Message::RequestPurge(PurgeTarget::All)),
            )
            .into()
    }

    fn detail_view(&self) -> Option<Element<'_, Message>> {
        let item = self.selected_item()?;
        let spacing = cosmic::theme::spacing();

        let mut column = widget::column::with_capacity(12).spacing(spacing.space_s);

        column = column.push(
            widget::row::with_capacity(2)
                .spacing(spacing.space_s)
                .align_y(Alignment::Center)
                .push(widget::icon::from_name(item.kind.icon_name()).size(40))
                .push(
                    widget::column::with_capacity(2)
                        .push(widget::text::title4(item.label.clone()))
                        .push(widget::text::caption(if item.is_passkey() {
                            fl!("kind-passkey")
                        } else {
                            labels::kind(item.kind)
                        })),
                ),
        );

        column = column.push(
            widget::row::with_capacity(4)
                .spacing(spacing.space_xxs)
                .push(widget::button::standard(fl!("detail-edit")).on_press(Message::EditSelected))
                // Auto-type wants something to type: a secret, at least.
                .push_maybe((!item.secret.is_empty()).then(|| {
                    widget::button::standard(fl!("detail-autotype")).on_press(Message::AutoType)
                }))
                .push(
                    widget::button::standard(if item.favorite {
                        fl!("detail-unfavorite")
                    } else {
                        fl!("detail-favorite")
                    })
                    .on_press(Message::ToggleFavorite(item.id)),
                )
                .push(
                    widget::button::destructive(fl!("detail-delete"))
                        .on_press(Message::RequestDelete(item.id)),
                ),
        );

        // Item-level expiry, red once it has passed. Placed above the fields
        // because an expired credential changes how everything below reads.
        if let Some(expires) = item.expires {
            let now = locket_core::model::now();
            let date = locket_core::model::format_date(expires);
            let caption = if item.is_expired(now) {
                widget::text::caption(fl!("detail-expired-on", date = date)).class(
                    cosmic::theme::Text::Color(
                        cosmic::theme::active().cosmic().destructive_color().into(),
                    ),
                )
            } else {
                widget::text::caption(fl!("detail-expires-on", date = date))
            };
            column = column.push(caption);
        }

        // The primary secret, as other applications see it over the
        // Secret Service.
        if !item.secret.is_empty() {
            // A binary secret is base64 at rest; presenting that as the
            // password would be a lie twice over — it is neither text nor,
            // decoded to a lossy string, the secret. Say what it is, and let
            // reveal/copy work on the one faithful text form it has.
            let heading = if item.secret_is_binary() {
                let bytes = item.secret_bytes().len();
                fl!("detail-binary-secret", bytes = bytes)
            } else {
                fl!("detail-password")
            };
            column = column.push(self.field_row(
                "__secret".to_owned(),
                heading,
                item.secret.expose(),
                FieldKind::Secret,
            ));
            if item.secret_is_binary() {
                column = column.push(
                    widget::text::caption(fl!("detail-binary-hint"))
                        .wrapping(Wrapping::WordOrGlyph),
                );
            } else if item.secret_is_mangled() {
                // The replacement characters are stored; the original bytes
                // are gone from the vault. Point at the recovery path rather
                // than presenting damage as if it were the secret.
                column = column.push(
                    widget::text::caption(fl!("detail-mangled-hint"))
                        .wrapping(Wrapping::WordOrGlyph),
                );
            }
        }

        for field in &item.fields {
            // TOTP seeds are shown as a live code, not as the seed.
            if field.kind == FieldKind::Totp {
                let code = Totp::parse(field.value.expose())
                    .and_then(|t| t.code().map(|c| (c, t.seconds_remaining(), t.period)));
                match code {
                    Ok((code, remaining, period)) => {
                        column = column.push(self.field_row(
                            field.name.clone(),
                            fl!("detail-otp"),
                            &code,
                            FieldKind::Text,
                        ));
                        // A bar that drains, because "how long have I got" is
                        // the question you actually have while typing a code
                        // into a form, and a number alone makes you read it.
                        let fraction = if period == 0 {
                            0.0
                        } else {
                            remaining as f32 / period as f32
                        };
                        let bar = widget::determinate_linear(fraction).width(Length::Fill);

                        // Under five seconds the code will roll mid-entry, so
                        // the caption goes red: the bar alone reads as "some
                        // left" right up until it is gone.
                        let caption = widget::text::caption(if remaining == 1 {
                            fl!("detail-expires-one")
                        } else {
                            fl!("detail-expires", seconds = remaining)
                        });
                        let caption = if remaining <= 5 {
                            caption.class(cosmic::theme::Text::Color(
                                cosmic::theme::active().cosmic().destructive_color().into(),
                            ))
                        } else {
                            caption
                        };
                        column = column.push(
                            widget::column::with_capacity(2)
                                .spacing(spacing.space_xxxs)
                                .push(bar)
                                .push(caption),
                        );

                        // Enrolling the same account on a phone needs the
                        // seed, not the code — so this is a secret going on
                        // screen, and it hides again with everything else.
                        let showing = self
                            .qr
                            .as_ref()
                            .is_some_and(|(shown, _)| *shown == field.name);
                        column = column.push(
                            widget::button::standard(if showing {
                                fl!("qr-hide")
                            } else {
                                fl!("qr-show")
                            })
                            .on_press(Message::ToggleQr(field.name.clone())),
                        );
                        if let Some((_, data)) =
                            self.qr.as_ref().filter(|(shown, _)| *shown == field.name)
                        {
                            column = column.push(
                                widget::column::with_capacity(2)
                                    .spacing(spacing.space_xxs)
                                    .align_x(Alignment::Center)
                                    .width(Length::Fill)
                                    .push(widget::qr_code::QRCode::new(data).cell_size(5.0))
                                    .push(widget::text::caption(fl!("qr-caption")).center()),
                            );
                        }
                    }
                    Err(e) => {
                        column = column.push(widget::text::caption(fl!(
                            "invalid-totp",
                            error = e.to_string()
                        )));
                    }
                }
                continue;
            }

            column = column.push(self.field_row(
                field.name.clone(),
                field.name.clone(),
                field.value.expose(),
                field.kind,
            ));
        }

        if !item.attributes.is_empty() {
            let mut attrs = widget::column::with_capacity(item.attributes.len() + 1)
                .spacing(spacing.space_xxxs)
                .push(widget::text::caption_heading(fl!("detail-attributes")));
            for (k, v) in &item.attributes {
                attrs = attrs.push(widget::text::caption(format!("{k} = {v}")));
            }
            column = column.push(attrs);
        }

        // -- attachments ----------------------------------------------------
        column = column
            .push(widget::divider::horizontal::default())
            .push(widget::text::caption_heading(fl!("detail-attachments")));
        for a in &item.attachments {
            column = column.push(
                widget::row::with_capacity(4)
                    .spacing(spacing.space_xxs)
                    .align_y(Alignment::Center)
                    .push(
                        widget::column::with_capacity(2)
                            .push(widget::text::body(a.name.clone()))
                            .push(widget::text::caption(format_size(a.size())))
                            .width(Length::Fill),
                    )
                    .push(
                        widget::button::standard(fl!("attachment-save"))
                            .on_press(Message::AttachmentSave(a.id)),
                    )
                    .push(
                        widget::button::destructive(fl!("attachment-remove"))
                            .on_press(Message::AttachmentRemove(a.id)),
                    ),
            );
        }
        column = column
            .push(widget::button::standard(fl!("attachment-add")).on_press(Message::AttachmentAdd));
        if !item.attachments.is_empty() {
            column = column.push(
                widget::text::caption(fl!("attachment-note")).wrapping(Wrapping::WordOrGlyph),
            );
        }

        // -- history --------------------------------------------------------
        if !item.history.is_empty() {
            column = column
                .push(widget::divider::horizontal::default())
                .push(widget::text::caption_heading(fl!("detail-history")))
                .push(
                    widget::text::caption(fl!("detail-history-note"))
                        .wrapping(Wrapping::WordOrGlyph),
                );
            // Newest first: the revision someone wants is almost always the
            // one their last edit replaced.
            for (index, revision) in item.history.iter().enumerate().rev() {
                column = column.push(
                    widget::row::with_capacity(2)
                        .spacing(spacing.space_xxs)
                        .align_y(Alignment::Center)
                        .push(
                            widget::text::body(fl!(
                                "history-entry",
                                date = locket_core::model::format_date(revision.saved),
                                subtitle = revision.item.subtitle().to_owned()
                            ))
                            .width(Length::Fill),
                        )
                        .push(
                            widget::button::standard(fl!("detail-history-restore"))
                                .on_press(Message::RestoreRevision(index)),
                        ),
                );
            }
            column = column.push(
                widget::button::destructive(fl!("detail-history-forget"))
                    .on_press(Message::RequestForgetHistory),
            );
        }

        Some(column.into())
    }
}

impl cosmic::Application for App {
    type Executor = cosmic::executor::Default;
    type Flags = Flags;
    type Message = Message;

    const APP_ID: &'static str = "com.magnetaros.Locket";

    fn core(&self) -> &Core {
        &self.core
    }

    fn core_mut(&mut self) -> &mut Core {
        &mut self.core
    }

    fn init(core: Core, flags: Self::Flags) -> (Self, Task<Self::Message>) {
        let mut nav = nav_bar::Model::default();
        for category in [
            Category::All,
            Category::Favorites,
            Category::Kind(ItemKind::Login),
            Category::Passkeys,
            Category::Kind(ItemKind::Note),
            Category::Kind(ItemKind::SshKey),
            Category::Kind(ItemKind::ApiToken),
            Category::Kind(ItemKind::OAuth),
            Category::Kind(ItemKind::Card),
            Category::Kind(ItemKind::WifiNetwork),
            Category::Kind(ItemKind::Application),
            Category::Health,
            Category::Trash,
            Category::Security,
            Category::Settings,
        ] {
            nav.insert()
                .text(category.label())
                .icon(widget::icon::from_name(category.icon_name()).icon())
                .data(category);
        }
        nav.activate_position(0);

        let config = config::config();
        let settings = config.as_ref().map(Settings::load).unwrap_or_default();
        let vault_exists = flags.vault_path.is_file();
        let hardware = security::enrolled(&flags.vault_path);
        let prompting = flags.is_prompt();

        let mut app = App {
            core,
            nav,
            key_binds: key_binds(),
            vault_path: flags.vault_path,
            vault_exists,
            vault: None,
            screen: Screen::Locked,
            passphrase: SecretString::default(),
            confirm: SecretString::default(),
            show_passphrase: false,
            passphrase_focused: false,
            confirm_focused: false,
            error: None,
            search: String::new(),
            selected: None,
            revealed: HashSet::new(),
            settings,
            config,
            toasts: widget::Toasts::new(Message::CloseToast),
            editor: None,
            import: None,
            last_activity: std::time::Instant::now(),
            status: None,
            pending_delete: None,
            pending_purge: None,
            pending_forget: None,
            sync_conflict: None,
            conflict_dismissed: HashSet::new(),
            export: ExportFlow::default(),
            health: None,
            breaches: None,
            checking_breaches: false,
            breach_check: None,
            autotype: None,
            security: Security::default(),
            unlock_requested_by_app: false,
            hardware,
            unlock_with: None,
            clipboard_copy: None,
            clipboard_due: false,
            clipboard_generation: 0,
            prompt: None,
            qr: None,
            about: about(),
            nav_hidden: false,
        };
        app.sync_nav();

        // Focus the passphrase field, but not before the window exists.
        //
        // A widget operation is applied against the *current* widget tree, and
        // at `init` there is none — returning `text_input::focus(..)` here, or
        // even bouncing it through one message, lands too early and is
        // silently dropped. Both were tried; neither produced a focus ring.
        // Waiting a beat lets the first frame render, after which the
        // operation finds the field.
        //
        // A timer alone is a race, though, and losing it is not cosmetic: an
        // unfocused field draws no caret at all, so the window looks like it
        // is ignoring the keyboard. `subscription` therefore also re-focuses
        // on every `window::Event::Focused`, which is the deterministic
        // signal — this timer only covers the case where the window was
        // already focused before the subscription attached.
        // Started by the daemon to answer an application: the dialog is the
        // whole interface, and there is no window behind it to focus into.
        if prompting {
            let task = app.raise_prompt();
            return (app, task);
        }

        (
            app,
            cosmic::task::future(async {
                tokio::time::sleep(std::time::Duration::from_millis(250)).await;
                Message::FocusPassphrase
            }),
        )
    }

    fn nav_model(&self) -> Option<&nav_bar::Model> {
        // Hidden while locked: the sidebar is meaningless then, and it leaks a
        // little about which categories hold data.
        //
        // Hidden while editing too, because the editor owns the content area.
        // Leaving it visible gave you controls that silently did nothing when
        // clicked, which is worse than not offering them: the window now
        // commits to the form until you save or cancel.
        (self.screen == Screen::Browsing && self.editor.is_none() && self.import.is_none())
            .then_some(&self.nav)
    }

    fn on_window_resize(&mut self, _id: cosmic::iced::window::Id, _width: f32, _height: f32) {
        self.sync_nav();
    }

    fn on_nav_select(&mut self, id: nav_bar::Id) -> Task<Self::Message> {
        self.nav.activate(id);
        self.selected = None;
        self.conceal();
        self.core.set_show_context(false);

        // Read the integration state each time the screen is opened rather
        // than caching it for the session: the whole point is to notice when
        // something else has taken the bus name or the portal away.
        if self.category() == Category::Settings {
            self.status = None;
            return Task::batch([self.update_title(), Self::refresh_status()]);
        }
        // Recomputed on entry so the report reflects the vault as it is now;
        // stale breach results from a previous visit are dropped with it.
        if self.category() == Category::Health {
            return Task::batch([self.update_title(), self.refresh_health()]);
        }
        self.update_title()
    }

    fn update(&mut self, message: Self::Message) -> Task<Self::Message> {
        // Without this the idle timer would fire mid-session, because `Tick`
        // and `IdleCheck` arrive every second regardless.
        if message.is_user_activity() {
            self.last_activity = std::time::Instant::now();
        }

        match message {
            Message::PassphraseChanged(v) => {
                self.passphrase = v;
                self.error = None;
            }
            Message::ConfirmChanged(v) => {
                self.confirm = v;
                self.error = None;
            }
            Message::ToggleShowPassphrase => self.show_passphrase = !self.show_passphrase,

            Message::UnlockWith(factor) => {
                if self.screen != Screen::Locked {
                    return Task::none();
                }
                self.unlock_with = factor;
                // What was typed was for the other factor.
                self.passphrase = SecretString::default();
                self.error = None;
                self.passphrase_focused = true;
                return widget::text_input::focus(PASSPHRASE_ID.clone());
            }

            Message::UnlockSubmit => {
                if self.screen == Screen::Unlocking {
                    return Task::none();
                }
                let creating = !self.vault_exists;
                let unlock_with = self.unlock_with.filter(|_| !creating);
                if let Some(missing) = security::unlock_input_missing(unlock_with, &self.passphrase)
                {
                    self.error = Some(missing);
                    return Task::none();
                }
                if let Some(factor) = unlock_with {
                    let path = self.vault_path.clone();
                    let pin = std::mem::take(&mut self.passphrase);
                    self.screen = Screen::Unlocking;
                    self.error = None;

                    // The TPM takes the better part of a second and a
                    // security key waits for a touch: neither on the UI
                    // thread. The key the device releases opens this window's
                    // copy and is then handed to the daemon, so one PIN or
                    // one touch unlocks both.
                    return cosmic::task::future(async move {
                        let outcome = tokio::task::spawn_blocking(move || {
                            security::open(&path, factor, pin.expose())
                        })
                        .await;
                        match outcome {
                            Ok(Ok((vault, key))) => {
                                let forwarded = daemon::unlock_with_key(factor.kind(), key).await;
                                Message::VaultOpened(
                                    Arc::new(Mutex::new(Some(vault))),
                                    None,
                                    forwarded,
                                )
                            }
                            Ok(Err(e)) => Message::VaultOpened(
                                Arc::new(Mutex::new(None)),
                                Some(e),
                                daemon::Reply::NoDaemon,
                            ),
                            Err(e) => Message::VaultOpened(
                                Arc::new(Mutex::new(None)),
                                Some(fl!("error-unlock-task", error = e.to_string())),
                                daemon::Reply::NoDaemon,
                            ),
                        }
                    });
                }
                if creating && self.passphrase != self.confirm {
                    self.error = Some(fl!("error-passphrases-differ"));
                    return Task::none();
                }

                let path = self.vault_path.clone();
                let passphrase = std::mem::take(&mut self.passphrase);
                // Kept only long enough to forward to the daemon, so one entry
                // unlocks the GUI and every libsecret client together.
                let for_daemon = passphrase.clone();
                self.confirm = SecretString::default();
                self.screen = Screen::Unlocking;
                self.error = None;

                // Argon2id is intentionally slow; running it on the UI thread
                // would freeze the window for the duration.
                return cosmic::task::future(async move {
                    let outcome = tokio::task::spawn_blocking(move || {
                        if creating {
                            Vault::create(&path, passphrase.expose(), KdfParams::default())
                        } else {
                            Vault::open(&path, passphrase.expose())
                        }
                    })
                    .await;

                    match outcome {
                        Ok(Ok(vault)) => {
                            let forwarded = daemon::unlock(for_daemon).await;
                            Message::VaultOpened(Arc::new(Mutex::new(Some(vault))), None, forwarded)
                        }
                        Ok(Err(e)) => Message::VaultOpened(
                            Arc::new(Mutex::new(None)),
                            Some(e.to_string()),
                            daemon::Reply::NoDaemon,
                        ),
                        Err(e) => Message::VaultOpened(
                            Arc::new(Mutex::new(None)),
                            Some(fl!("error-unlock-task", error = e.to_string())),
                            daemon::Reply::NoDaemon,
                        ),
                    }
                });
            }

            Message::VaultOpened(slot, error, forwarded) => {
                let vault = slot.lock().ok().and_then(|mut g| g.take());
                match vault {
                    Some(v) => {
                        // Look for a synchroniser's fork while the directory
                        // listing is cheap and the person is right here to
                        // decide about it.
                        let conflict = v
                            .sync_conflict_siblings()
                            .into_iter()
                            .find(|p| !self.conflict_dismissed.contains(p));
                        self.vault = Some(v);
                        self.vault_exists = true;
                        self.screen = Screen::Browsing;
                        self.error = None;
                        // The daemon took the same passphrase on the way here,
                        // so an application's dialog has nothing left to ask.
                        let closed = self.close_prompt();
                        let title = self.update_title();
                        if conflict.is_some() {
                            self.sync_conflict = conflict;
                        }
                        let told = match daemon_notice(DaemonAsked::Unlock, forwarded) {
                            Some(notice) => self.toast(notice),
                            None => Task::none(),
                        };
                        return Task::batch([closed, title, self.settle_opened(), told]);
                    }
                    None => {
                        self.screen = Screen::Locked;
                        self.error = error.or_else(|| Some(fl!("error-open-failed")));
                        self.passphrase_focused = true;
                        return widget::text_input::focus(PASSPHRASE_ID.clone());
                    }
                }
            }

            Message::Lock => {
                // Dropping the vault drops the data-encryption key with it.
                let locked = self.lock_window();
                return Task::batch([
                    locked,
                    cosmic::task::future(async { Message::DaemonLocked(daemon::lock().await) }),
                ]);
            }

            Message::SearchChanged(v) => {
                self.search = v;
                self.selected = None;
                self.core.set_show_context(false);
            }

            Message::Select(id) => {
                self.selected = Some(id);
                self.conceal();
                self.core.set_show_context(true);
            }

            Message::ToggleReveal(name) => {
                if !self.revealed.remove(&name) {
                    self.revealed.insert(name);
                }
            }

            Message::ToggleQr(name) => {
                if self.qr.as_ref().is_some_and(|(shown, _)| *shown == name) {
                    self.qr = None;
                    return Task::none();
                }
                // Built from the parsed seed rather than passed through
                // verbatim: a bare base32 secret is not a URI, and a phone
                // given one would fall back to SHA-1 and 30 seconds whatever
                // this account actually uses.
                let uri = {
                    let Some(item) = self.selected_item() else {
                        return Task::none();
                    };
                    let Some(field) = item.fields.iter().find(|f| f.name == name) else {
                        return Task::none();
                    };
                    match Totp::parse(field.value.expose()) {
                        Ok(mut totp) => {
                            // An unlabelled seed would arrive on the phone as
                            // an anonymous entry; the item's own name is the
                            // only thing here that says which account it is.
                            if totp.issuer.is_none() && totp.account.is_none() {
                                totp.account = Some(item.label.clone());
                            }
                            totp.to_uri()
                        }
                        Err(e) => {
                            return self.toast(fl!("invalid-totp", error = e.to_string()));
                        }
                    }
                };
                match widget::qr_code::Data::new(uri) {
                    Ok(data) => self.qr = Some((name, data)),
                    Err(e) => {
                        return self.toast(fl!("toast-qr-failed", error = e.to_string()));
                    }
                }
            }

            Message::CopyValue(what, value) => {
                let clear_after = self.settings.clipboard_clear_seconds;
                // Kept so the timer can tell "our secret is still there" from
                // "the user has copied something else since" — and only when
                // there is a timer, or it would outlive every lock.
                self.clipboard_copy = (clear_after > 0).then(|| value.clone());
                self.clipboard_due = false;
                self.clipboard_generation += 1;
                let generation = self.clipboard_generation;
                // The clipboard takes a plain `String`, and from there the
                // compositor and whatever reads it hold their own copies:
                // the clear timer is the only defence past this point.
                let copy = cosmic::iced::clipboard::write::<cosmic::Action<Message>>(
                    value.expose().to_owned(),
                );
                let notice = self.toast(if clear_after > 0 {
                    fl!("toast-copied-clearing", what = what, seconds = clear_after)
                } else {
                    fl!("toast-copied", what = what)
                });

                if clear_after == 0 {
                    return Task::batch([copy, notice]);
                }
                let clear = cosmic::task::future(async move {
                    tokio::time::sleep(std::time::Duration::from_secs(clear_after)).await;
                    Message::ClearClipboard(generation)
                });
                return Task::batch([copy, notice, clear]);
            }

            Message::ClearClipboard(generation) => {
                if !timer_is_current(generation, self.clipboard_generation) {
                    return Task::none();
                }
                // Look before wiping: between the copy and this timer the user
                // may well have copied something of their own, and clearing
                // the clipboard out from under them is its own small disaster.
                return cosmic::iced::clipboard::read().map(|current| {
                    cosmic::Action::App(Message::ClipboardChecked(current.map(Into::into)))
                });
            }

            Message::ClipboardChecked(current) => {
                let focused = self.core.focused_window().is_some();
                match clear_decision(
                    current.as_ref().map(SecretString::expose),
                    self.clipboard_copy.as_ref().map(SecretString::expose),
                    focused,
                ) {
                    ClearDecision::Clear => {
                        self.clipboard_copy = None;
                        // Overwrite rather than clear: some clipboard managers
                        // treat an empty payload as "no change" and keep
                        // serving the old value.
                        return cosmic::iced::clipboard::write::<cosmic::Action<Message>>(
                            String::new(),
                        );
                    }
                    ClearDecision::Leave => {
                        self.clipboard_copy = None;
                        tracing::debug!("clipboard holds something else now; leaving it alone");
                    }
                    ClearDecision::RetryWhenFocused => {
                        tracing::debug!(
                            "cannot read the clipboard from the background; clearing it on return"
                        );
                        self.clipboard_due = true;
                    }
                }
            }

            Message::ToggleFavorite(id) => {
                self.reload_if_changed();
                if let Some(vault) = self.vault.as_mut() {
                    if let Some(item) = vault.item_mut(id) {
                        item.favorite = !item.favorite;
                        item.touch();
                    }
                    match self.save_vault() {
                        Ok(task) => return task,
                        Err(e) => return self.toast(e),
                    }
                }
            }

            Message::CloseContext => {
                self.core.set_show_context(false);
                self.selected = None;
                self.conceal();
            }

            Message::Tick => {}

            Message::SettingsChanged(settings) => {
                if settings == self.settings {
                    return Task::none();
                }
                let auto_lock_changed =
                    settings.auto_lock_seconds != self.settings.auto_lock_seconds;
                self.settings = settings;
                // Anything already on screen was rendered against the old
                // values; re-conceal rather than leave a secret revealed under
                // a setting that now says not to.
                if self.settings.conceal_on_blur {
                    self.conceal();
                }
                if auto_lock_changed {
                    return self.push_auto_lock();
                }
            }

            Message::ReloadVaultFile => {
                // The poll only runs while browsing, so a locked screen here
                // means the reload just locked the window.
                if self.reload_if_changed() || self.screen == Screen::Locked {
                    return self.update_title();
                }
            }

            Message::CloseToast(id) => self.toasts.remove(id),

            Message::NewItem => {
                let kind = match self.category() {
                    Category::Kind(k) => k,
                    _ => ItemKind::Login,
                };
                self.editor = Some(Editor::new(kind));
                self.core.set_show_context(false);
                return self.update_title();
            }

            Message::EditSelected => {
                if let Some(item) = self.selected_item() {
                    self.editor = Some(Editor::from_item(item));
                    self.core.set_show_context(false);
                    return self.update_title();
                }
            }

            Message::Editor(msg) => {
                let Some(editor) = self.editor.as_mut() else {
                    return Task::none();
                };
                match editor.update(msg) {
                    Outcome::Continue => {}
                    Outcome::Cancel => {
                        self.editor = None;
                        return self.update_title();
                    }
                    Outcome::Save { id, item } => {
                        let item = *item;
                        let label = item.label.clone();
                        let new_id = item.id;
                        let Some(vault) = self.vault.as_mut() else {
                            return Task::none();
                        };
                        // The item went away while the form was open — deleted
                        // by another process, or this is a different vault
                        // now. Say so and keep the form, so what was typed is
                        // still there to copy.
                        let base = self.editor.as_ref().and_then(|e| e.base_modified);
                        if let Err(refused) = apply_edit(vault, id, item, base) {
                            if let Some(editor) = self.editor.as_mut() {
                                editor.error = Some(match refused {
                                    EditRefused::Gone => fl!("editor-item-gone"),
                                    EditRefused::ChangedElsewhere(when) => {
                                        editor.base_modified = Some(when);
                                        fl!("editor-changed-elsewhere")
                                    }
                                });
                            }
                            return Task::none();
                        }
                        let saved = match self.save_vault() {
                            Ok(task) => task,
                            Err(e) => return self.toast(e),
                        };
                        self.editor = None;
                        self.selected = Some(new_id);
                        let title = self.update_title();
                        return Task::batch([
                            title,
                            saved,
                            self.toast(fl!("toast-saved", label = label)),
                        ]);
                    }
                }
            }

            Message::Daemon(event) => match event {
                DaemonEvent::Connected { locked } => {
                    let mut tasks = Vec::with_capacity(2);
                    if !locked {
                        // Something else answered while we were asking — or
                        // the request was already stale when we started.
                        self.unlock_requested_by_app = false;
                        tasks.push(self.close_prompt());
                    }
                    // A daemon that just appeared is running on its own
                    // default; hand it the setting the user actually chose.
                    tasks.push(self.push_auto_lock());
                    return Task::batch(tasks);
                }
                DaemonEvent::UnlockRequested => {
                    // A dialog the size of the question, rather than the whole
                    // window: the request came from another application, and
                    // answering it is no reason to take over the one this
                    // window was showing — or to lock it out from under
                    // somebody mid-edit, which is what asking here used to
                    // mean.
                    return self.raise_prompt();
                }
                DaemonEvent::Locked { reason } => {
                    if follows_daemon_lock(&reason) && self.screen == Screen::Browsing {
                        // This window only: the daemon is already locked, and
                        // telling it again would be telling it about itself.
                        return self.lock_window();
                    }
                }
                // Nothing to do: the next call simply finds no daemon and the
                // frontend falls back to the vault file, which is a supported
                // way to run.
                DaemonEvent::Unavailable => {}
            },

            Message::DaemonLocked(reply) => {
                if let Some(notice) = daemon_notice(DaemonAsked::Lock, reply) {
                    return self.toast(notice);
                }
            }

            Message::Prompt(message) => return self.prompt_update(message),

            Message::FocusSearch => {
                return widget::text_input::focus(SEARCH_ID.clone());
            }

            Message::Key(modifiers, physical, key) => {
                for (bind, action) in &self.key_binds {
                    if bind.matches(modifiers, &key, Some(&physical)) {
                        return self.update(menu::action::MenuAction::message(action));
                    }
                }
            }

            Message::OpenAbout => {
                // About lives at the foot of Settings rather than in a drawer
                // of its own; take the user there.
                let settings = self
                    .nav
                    .iter()
                    .find(|id| self.nav.data::<Category>(*id) == Some(&Category::Settings));
                if let Some(id) = settings {
                    return self.on_nav_select(id);
                }
            }

            Message::Preferences(msg) => {
                let mut changed = true;
                match msg {
                    preferences::Message::AutoLockSelected(i) => {
                        match preferences::AUTO_LOCK.get(i) {
                            Some(v) => self.settings.auto_lock_seconds = *v,
                            None => changed = false,
                        }
                    }
                    preferences::Message::ClipboardSelected(i) => {
                        match preferences::CLIPBOARD.get(i) {
                            Some(v) => self.settings.clipboard_clear_seconds = *v,
                            None => changed = false,
                        }
                    }
                    preferences::Message::ConcealToggled(v) => self.settings.conceal_on_blur = v,
                    preferences::Message::CompactListToggled(v) => {
                        self.settings.compact_list = v;
                    }
                    preferences::Message::Loaded(status) => {
                        self.status = Some(status);
                        changed = false;
                    }
                    preferences::Message::Refresh => {
                        self.status = None;
                        return Task::batch([Self::refresh_status()]);
                    }
                    preferences::Message::OpenUrl(url) => return open_url(url),
                }
                if changed {
                    if let Some(config) = self.config.as_ref() {
                        // Written straight through: a preferences screen with a
                        // Save button is a preferences screen you forget to save.
                        self.settings.store(config);
                    }
                    // The daemon holds the key, so the setting has to reach it
                    // too — not only the window it was changed in.
                    return self.push_auto_lock();
                }
            }

            Message::IdleCheck => {
                let limit = self.settings.auto_lock_seconds;
                // Zero disables it; a locked vault has nothing left to lock.
                if limit > 0
                    && self.screen == Screen::Browsing
                    && self.last_activity.elapsed().as_secs() >= limit
                {
                    // This window only. The daemon keeps its own idle clock
                    // with the same limit, and on that one a libsecret lookup
                    // or an ssh signature counts as use — locking it because
                    // nobody touched this window would lock people out
                    // mid-`ssh`.
                    return self.lock_window();
                }
            }

            Message::WindowUnfocused => {
                if self.settings.conceal_on_blur {
                    // Only the on-screen reveal is undone; nothing is locked,
                    // because alt-tabbing away is not a request to re-type a
                    // passphrase.
                    self.conceal();
                }
            }

            Message::OpenImport => {
                self.import = Some(import::Import::default());
                self.selected = None;
                self.core.set_show_context(false);
                return self.update_title();
            }

            Message::Import(msg) => return self.update_import(msg),

            Message::ImportFinished(slot, outcome) => {
                // The vault always comes home, whether or not the import
                // worked; losing it here would strand an unlocked session.
                if let Some(vault) = slot.lock().ok().and_then(|mut g| g.take()) {
                    self.vault = readmit(self.screen, Some(vault));
                } else {
                    // Only reachable if the worker died mid-import. The file
                    // on disk is untouched, so re-unlocking recovers.
                    self.lock_state();
                    self.error = Some(fl!("error-import-task"));
                    return self.update_title();
                }

                match outcome {
                    Ok(summary) => {
                        self.import = None;
                        // Notes are things the counts cannot say — a key that
                        // only signs with hardware present, say. One toast per
                        // note, so none of them is buried in a summary line.
                        // The import saved the file itself, so the daemon has
                        // to be told here rather than by `save_vault`.
                        let mut tasks = vec![self.update_title(), Self::daemon_catch_up()];
                        tasks
                            .push(self.toast(fl!("toast-imported", summary = summary.to_string())));
                        for note in &summary.notes {
                            tasks.push(self.toast(note.clone()));
                        }
                        return Task::batch(tasks);
                    }
                    Err(e) => {
                        if let Some(form) = self.import.as_mut() {
                            form.busy = false;
                            form.error = Some(e);
                        }
                    }
                }
            }

            Message::FocusPassphrase => {
                // Focusing through the widget operation does not run the
                // click path, so `on_focus` never fires; say so ourselves.
                self.passphrase_focused = true;
                self.confirm_focused = false;
                return widget::text_input::focus(PASSPHRASE_ID.clone());
            }

            Message::WindowFocused(id) => {
                // A clear that could not look at the clipboard from the
                // background gets its second look now that we have the
                // keyboard. The pause lets the clipboard's own connection see
                // the focus change before it is asked to read.
                let retry = if std::mem::take(&mut self.clipboard_due) {
                    let generation = self.clipboard_generation;
                    cosmic::task::future(async move {
                        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
                        Message::ClearClipboard(generation)
                    })
                } else {
                    Task::none()
                };
                // The dialog owns the caret while it has the keyboard: it has
                // exactly one field, and it is the window in front.
                let caret = if self
                    .prompt
                    .as_ref()
                    .is_some_and(|prompt| prompt.window == id)
                {
                    widget::text_input::focus(prompt::PASSPHRASE_ID.clone())
                } else if Some(id) == self.core.main_window_id()
                    && matches!(self.screen, Screen::Locked | Screen::Unlocking)
                {
                    self.update(Message::FocusPassphrase)
                } else {
                    Task::none()
                };
                return Task::batch([retry, caret]);
            }

            Message::WindowCloseRequested(id) => {
                if self
                    .prompt
                    .as_ref()
                    .is_some_and(|prompt| prompt.window == id)
                {
                    // Closing it from the compositor is turning it down, the
                    // same as its Cancel button.
                    return self.dismiss_prompt();
                }
            }

            Message::PassphraseFocus(focused) => {
                self.passphrase_focused = focused;
                if focused {
                    self.confirm_focused = false;
                }
            }

            Message::ConfirmFocus(focused) => {
                self.confirm_focused = focused;
                if focused {
                    self.passphrase_focused = false;
                }
            }

            Message::Security(msg) => match msg {
                security::Message::PinChanged(v) => {
                    self.security.pin = v;
                    self.security.error = None;
                }
                security::Message::CurrentPassphrase(v) => {
                    self.security.current = v;
                    self.security.error = None;
                }
                security::Message::NewPassphrase(v) => {
                    self.security.new1 = v;
                    self.security.error = None;
                }
                security::Message::ConfirmPassphrase(v) => {
                    self.security.new2 = v;
                    self.security.error = None;
                }
                security::Message::KdfSelected(i) => {
                    if i < security::KDF_PRESETS.len() {
                        self.security.kdf_index = i;
                    }
                }
                security::Message::ChangePassphrase => {
                    if self.security.changing {
                        return Task::none();
                    }
                    if self.security.new1.is_empty() {
                        self.security.error = Some(fl!("error-new-passphrase-empty"));
                        return Task::none();
                    }
                    if self.security.new1 != self.security.new2 {
                        self.security.error = Some(fl!("error-new-passphrases-differ"));
                        return Task::none();
                    }
                    let Some(vault) = self.vault.take() else {
                        return Task::none();
                    };
                    let params = security::KDF_PRESETS[self.security.kdf_index]();
                    let current = std::mem::take(&mut self.security.current);
                    let new = std::mem::take(&mut self.security.new1);
                    self.security.new2 = SecretString::default();
                    self.security.changing = true;
                    self.security.error = None;
                    self.security.notice = None;
                    let path = self.vault_path.clone();

                    // Argon2 twice over — verifying the current passphrase,
                    // then deriving the new slot — has no business on the UI
                    // thread.
                    return cosmic::task::future(async move {
                        let outcome = tokio::task::spawn_blocking(move || {
                            let mut vault = vault;
                            // Proof of knowledge first: an unlocked window is
                            // not authority to rotate the owner's passphrase.
                            let result = match Vault::open(&path, current.expose()) {
                                Err(locket_core::Error::WrongPassphrase) => {
                                    Err(fl!("error-current-passphrase-wrong"))
                                }
                                Err(e) => Err(e.to_string()),
                                Ok(_) => vault
                                    .change_passphrase(new.expose(), params)
                                    .map_err(|e| e.to_string()),
                            };
                            (vault, result)
                        })
                        .await;

                        match outcome {
                            Ok((vault, result)) => Message::PassphraseRotated(
                                Arc::new(Mutex::new(Some(vault))),
                                result.err(),
                            ),
                            Err(e) => Message::PassphraseRotated(
                                Arc::new(Mutex::new(None)),
                                Some(fl!("error-enrolment-task", error = e.to_string())),
                            ),
                        }
                    });
                }
                security::Message::Dismiss => {
                    self.security.error = None;
                    self.security.notice = None;
                }
                security::Message::Remove(id) => {
                    let Some(vault) = self.vault.as_mut() else {
                        return Task::none();
                    };
                    match vault.remove_slot(id) {
                        Ok(()) => {
                            self.security.notice = Some(fl!("toast-factor-removed"));
                            return Self::daemon_catch_up();
                        }
                        Err(e) => self.security.error = Some(e.to_string()),
                    }
                }
                security::Message::Enroll(factor) => {
                    if self.security.busy.is_some() {
                        return Task::none();
                    }
                    // Enrolment blocks — the TPM for the better part of a
                    // second, a security key until somebody touches it. Move
                    // the vault into a worker so the window keeps painting.
                    let Some(vault) = self.vault.take() else {
                        return Task::none();
                    };
                    let pin = std::mem::take(&mut self.security.pin);
                    self.security.busy = Some(factor);
                    self.security.error = None;
                    self.security.notice = None;

                    return cosmic::task::future(async move {
                        let outcome = tokio::task::spawn_blocking(move || {
                            let mut vault = vault;
                            let result = match factor {
                                security::Factor::TpmPin => {
                                    security::enroll_tpm(&mut vault, pin.expose())
                                }
                                security::Factor::SecurityKey => {
                                    security::enroll_fido(&mut vault, pin.expose())
                                }
                            };
                            (vault, result)
                        })
                        .await;

                        match outcome {
                            Ok((vault, result)) => Message::SecurityEnrolled(
                                Arc::new(Mutex::new(Some(vault))),
                                result.err(),
                            ),
                            // The vault is gone with the panicked worker; say
                            // so rather than pretending it is merely locked.
                            Err(e) => Message::SecurityEnrolled(
                                Arc::new(Mutex::new(None)),
                                Some(fl!("error-enrolment-task", error = e.to_string())),
                            ),
                        }
                    });
                }
            },

            Message::PassphraseRotated(slot, error) => {
                self.security.changing = false;
                self.security.clear_passphrase_form();
                self.vault = readmit(self.screen, slot.lock().ok().and_then(|mut g| g.take()));
                match error {
                    Some(e) => self.security.error = Some(e),
                    None => {
                        self.security.notice = Some(fl!("security-passphrase-changed"));
                        // The daemon's copy of the file just changed under it.
                        return Self::daemon_catch_up();
                    }
                }
                if self.vault.is_none() && self.screen == Screen::Browsing {
                    // The worker died holding the vault.
                    self.lock_state();
                    return self.update_title();
                }
            }

            Message::SecurityEnrolled(slot, error) => {
                self.security.busy = None;
                self.vault = readmit(self.screen, slot.lock().ok().and_then(|mut g| g.take()));
                let added = error.is_none();
                match error {
                    Some(e) => self.security.error = Some(e),
                    None => self.security.notice = Some(fl!("toast-factor-added")),
                }
                if self.vault.is_none() && self.screen == Screen::Browsing {
                    // Failing safe: without a vault there is nothing to show.
                    self.lock_state();
                    return self.update_title();
                }
                // The new slot is on disk, whether or not the window is
                // still open to show it.
                if added {
                    return Self::daemon_catch_up();
                }
            }

            Message::RequestDelete(id) => self.pending_delete = Some(id),
            Message::CancelDelete => self.pending_delete = None,

            Message::ConfirmDelete => {
                let Some(id) = self.pending_delete.take() else {
                    return Task::none();
                };
                let Some(vault) = self.vault.as_mut() else {
                    return Task::none();
                };
                // Soft-delete: the trash keeps it recoverable, and the dialog
                // that got us here already said so.
                let label = vault.item(id).map(|i| i.label.clone());
                let trashed = vault.trash_item(id).is_some();
                let saved = match self.save_vault() {
                    Ok(task) => task,
                    Err(e) => return self.toast(e),
                };
                if self.selected == Some(id) {
                    self.selected = None;
                    self.core.set_show_context(false);
                }
                if let Some(label) = label.filter(|_| trashed) {
                    return Task::batch([saved, self.toast(fl!("toast-trashed", label = label))]);
                }
                return saved;
            }

            Message::RestoreTrashed(id) => {
                let Some(vault) = self.vault.as_mut() else {
                    return Task::none();
                };
                let label = vault.data().trashed(id).map(|t| t.item.label.clone());
                if vault.restore_item(id).is_none() {
                    return Task::none();
                }
                let saved = match self.save_vault() {
                    Ok(task) => task,
                    Err(e) => return self.toast(e),
                };
                let label = label.unwrap_or_default();
                return Task::batch([saved, self.toast(fl!("toast-restored", label = label))]);
            }

            Message::RetentionSelected(index) => {
                let Some(&retention) = RETENTION.get(index) else {
                    return Task::none();
                };
                self.reload_if_changed();
                let Some(vault) = self.vault.as_mut() else {
                    return Task::none();
                };
                if vault.data().settings.trash_retention_days == retention {
                    return Task::none();
                }
                vault.data_mut().settings.trash_retention_days = retention;
                match self.save_vault() {
                    Ok(task) => return task,
                    Err(e) => return self.toast(e),
                }
            }

            Message::RequestPurge(target) => self.pending_purge = Some(target),
            Message::CancelPurge => self.pending_purge = None,

            Message::ConfirmPurge => {
                let Some(target) = self.pending_purge.take() else {
                    return Task::none();
                };
                let Some(vault) = self.vault.as_mut() else {
                    return Task::none();
                };
                let notice = match target {
                    PurgeTarget::One(id) => vault
                        .purge_item(id)
                        .map(|item| fl!("toast-purged", label = item.label)),
                    PurgeTarget::All => {
                        let count = vault.data().trash.len();
                        vault.data_mut().trash.clear();
                        (count > 0).then(|| fl!("toast-trash-emptied", count = count))
                    }
                };
                let saved = match self.save_vault() {
                    Ok(task) => task,
                    Err(e) => return self.toast(e),
                };
                if let Some(notice) = notice {
                    return Task::batch([saved, self.toast(notice)]);
                }
                return saved;
            }

            Message::RestoreRevision(index) => {
                let Some(id) = self.selected else {
                    return Task::none();
                };
                let Some(vault) = self.vault.as_mut() else {
                    return Task::none();
                };
                match restore_revision(vault, id, index) {
                    Ok(label) => {
                        self.conceal();
                        let saved = match self.save_vault() {
                            Ok(task) => task,
                            Err(e) => return self.toast(e),
                        };
                        return Task::batch([
                            saved,
                            self.toast(fl!("toast-revision-restored", label = label)),
                        ]);
                    }
                    Err(e) => return self.toast(e.to_string()),
                }
            }

            Message::RequestForgetHistory => self.pending_forget = self.selected,
            Message::CancelForgetHistory => self.pending_forget = None,

            Message::ConfirmForgetHistory => {
                let Some(id) = self.pending_forget.take() else {
                    return Task::none();
                };
                let Some(vault) = self.vault.as_mut() else {
                    return Task::none();
                };
                // Not through `edit_item`: recording a revision of the state
                // whose whole point is to have no revisions would be absurd.
                let Some(item) = vault.item_mut(id) else {
                    return Task::none();
                };
                let dropped = item.forget_history();
                let label = item.label.clone();
                if dropped == 0 {
                    return Task::none();
                }
                let saved = match self.save_vault() {
                    Ok(task) => task,
                    Err(e) => return self.toast(e),
                };
                return Task::batch([
                    saved,
                    self.toast(fl!(
                        "toast-history-forgotten",
                        count = dropped,
                        label = label
                    )),
                ]);
            }

            Message::AttachmentAdd => {
                let Some(item) = self.selected else {
                    return Task::none();
                };
                use cosmic::dialog::file_chooser::open::Dialog;
                return cosmic::task::future(async move {
                    let chosen = Dialog::new()
                        .title(fl!("attachment-picker-title"))
                        .open_file()
                        .await
                        .ok()
                        .and_then(|r| r.url().to_file_path().ok());
                    let Some(path) = chosen else {
                        return Message::AttachmentLoaded(item, None);
                    };
                    // Read off the UI thread; an attachment can be megabytes.
                    let loaded = read_attachment(&path).await;
                    let name = path
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "attachment".to_owned());
                    Message::AttachmentLoaded(item, Some(loaded.map(|data| (name, data))))
                });
            }

            Message::AttachmentLoaded(id, outcome) => {
                let Some(outcome) = outcome else {
                    return Task::none(); // cancelled
                };
                let (name, data) = match outcome {
                    Ok(pair) => pair,
                    Err(e) => return self.toast(fl!("toast-attachment-failed", error = e)),
                };
                let Some(vault) = self.vault.as_mut() else {
                    return Task::none();
                };
                let Some(item) = vault.item_mut(id) else {
                    return Task::none();
                };
                let mime = mime_for(&name);
                if let Err(e) = item.add_attachment(&name, mime, data) {
                    return self.toast(fl!("toast-attachment-failed", error = e.to_string()));
                }
                let saved = match self.save_vault() {
                    Ok(task) => task,
                    Err(e) => return self.toast(e),
                };
                return Task::batch([
                    saved,
                    self.toast(fl!("toast-attachment-added", name = name)),
                ]);
            }

            Message::AttachmentSave(attachment_id) => {
                let Some(item) = self.selected_item() else {
                    return Task::none();
                };
                let Some(attachment) = item.attachment(attachment_id) else {
                    return Task::none();
                };
                let name = attachment.name.clone();
                let item_id = item.id;
                use cosmic::dialog::file_chooser::save::Dialog;
                return cosmic::task::future(async move {
                    let chosen = Dialog::new()
                        .title(fl!("attachment-save-title"))
                        .file_name(name)
                        .save_file()
                        .await
                        .ok()
                        .and_then(|r| r.url().and_then(|u| u.to_file_path().ok()));
                    Message::AttachmentWrite(item_id, attachment_id, chosen)
                });
            }

            Message::AttachmentWrite(item_id, attachment_id, path) => {
                let Some(path) = path else {
                    return Task::none(); // cancelled
                };
                let Some(item) = self.vault.as_ref().and_then(|v| v.item(item_id)) else {
                    return Task::none();
                };
                let Some(attachment) = item.attachment(attachment_id) else {
                    return Task::none();
                };
                // Cloned so the write can leave the UI thread; wiped with the
                // task. The dialog vouched for the destination, so an existing
                // file there is a choice, not an accident.
                let data = attachment.data.expose().to_vec();
                return cosmic::task::future(async move {
                    let shown = path.display().to_string();
                    let outcome = tokio::task::spawn_blocking(move || {
                        locket_import::export::write_bytes(
                            &path,
                            locket_import::export::Existing::Replace,
                            &data,
                        )
                    })
                    .await;
                    Message::AttachmentWritten(match outcome {
                        Ok(Ok(())) => Ok(shown),
                        Ok(Err(e)) => Err(e.to_string()),
                        Err(e) => Err(e.to_string()),
                    })
                });
            }

            Message::AttachmentWritten(outcome) => {
                return match outcome {
                    Ok(path) => self.toast(fl!("toast-attachment-saved", path = path)),
                    Err(e) => self.toast(fl!("toast-attachment-failed", error = e)),
                };
            }

            Message::AttachmentRemove(attachment_id) => {
                let Some(id) = self.selected else {
                    return Task::none();
                };
                let Some(vault) = self.vault.as_mut() else {
                    return Task::none();
                };
                let Some(item) = vault.item_mut(id) else {
                    return Task::none();
                };
                let Some(removed) = item.remove_attachment(attachment_id) else {
                    return Task::none();
                };
                let name = removed.name.clone();
                let saved = match self.save_vault() {
                    Ok(task) => task,
                    Err(e) => return self.toast(e),
                };
                return Task::batch([
                    saved,
                    self.toast(fl!("toast-attachment-removed", name = name)),
                ]);
            }

            Message::OpenVaultDialog => {
                use cosmic::dialog::file_chooser::{FileFilter, open::Dialog};
                return cosmic::task::future(async {
                    let chosen = Dialog::new()
                        .title(fl!("vault-picker-title"))
                        .filter(FileFilter::new("locket vault").glob("*.vault"))
                        .open_file()
                        .await
                        .ok()
                        .and_then(|r| r.url().to_file_path().ok());
                    Message::VaultPicked(chosen)
                });
            }

            Message::VaultPicked(path) => {
                let Some(path) = path else {
                    return Task::none(); // cancelled
                };
                if path == self.vault_path {
                    return Task::none();
                }
                // Switching vaults is a lock plus a different unlock target.
                // The daemon keeps serving the system vault regardless; the
                // Settings panel is where that distinction is reported.
                self.lock_state();
                self.vault_path = path;
                self.vault_exists = self.vault_path.is_file();
                self.offer_unlock_factors();
                self.passphrase_focused = true;
                let title = self.update_title();
                return Task::batch([title, widget::text_input::focus(PASSPHRASE_ID.clone())]);
            }

            Message::MergeDialog => {
                use cosmic::dialog::file_chooser::{FileFilter, open::Dialog};
                return cosmic::task::future(async {
                    let chosen = Dialog::new()
                        .title(fl!("merge-picker-title"))
                        .filter(FileFilter::new("locket vault").glob("*.vault"))
                        .open_file()
                        .await
                        .ok()
                        .and_then(|r| r.url().to_file_path().ok());
                    Message::MergePicked(chosen)
                });
            }

            Message::MergePicked(path) => {
                let Some(path) = path else {
                    return Task::none(); // cancelled
                };
                return self.merge_sibling(&path);
            }

            Message::ExportRequest(format) => {
                if self.vault.is_none() {
                    return Task::none();
                }
                self.export = ExportFlow {
                    pending: Some(format),
                    ..ExportFlow::default()
                };
            }

            Message::ExportCancel => self.export = ExportFlow::default(),

            Message::ExportKdbxPassphrase(v) => {
                self.export.kdbx_passphrase = v;
                self.export.error = None;
            }
            Message::ExportKdbxConfirm(v) => {
                self.export.kdbx_confirm = v;
                self.export.error = None;
            }

            Message::ExportContinue => {
                let Some(format) = self.export.pending else {
                    return Task::none();
                };
                if format == ExportFormat::Kdbx {
                    if self.export.kdbx_passphrase.is_empty() {
                        self.export.error = Some(fl!("error-new-passphrase-empty"));
                        return Task::none();
                    }
                    if self.export.kdbx_passphrase != self.export.kdbx_confirm {
                        self.export.error = Some(fl!("error-new-passphrases-differ"));
                        return Task::none();
                    }
                }
                let name = match format {
                    ExportFormat::Json => "locket-export.json",
                    ExportFormat::Csv => "locket-export.csv",
                    ExportFormat::Kdbx => "locket-export.kdbx",
                };
                use cosmic::dialog::file_chooser::save::Dialog;
                return cosmic::task::future(async move {
                    let chosen = Dialog::new()
                        .title(fl!("export-save-title"))
                        .file_name(name.to_owned())
                        .save_file()
                        .await
                        .ok()
                        .and_then(|r| r.url().and_then(|u| u.to_file_path().ok()));
                    Message::ExportPicked(format, chosen)
                });
            }

            Message::ExportPicked(format, path) => {
                let Some(path) = path else {
                    self.export = ExportFlow::default();
                    return Task::none(); // cancelled at the save dialog
                };
                match format {
                    ExportFormat::Json | ExportFormat::Csv => {
                        self.export = ExportFlow::default();
                        let Some(vault) = self.vault.as_ref() else {
                            return Task::none();
                        };
                        // The save dialog has asked about a file already
                        // there, so it is replaced — once the export that
                        // replaces it is complete.
                        use locket_import::export::{Existing, to_csv, to_json};
                        let outcome = match format {
                            ExportFormat::Json => {
                                to_json(vault, &path, Existing::Replace).map(|n| (n, 0))
                            }
                            ExportFormat::Csv => to_csv(vault, &path, Existing::Replace),
                            ExportFormat::Kdbx => unreachable!("handled below"),
                        }
                        .map_err(|e| e.to_string());
                        return match outcome {
                            Ok((count, lossy)) => {
                                let mut tasks = vec![self.toast(fl!(
                                    "toast-exported",
                                    count = count,
                                    path = path.display().to_string()
                                ))];
                                if lossy > 0 {
                                    tasks.push(
                                        self.toast(fl!("toast-exported-lossy", count = lossy)),
                                    );
                                }
                                Task::batch(tasks)
                            }
                            Err(e) => self.toast(fl!("toast-export-failed", error = e)),
                        };
                    }
                    ExportFormat::Kdbx => {
                        // The kdbx KDF is deliberately slow; move the vault
                        // into a worker so the window keeps painting.
                        let passphrase = std::mem::take(&mut self.export.kdbx_passphrase);
                        self.export = ExportFlow::default();
                        let Some(vault) = self.vault.take() else {
                            return Task::none();
                        };
                        return cosmic::task::future(async move {
                            let outcome = tokio::task::spawn_blocking(move || {
                                let result = locket_import::export::to_kdbx(
                                    &vault,
                                    &path,
                                    passphrase.expose(),
                                    locket_import::export::Existing::Replace,
                                )
                                .map(|count| (count, path.display().to_string()))
                                .map_err(|e| e.to_string());
                                (vault, result)
                            })
                            .await;
                            match outcome {
                                Ok((vault, result)) => Message::ExportFinished(
                                    Arc::new(Mutex::new(Some(vault))),
                                    result,
                                ),
                                Err(e) => Message::ExportFinished(
                                    Arc::new(Mutex::new(None)),
                                    Err(e.to_string()),
                                ),
                            }
                        });
                    }
                }
            }

            Message::ExportFinished(slot, outcome) => {
                self.vault = readmit(self.screen, slot.lock().ok().and_then(|mut g| g.take()));
                if self.vault.is_none() && self.screen == Screen::Browsing {
                    // The worker died holding the vault.
                    self.lock_state();
                }
                return match outcome {
                    Ok((count, path)) => {
                        self.toast(fl!("toast-exported", count = count, path = path))
                    }
                    Err(e) => self.toast(fl!("toast-export-failed", error = e)),
                };
            }

            Message::AutoType => {
                let Some(item) = self.selected_item() else {
                    return Task::none();
                };
                let label = item.label.clone();
                let username = item
                    .field_value(locket_core::model::field_names::USERNAME)
                    .map(str::to_owned);
                let secret = item.secret.clone();
                let armed = self.toast(fl!(
                    "toast-autotype-armed",
                    seconds = crate::autotype::COUNTDOWN_SECS
                ));
                // Locking clears this, and the typing stops at the next key.
                let wanted = Arc::new(AtomicBool::new(true));
                if let Some(earlier) = self.autotype.replace(wanted.clone()) {
                    earlier.store(false, Ordering::SeqCst);
                }
                let typing = cosmic::task::future(async move {
                    Message::AutoTyped(
                        crate::autotype::type_credentials(username, secret, wanted)
                            .await
                            .map(|()| label),
                    )
                });
                return Task::batch([armed, typing]);
            }

            Message::AutoTyped(outcome) => {
                self.autotype = None;
                return match outcome {
                    Ok(label) => self.toast(fl!("toast-autotype-done", label = label)),
                    Err(e) => self.toast(fl!("toast-autotype-failed", error = e)),
                };
            }

            Message::HealthReady(report) => {
                // A report that finishes after the window locked describes a
                // vault that is no longer open here.
                if self.screen == Screen::Browsing {
                    self.health = Some(*report);
                }
            }

            Message::HealthFailed(error) => {
                if self.screen == Screen::Browsing {
                    self.health = None;
                    return self.toast(fl!("health-failed", error = error));
                }
            }

            Message::CheckBreaches => {
                if self.checking_breaches {
                    return Task::none();
                }
                let Some(vault) = self.vault.as_ref() else {
                    return Task::none();
                };
                // Clone what the check needs; the request loop must not hold
                // the vault, and the copies are wiped with the task.
                let secrets: Vec<(Uuid, String)> = vault
                    .data()
                    .all_items()
                    .filter(|(_, i)| !i.secret.is_empty() && !i.secret_is_binary())
                    .map(|(_, i)| (i.id, i.secret.expose().to_owned()))
                    .collect();
                self.checking_breaches = true;
                self.breaches = None;
                let (check, handle) = cosmic::task::future(async move {
                    let outcome = async {
                        let client = locket_hibp::client().map_err(|e| e.to_string())?;
                        let mut found = Vec::new();
                        for (id, secret) in &secrets {
                            match locket_hibp::pwned_count(&client, secret).await {
                                Ok(0) => {}
                                Ok(count) => found.push((*id, count)),
                                Err(e) => return Err(e.to_string()),
                            }
                        }
                        Ok(found)
                    }
                    .await;
                    Message::BreachesChecked(outcome)
                })
                .abortable();
                self.breach_check = Some(handle.abort_on_drop());
                return check;
            }

            Message::BreachesChecked(outcome) => {
                self.checking_breaches = false;
                self.breach_check = None;
                if self.screen == Screen::Browsing {
                    self.breaches = Some(outcome);
                }
            }

            Message::DismissConflict => {
                if let Some(path) = self.sync_conflict.take() {
                    self.conflict_dismissed.insert(path);
                }
            }

            Message::MergeConflict => {
                let Some(path) = self.sync_conflict.take() else {
                    return Task::none();
                };
                self.conflict_dismissed.insert(path.clone());
                return self.merge_sibling(&path);
            }
        }

        Task::none()
    }

    fn view(&self) -> Element<'_, Self::Message> {
        let content = match self.screen {
            Screen::Locked | Screen::Unlocking => self.unlock_view(),
            Screen::Browsing => match &self.editor {
                _ if self.import.is_some() => self
                    .import
                    .as_ref()
                    .expect("just checked")
                    .view()
                    .map(Message::Import),
                Some(editor) => editor.view().map(Message::Editor),
                None if self.category() == Category::Security => self
                    .security
                    .view(self.vault.as_ref())
                    .map(Message::Security),
                None if self.category() == Category::Settings => {
                    preferences::view(&self.settings, self.status.as_ref(), &self.about)
                        .map(Message::Preferences)
                }
                None if self.category() == Category::Trash => self.trash_view(),
                None if self.category() == Category::Health => self.health_view(),
                None => self.browse_view(),
            },
        };
        widget::toaster(&self.toasts, content)
    }

    /// Every window that is not the main one, which here is only ever the
    /// dialog an application's request raises.
    fn view_window(&self, id: cosmic::iced::window::Id) -> Element<'_, Self::Message> {
        match &self.prompt {
            Some(prompt) if prompt.window == id => prompt
                .view(self.core.focused_window() == Some(id))
                .map(Message::Prompt),
            // A window we do not know about is one that is already closing;
            // drawing nothing is the honest answer for the frame in between.
            _ => widget::column::with_capacity(0).into(),
        }
    }

    /// Called once a window is actually gone.
    fn on_close_requested(&self, id: cosmic::iced::window::Id) -> Option<Self::Message> {
        self.prompt
            .as_ref()
            .is_some_and(|prompt| prompt.window == id)
            .then_some(Message::Prompt(prompt::Message::Closed))
    }

    /// libcosmic asks for the drawer only while it is open or sliding shut,
    /// and draws a disabled one as empty space in place of the whole window.
    /// The item is usually gone by the time the drawer slides shut (closed,
    /// deselected, locked) or the editor has taken over, so it slides shut
    /// empty rather than disabled.
    fn context_drawer(&self) -> widget::ContextDrawer<'_, Self::Message> {
        let detail = self
            .editor
            .is_none()
            .then(|| self.selected_item().zip(self.detail_view()))
            .flatten();
        match detail {
            Some((item, detail)) => {
                widget::context_drawer(detail, Message::CloseContext).title(item.label.clone())
            }
            None => widget::context_drawer(widget::space(), Message::CloseContext),
        }
    }

    /// The menu bar.
    ///
    /// The same actions the header buttons offer, but with their shortcuts
    /// printed beside them — a shortcut nothing names is a shortcut nobody
    /// finds. Hidden while locked, where none of it would work.
    fn header_start(&self) -> Vec<Element<'_, Self::Message>> {
        if self.screen != Screen::Browsing {
            return Vec::new();
        }
        let file = menu::Tree::with_children(
            menu::root(fl!("menu-file")).apply(Element::from),
            menu::items(
                &self.key_binds,
                vec![
                    menu::Item::Button(fl!("new-item"), None, MenuAction::NewItem),
                    menu::Item::Button(fl!("import"), None, MenuAction::Import),
                    menu::Item::Folder(
                        fl!("menu-export"),
                        vec![
                            menu::Item::Button(
                                fl!("menu-export-kdbx"),
                                None,
                                MenuAction::ExportKdbx,
                            ),
                            menu::Item::Button(
                                fl!("menu-export-json"),
                                None,
                                MenuAction::ExportJson,
                            ),
                            menu::Item::Button(fl!("menu-export-csv"), None, MenuAction::ExportCsv),
                        ],
                    ),
                    menu::Item::Divider,
                    menu::Item::Button(fl!("menu-open-vault"), None, MenuAction::OpenVault),
                    menu::Item::Button(fl!("menu-merge-copy"), None, MenuAction::MergeCopy),
                    menu::Item::Divider,
                    menu::Item::Button(fl!("lock"), None, MenuAction::Lock),
                ],
            ),
        );
        let view = menu::Tree::with_children(
            menu::root(fl!("menu-view")).apply(Element::from),
            menu::items(
                &self.key_binds,
                vec![
                    menu::Item::Button(fl!("menu-search"), None, MenuAction::Search),
                    menu::Item::Divider,
                    menu::Item::Button(fl!("menu-about"), None, MenuAction::About),
                ],
            ),
        );
        // Envelope's menu width, for the same reason: the default 150
        // ellipsizes labels and leaves the shortcut column no room. Item
        // height is left to libcosmic, whose default has been dynamic since
        // fcb3865.
        vec![
            menu::bar(vec![file, view])
                .item_width(menu::ItemWidth::Uniform(260))
                .into(),
        ]
    }

    fn header_end(&self) -> Vec<Element<'_, Self::Message>> {
        if self.screen != Screen::Browsing {
            return Vec::new();
        }
        let mut actions = Vec::new();
        // Security manages unlock factors, not items — offering "New item"
        // there would be a button that lands you somewhere unrelated.
        if self.editor.is_none() && self.import.is_none() {
            if !matches!(
                self.category(),
                Category::Trash | Category::Health | Category::Security | Category::Settings
            ) {
                actions.push(
                    widget::button::suggested(fl!("new-item"))
                        .on_press(Message::NewItem)
                        .into(),
                );
            }
            actions.push(
                widget::button::standard(fl!("import"))
                    .on_press(Message::OpenImport)
                    .into(),
            );
        }
        actions.push(
            widget::button::standard(fl!("lock"))
                .on_press(Message::Lock)
                .into(),
        );
        actions
    }

    fn dialog(&self) -> Option<Element<'_, Self::Message>> {
        // Every dialog here acts on the open vault. Over the unlock screen it
        // would name an item nobody can see, and act on it after the unlock.
        if self.screen != Screen::Browsing {
            return None;
        }
        if let Some(format) = self.export.pending {
            // The plaintext warning, or the kdbx passphrase form.
            let dialog = if format == ExportFormat::Kdbx {
                let spacing = cosmic::theme::spacing();
                let mut form = widget::column::with_capacity(4)
                    .spacing(spacing.space_s)
                    .push(
                        widget::text_input::secure_input(
                            fl!("dialog-kdbx-passphrase"),
                            self.export.kdbx_passphrase.expose(),
                            None,
                            true,
                        )
                        .on_input(|v| Message::ExportKdbxPassphrase(v.into())),
                    )
                    .push(
                        widget::text_input::secure_input(
                            fl!("dialog-kdbx-confirm"),
                            self.export.kdbx_confirm.expose(),
                            None,
                            true,
                        )
                        .on_input(|v| Message::ExportKdbxConfirm(v.into()))
                        .on_submit(|_| Message::ExportContinue),
                    );
                if let Some(error) = &self.export.error {
                    form = form.push(widget::text::body(error.clone()).class(
                        cosmic::theme::Text::Color(
                            cosmic::theme::active().cosmic().destructive_color().into(),
                        ),
                    ));
                }
                widget::dialog()
                    .title(fl!("dialog-kdbx-title"))
                    .body(fl!("dialog-kdbx-body"))
                    .control(form)
                    .primary_action(
                        widget::button::suggested(fl!("dialog-kdbx-continue"))
                            .on_press(Message::ExportContinue),
                    )
            } else {
                widget::dialog()
                    .title(fl!("dialog-export-title"))
                    .body(fl!("dialog-export-body"))
                    .primary_action(
                        widget::button::destructive(fl!("dialog-export-continue"))
                            .on_press(Message::ExportContinue),
                    )
            };
            return Some(
                dialog
                    .secondary_action(
                        widget::button::standard(fl!("dialog-cancel"))
                            .on_press(Message::ExportCancel),
                    )
                    .into(),
            );
        }

        if let Some(target) = self.pending_purge {
            let (title, body) = match target {
                PurgeTarget::One(id) => {
                    let label = self
                        .vault
                        .as_ref()
                        .and_then(|v| v.data().trashed(id))
                        .map(|t| t.item.label.clone())
                        .unwrap_or_else(|| fl!("dialog-delete-fallback-label"));
                    (
                        fl!("dialog-purge-title"),
                        fl!("dialog-purge-body", label = label),
                    )
                }
                PurgeTarget::All => {
                    let count = self
                        .vault
                        .as_ref()
                        .map(|v| v.data().trash.len())
                        .unwrap_or(0);
                    (
                        fl!("dialog-empty-trash-title"),
                        fl!("dialog-empty-trash-body", count = count),
                    )
                }
            };
            return Some(
                widget::dialog()
                    .title(title)
                    .body(body)
                    .primary_action(
                        widget::button::destructive(fl!("dialog-purge"))
                            .on_press(Message::ConfirmPurge),
                    )
                    .secondary_action(
                        widget::button::standard(fl!("dialog-cancel"))
                            .on_press(Message::CancelPurge),
                    )
                    .into(),
            );
        }

        if let Some(id) = self.pending_forget {
            let label = self
                .vault
                .as_ref()
                .and_then(|v| v.item(id))
                .map(|i| i.label.clone())
                .unwrap_or_else(|| fl!("dialog-delete-fallback-label"));
            return Some(
                widget::dialog()
                    .title(fl!("dialog-forget-history-title"))
                    .body(fl!("dialog-forget-history-body", label = label))
                    .primary_action(
                        widget::button::destructive(fl!("dialog-forget"))
                            .on_press(Message::ConfirmForgetHistory),
                    )
                    .secondary_action(
                        widget::button::standard(fl!("dialog-cancel"))
                            .on_press(Message::CancelForgetHistory),
                    )
                    .into(),
            );
        }

        if let Some(id) = self.pending_delete {
            let label = self
                .vault
                .as_ref()
                .and_then(|v| v.item(id))
                .map(|i| i.label.clone())
                .unwrap_or_else(|| fl!("dialog-delete-fallback-label"));

            return Some(
                widget::dialog()
                    .title(fl!("dialog-delete-title"))
                    .body(fl!("dialog-delete-body", label = label))
                    .primary_action(
                        widget::button::destructive(fl!("dialog-delete"))
                            .on_press(Message::ConfirmDelete),
                    )
                    .secondary_action(
                        widget::button::standard(fl!("dialog-cancel"))
                            .on_press(Message::CancelDelete),
                    )
                    .into(),
            );
        }

        // Last, because it is the least urgent: a sync conflict waited on
        // disk already and can wait through a delete dialog too.
        let conflict = self.sync_conflict.as_ref()?;
        if self.screen != Screen::Browsing {
            return None;
        }
        let name = conflict
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        Some(
            widget::dialog()
                .title(fl!("dialog-conflict-title"))
                .body(fl!("dialog-conflict-body", name = name))
                .primary_action(
                    widget::button::suggested(fl!("dialog-merge")).on_press(Message::MergeConflict),
                )
                .secondary_action(
                    widget::button::standard(fl!("dialog-later"))
                        .on_press(Message::DismissConflict),
                )
                .into(),
        )
    }

    /// A second `locket` — usually the applet's "Unlock in locket", sometimes
    /// the daemon — asking this one to come forward.
    ///
    /// libcosmic has already unminimised and raised the main window by the
    /// time this runs, so a plain activation only has to put the caret where
    /// the person who clicked is about to type.
    fn dbus_activation(
        &mut self,
        message: cosmic::dbus_activation::Message,
    ) -> Task<Self::Message> {
        // A `--prompt` start that found us already running: the daemon sent it
        // to ask for a passphrase, so raise the dialog. Pulling the window
        // forward instead is the one thing `--prompt` exists to avoid.
        if let cosmic::dbus_activation::Details::ActivateAction { action, .. } = &message.msg
            && action == PROMPT_ACTION
        {
            return self.raise_prompt();
        }
        // Somebody launched locket, and that is a request for the application
        // itself — which a process started only to prompt has no window for.
        if self.core.main_window_id().is_none() {
            return self.open_main_window();
        }
        if self.screen == Screen::Locked {
            return self.update(Message::FocusPassphrase);
        }
        Task::none()
    }

    /// Ctrl+F, delivered by libcosmic's own keyboard navigation.
    ///
    /// Implementing this rather than listening for the key again means one
    /// handler instead of two racing ones.
    fn on_search(&mut self) -> Task<Self::Message> {
        if self.screen == Screen::Browsing && self.editor.is_none() && self.import.is_none() {
            return widget::text_input::focus(SEARCH_ID.clone());
        }
        Task::none()
    }

    /// Escape backs out of the innermost thing, in the order they stack.
    fn on_escape(&mut self) -> Task<Self::Message> {
        if self.export.pending.is_some() {
            self.export = ExportFlow::default();
        } else if self.pending_forget.is_some() {
            self.pending_forget = None;
        } else if self.pending_purge.is_some() {
            self.pending_purge = None;
        } else if self.pending_delete.is_some() {
            self.pending_delete = None;
        } else if self.sync_conflict.is_some() {
            // Escape means "not now", and "not now" is remembered.
            return self.update(Message::DismissConflict);
        } else if self.import.as_ref().is_some_and(|i| !i.busy) {
            // Not while it is running: the vault is out of the app's hands
            // until the task returns it, and there would be nothing to go
            // back to.
            self.import = None;
            return self.update_title();
        } else if self.editor.is_some() {
            // Same path as Cancel, so there is one way to abandon an edit —
            // title included, which otherwise went on saying "Editing".
            self.editor = None;
            return self.update_title();
        } else if self.core.show_context() {
            self.core.set_show_context(false);
            self.selected = None;
            self.conceal();
        }
        Task::none()
    }

    fn subscription(&self) -> Subscription<Self::Message> {
        let daemon = daemon::subscription().map(Message::Daemon);
        // The settings store is shared with the rest of the desktop, so it can
        // change without this window doing anything. libcosmic's own watcher
        // already filters to the keys `Settings` owns and only fires when one
        // of them actually changed.
        let settings = self
            .core()
            .watch_config::<Settings>(Self::APP_ID)
            .map(|update| {
                for e in &update.errors {
                    tracing::debug!("settings watch: {e}");
                }
                Message::SettingsChanged(update.config)
            });

        // Only bind shortcuts while browsing: they would fight the passphrase
        // field on the unlock screen, and the editor owns its own typing.
        let shortcuts = if self.screen == Screen::Browsing && self.editor.is_none() {
            // `listen_raw` with an Ignored check, the way libcosmic's own
            // keyboard_nav does it: a shortcut must not fire when a widget has
            // already consumed the key, or Ctrl+N would fire while somebody is
            // typing an `n` into the search box.
            //
            // The key travels as it arrived — logical key, physical key and
            // modifiers — because deciding what it means is `KeyBind`'s job,
            // and it is the part that knows about keyboard layouts.
            cosmic::iced::event::listen_raw(|event, status, _| {
                if status != cosmic::iced::event::Status::Ignored {
                    return None;
                }
                let cosmic::iced::Event::Keyboard(cosmic::iced::keyboard::Event::KeyPressed {
                    key,
                    physical_key,
                    modifiers,
                    ..
                }) = event
                else {
                    return None;
                };
                Some(Message::Key(modifiers, physical_key, key))
            })
        } else {
            Subscription::none()
        };

        let mut subs = vec![daemon, settings, shortcuts];

        if self.screen == Screen::Browsing && self.selected_item().is_some_and(has_totp) {
            // Only tick while a live one-time code is on screen.
            subs.push(
                cosmic::iced::time::every(std::time::Duration::from_secs(1)).map(|_| Message::Tick),
            );
        }

        // Auto-lock. Polled once a second rather than scheduled for the exact
        // deadline, because the deadline moves every time you touch anything.
        if self.screen == Screen::Browsing && self.settings.auto_lock_seconds > 0 {
            subs.push(
                cosmic::iced::time::every(std::time::Duration::from_secs(1))
                    .map(|_| Message::IdleCheck),
            );
        }

        if self.screen == Screen::Browsing {
            // One stat() every few seconds. The daemon rewrites this file
            // whenever a libsecret client stores something, and a list that
            // silently lags behind the truth is worse than a cheap poll.
            subs.push(
                cosmic::iced::time::every(std::time::Duration::from_secs(3))
                    .map(|_| Message::ReloadVaultFile),
            );
        }

        if self.screen == Screen::Browsing && self.settings.conceal_on_blur {
            subs.push(cosmic::iced::event::listen_with(|event, _, _| {
                matches!(
                    event,
                    cosmic::iced::Event::Window(cosmic::iced::window::Event::Unfocused)
                )
                .then_some(Message::WindowUnfocused)
            }));
        }

        // The unlock screen has exactly one thing to type into, so the caret
        // belongs there whenever the window can receive keys. Driving it from
        // the window's own focus event rather than a timer is what makes it
        // deterministic: a focused field draws a blinking caret, and an
        // unfocused one draws none at all, which reads as a window ignoring
        // the keyboard. cosmic-greeter reaches the same place by focusing in
        // response to an event rather than on a delay.
        //
        // The event carries which window took the keyboard, and `update`
        // decides from that: focusing the main window's field because the
        // dialog was focused would drag the caret out of the window the person
        // is actually typing into.
        //
        // The same listener answers close requests, because the dialog is
        // opened with `exit_on_close_request` off — a close from the
        // compositor (a keybind, the window menu) arrives as an event to
        // answer rather than closing behind our back, which is what lets a
        // dismissal end a `--prompt` process.
        subs.push(cosmic::iced::event::listen_with(
            |event, _, id| match event {
                cosmic::iced::Event::Window(cosmic::iced::window::Event::Focused) => {
                    Some(Message::WindowFocused(id))
                }
                cosmic::iced::Event::Window(cosmic::iced::window::Event::CloseRequested) => {
                    Some(Message::WindowCloseRequested(id))
                }
                _ => None,
            },
        ));

        Subscription::batch(subs)
    }
}

/// Everything the window holds that came out of the open vault, or was typed
/// while it was open — everything but the vault itself.
///
/// Borrowed field by field so that locking clears all of it in one place, and
/// so a test can see that it does without a window to draw.
struct Exposed<'a> {
    selected: &'a mut Option<Uuid>,
    revealed: &'a mut HashSet<String>,
    qr: &'a mut Option<(String, widget::qr_code::Data)>,
    search: &'a mut String,
    editor: &'a mut Option<Editor>,
    import: &'a mut Option<import::Import>,
    export: &'a mut ExportFlow,
    security: &'a mut Security,
    health: &'a mut Option<locket_core::health::HealthReport>,
    breaches: &'a mut Option<Result<Vec<(Uuid, u64)>, String>>,
    checking_breaches: &'a mut bool,
    breach_check: &'a mut Option<cosmic::iced::task::Handle>,
    autotype: &'a mut Option<Arc<AtomicBool>>,
    pending_delete: &'a mut Option<Uuid>,
    pending_purge: &'a mut Option<PurgeTarget>,
    pending_forget: &'a mut Option<Uuid>,
}

impl Exposed<'_> {
    fn forget(self) {
        *self.selected = None;
        self.revealed.clear();
        *self.qr = None;
        self.search.clear();
        // A draft holds the item's secret and every field in plain text, and
        // after the next unlock it would be applied to whatever vault is open
        // then.
        *self.editor = None;
        *self.import = None;
        *self.export = ExportFlow::default();
        self.security.pin = SecretString::default();
        self.security.clear_passphrase_form();
        self.security.error = None;
        self.security.notice = None;
        *self.health = None;
        *self.breaches = None;
        *self.checking_breaches = false;
        // Dropping the handle aborts the request loop: no more hash prefixes
        // leave the machine for a vault that is locked.
        *self.breach_check = None;
        // Nothing gets typed once the window has locked, however far through
        // its countdown an auto-type was.
        if let Some(wanted) = self.autotype.take() {
            wanted.store(false, Ordering::SeqCst);
        }
        *self.pending_delete = None;
        *self.pending_purge = None;
        *self.pending_forget = None;
    }
}

/// Whether the window locks when the daemon locks for `reason`.
///
/// The window holds its own copy of the key, so the daemon locking did not
/// lock it: the panel's "Lock now", a locked screen or a suspend left the
/// window open on every secret. Those are a person saying "lock", and the
/// window follows them. Not the daemon's idle timer — work in this window
/// is no use the daemon can see, and the window keeps its own idle clock —
/// nor shutdown or an error, which say nothing about the person.
fn follows_daemon_lock(reason: &str) -> bool {
    matches!(reason, "request" | "session" | "suspend")
}

/// What this window asked the daemon to do alongside itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DaemonAsked {
    Unlock,
    Lock,
}

/// What to tell the person about the daemon's answer, if anything.
///
/// The window and the daemon hold separate copies of the key, and the daemon
/// is what every libsecret application, the browser extension and the SSH
/// agent talk to. When it refuses, the window's state is not theirs, and
/// staying quiet about that is how "locked" comes to mean two things.
fn daemon_notice(asked: DaemonAsked, reply: daemon::Reply) -> Option<String> {
    match (asked, reply) {
        (_, daemon::Reply::NoDaemon) => None,
        (DaemonAsked::Unlock, daemon::Reply::Done) => Some(fl!("toast-unlocked-others")),
        (DaemonAsked::Unlock, daemon::Reply::Refused) => Some(fl!("toast-daemon-kept-locked")),
        (DaemonAsked::Lock, daemon::Reply::Done) => None,
        (DaemonAsked::Lock, daemon::Reply::Refused) => Some(fl!("toast-daemon-kept-unlocked")),
    }
}

/// What a clear timer does with what it read back from the clipboard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClearDecision {
    /// Still the secret we put there: wipe it.
    Clear,
    /// Something else, or nothing of ours to clear: leave it alone.
    Leave,
    /// Could not be read; try again once the window has the keyboard.
    RetryWhenFocused,
}

/// `current` is what the clipboard read back as, `ours` what locket put there,
/// and `focused` whether a locket window had the keyboard at the time.
///
/// On Wayland a client can read the clipboard only while one of its windows
/// has the keyboard — and after copying a password, the window with the
/// keyboard is the one it is being pasted into. So an unreadable clipboard
/// while unfocused says nothing about whose it is, and the clear waits for
/// the window to come back rather than being dropped.
fn clear_decision(current: Option<&str>, ours: Option<&str>, focused: bool) -> ClearDecision {
    match (current, ours) {
        (_, None) => ClearDecision::Leave,
        (None, Some(_)) if !focused => ClearDecision::RetryWhenFocused,
        (Some(current), Some(ours)) if current == ours => ClearDecision::Clear,
        _ => ClearDecision::Leave,
    }
}

/// Whether a clear timer is for the latest copy. Each copy starts its own
/// timer, and an older one must not wipe a newer copy early.
fn timer_is_current(fired_for: u64, latest: u64) -> bool {
    fired_for == latest
}

/// One step of turning the unlock dialog down.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Dismissal {
    /// Take the window away.
    Close,
    /// Tell the daemon, so the application that asked is refused now.
    Refuse,
    /// End the process, when the dialog was the only reason it was running.
    Exit,
}

/// What turning the unlock dialog down does, in the order it happens.
///
/// The window goes first, so it disappears the moment it is dismissed; the
/// refusal is a round trip to the daemon, and has to finish before the
/// process ends — an exit issued alongside it ended the process first, and
/// the application that asked waited out the daemon's two-minute timeout.
fn dismissal(only_window: bool) -> Vec<Dismissal> {
    let mut steps = vec![Dismissal::Close, Dismissal::Refuse];
    if only_window {
        steps.push(Dismissal::Exit);
    }
    steps
}

/// Save what opening changed in memory. Returns whether anything was written.
///
/// Opening purges trash past the vault's retention window and upgrades an
/// older format, both in memory. Left there, the file kept the purged items —
/// and a reload brought them back — until some unrelated edit happened to
/// save, so "30 days" held only as long as nobody looked at the file.
fn persist_opening(vault: &mut Vault) -> locket_core::Result<bool> {
    if !vault.is_dirty() {
        return Ok(false);
    }
    vault.save()?;
    Ok(true)
}

/// Take back a vault that a worker had for the duration of its job.
///
/// Only into a window that is still open. The lock button stays live while a
/// worker runs — an import can take minutes, a security key waits for a touch
/// — and a vault handed back after the lock would sit in memory, key and all,
/// behind a screen that says it is locked.
fn readmit(screen: Screen, vault: Option<Vault>) -> Option<Vault> {
    vault.filter(|_| screen == Screen::Browsing)
}

/// Put what the editor saved into the vault: over item `id`, or as a new item
/// when there is none.
///
/// `base` is when the item had last changed as the editor opened it.
fn apply_edit(
    vault: &mut Vault,
    id: Option<Uuid>,
    item: Item,
    base: Option<Timestamp>,
) -> Result<(), EditRefused> {
    // The draft was taken when the editor opened, and the vault under it is
    // re-read whenever another process writes the file. Applying the whole
    // draft over a newer item would quietly put back whatever that process
    // changed — a password an application just rotated, say.
    if let (Some(existing), Some(base)) = (id, base) {
        match vault.item(existing) {
            None => return Err(EditRefused::Gone),
            Some(current) if current.modified != base => {
                return Err(EditRefused::ChangedElsewhere(current.modified));
            }
            Some(_) => {}
        }
    }
    match id {
        // Applied field by field rather than replaced wholesale: the editor
        // only speaks for what its form shows, and a whole-item overwrite
        // silently destroyed everything it does not — tags, attachments,
        // history. `edit_item` also files the state being replaced into
        // history first.
        Some(existing) => {
            vault
                .edit_item(existing, move |slot| {
                    slot.label = item.label;
                    slot.kind = item.kind;
                    slot.secret = item.secret;
                    slot.attributes = item.attributes;
                    slot.fields = item.fields;
                    slot.favorite = item.favorite;
                    slot.expires = item.expires;
                })
                .map_err(|_| EditRefused::Gone)?;
        }
        None => {
            vault.add_item_default(item);
        }
    }
    Ok(())
}

/// Why an edit was not applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EditRefused {
    /// The item is no longer in the vault.
    Gone,
    /// Something else changed the item after the editor opened it; carries
    /// when, so saving again can knowingly replace that change.
    ChangedElsewhere(Timestamp),
}

/// Put revision `index` of item `id` back, returning the item's label.
///
/// Not through `edit_item`: that files the current state before anything
/// else, and with the history at its bound the filing evicts the oldest
/// revision and shifts every index down — the click then restored the next
/// revision along, and the one asked for was gone. `restore_revision` reads
/// the revision first and files the state it replaces itself.
fn restore_revision(vault: &mut Vault, id: Uuid, index: usize) -> locket_core::Result<String> {
    let item = vault
        .item_mut(id)
        .ok_or(locket_core::Error::NoSuchItem(id))?;
    item.restore_revision(index)?;
    Ok(item.label.clone())
}

fn has_totp(item: &Item) -> bool {
    item.fields.iter().any(|f| f.kind == FieldKind::Totp)
}

/// Human-readable size, the way a file manager prints it.
fn format_size(bytes: usize) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KiB", bytes as f64 / 1024.0)
    } else {
        format!("{:.1} MiB", bytes as f64 / (1024.0 * 1024.0))
    }
}

/// A best-effort MIME type from the file extension; the fallback is honest.
fn mime_for(name: &str) -> &'static str {
    match name.rsplit('.').next().map(str::to_lowercase).as_deref() {
        Some("pdf") => "application/pdf",
        Some("txt") => "text/plain",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("json") => "application/json",
        _ => "application/octet-stream",
    }
}

/// The message a finished health worker sends.
///
/// A worker that died has looked at nothing, and an empty report in its
/// place would read as "passwords look strong, unique and current".
fn health_outcome<E: std::fmt::Display>(
    report: Result<locket_core::health::HealthReport, E>,
) -> Message {
    match report {
        Ok(report) => Message::HealthReady(Box::new(report)),
        Err(e) => Message::HealthFailed(e.to_string()),
    }
}

/// Read a file picked to attach, refusing one over the attachment limit
/// before reading it — the vault would refuse it anyway, after the whole
/// file had been pulled into memory.
async fn read_attachment(path: &std::path::Path) -> Result<Vec<u8>, String> {
    let size = tokio::fs::metadata(path)
        .await
        .map_err(|e| e.to_string())?
        .len();
    if size > locket_core::model::MAX_ATTACHMENT_BYTES as u64 {
        return Err(locket_core::Error::AttachmentTooLarge {
            name: path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default(),
            size: usize::try_from(size).unwrap_or(usize::MAX),
            max: locket_core::model::MAX_ATTACHMENT_BYTES,
        }
        .to_string());
    }
    tokio::fs::read(path).await.map_err(|e| e.to_string())
}

/// What the About section says. Everything here comes from the manifest, so a
/// release cannot ship a version string that disagrees with the crate.
fn about() -> widget::about::About {
    let repository = env!("CARGO_PKG_REPOSITORY");
    widget::about::About::default()
        .name(fl!("app-title"))
        // From the file rather than from the icon theme: an uninstalled build
        // has nothing under `hicolor`, and a missing icon on the About page is
        // the first thing anyone running `cargo run` would see.
        .icon(widget::icon::from_svg_bytes(APP_ICON))
        .version(env!("CARGO_PKG_VERSION"))
        // The same line the desktop entry shows, so the app describes itself
        // the same way wherever you meet it.
        .comments(fl!("app-comment"))
        .license(env!("CARGO_PKG_LICENSE"))
        .license_url("https://www.gnu.org/licenses/gpl-3.0.html")
        .links([
            (fl!("about-source-code"), repository.to_owned()),
            (fl!("about-report-issue"), format!("{repository}/issues")),
        ])
}

/// Hand a URL to the desktop's browser.
///
/// Double-forked and detached by libcosmic's launcher, so the browser does not
/// die with locket and locket does not inherit its output.
fn open_url(url: String) -> Task<Message> {
    cosmic::iced::Task::future(async move {
        let mut command = std::process::Command::new("xdg-open");
        command.arg(url);
        if cosmic_launch::process::spawn(command).await.is_none() {
            tracing::error!("could not start xdg-open for a link");
        }
    })
    .discard()
}

impl App {
    /// Drive the import screen.
    ///
    /// The vault is moved *out* of the app for the duration of a run rather
    /// than borrowed: importing a password-store shells out to gpg once per
    /// entry, and doing that on the UI thread would freeze the window for as
    /// long as it takes. `ImportFinished` puts it back.
    fn refresh_status() -> Task<Message> {
        cosmic::task::future(async {
            Message::Preferences(preferences::Message::Loaded(Status::gather().await))
        })
    }

    fn update_import(&mut self, msg: import::Message) -> Task<Message> {
        let Some(form) = self.import.as_mut() else {
            return Task::none();
        };

        match msg {
            import::Message::SourceSelected(i) => form.select_source(i),
            import::Message::CollectionChanged(v) => form.collection = v,
            import::Message::GroupingSelected(i) => {
                if let Some(g) = import::GROUPINGS.get(i) {
                    form.grouping = *g;
                }
            }
            import::Message::DatabasePasswordChanged(v) => form.database_password = v,
            import::Message::ToggleShowDatabasePassword => {
                form.show_database_password = !form.show_database_password;
            }
            import::Message::Picked(path) => {
                if path.is_some() {
                    form.path = path;
                    form.error = None;
                }
            }
            import::Message::Cancel => {
                if !form.busy {
                    self.import = None;
                    return self.update_title();
                }
            }

            import::Message::Browse => {
                use cosmic::dialog::file_chooser::{FileFilter, open::Dialog};
                let picker = form.picker();
                return cosmic::task::future(async move {
                    let chosen = match picker {
                        import::Picker::Folder { title } => {
                            Dialog::new().title(title).open_folder().await.ok()
                        }
                        import::Picker::File { title, filter } => {
                            let mut dialog = Dialog::new().title(title);
                            if let Some((label, ext)) = filter {
                                // Glob rather than MIME: a .kdbx has no
                                // registered type on most systems, and a .csv
                                // is reported inconsistently.
                                dialog = dialog
                                    .filter(FileFilter::new(&label).glob(&format!("*.{ext}")));
                            }
                            dialog.open_file().await.ok()
                        }
                    };
                    // A cancelled dialog is not an error; it just leaves the
                    // previous choice, if any, alone.
                    Message::Import(import::Message::Picked(
                        chosen.and_then(|r| r.url().to_file_path().ok()),
                    ))
                });
            }

            import::Message::Run => {
                if !form.is_runnable() {
                    return Task::none();
                }
                let Some(vault) = self.vault.take() else {
                    form.error = Some("The vault is locked.".into());
                    return Task::none();
                };
                let job = import::Job::from(form);
                form.busy = true;
                form.error = None;

                return cosmic::task::future(async move {
                    if job.is_async() {
                        let mut vault = vault;
                        let outcome = import::run_keyring(&mut vault, &job).await;
                        return Message::ImportFinished(Arc::new(Mutex::new(Some(vault))), outcome);
                    }
                    // Back onto a blocking thread: gpg, Argon2 and a few
                    // thousand file reads have no business on the executor's
                    // core threads.
                    match tokio::task::spawn_blocking(move || {
                        let mut vault = vault;
                        let outcome = import::run_blocking(&mut vault, &job);
                        (vault, outcome)
                    })
                    .await
                    {
                        Ok((vault, outcome)) => {
                            Message::ImportFinished(Arc::new(Mutex::new(Some(vault))), outcome)
                        }
                        // The vault died with the worker. `ImportFinished`
                        // treats an empty slot as "re-unlock"; the file on
                        // disk is untouched.
                        Err(e) => Message::ImportFinished(
                            Arc::new(Mutex::new(None)),
                            Err(format!("the import task failed: {e}")),
                        ),
                    }
                });
            }
        }
        Task::none()
    }

    /// Keeps libcosmic's nav state in step with `nav_model`.
    ///
    /// libcosmic b3ce212 lays out and pads the nav slot whenever its own nav
    /// state is on, even while `nav_model` is `None`: locked, editing or
    /// importing, an empty 16px gutter left of the content. So the state goes
    /// off with the sidebar and back on with it, but only when this turned it
    /// off: a sidebar the user collapsed stays collapsed across a lock or an
    /// edit. A condensed window is left alone on the way back, because an open
    /// nav there covers the content; `on_window_resize` finishes it once the
    /// window is wide again, and also catches a window that was condensed when
    /// the sidebar went away.
    ///
    /// Called from `update_title` and `lock_state`, which every change of
    /// screen, editor or import already goes through.
    fn sync_nav(&mut self) {
        if cosmic::Application::nav_model(self).is_none() {
            if self.core.nav_bar_active() {
                self.core.nav_bar_set_toggled(false);
                self.nav_hidden = true;
            }
        } else if self.nav_hidden && !self.core.is_condensed() {
            self.nav_hidden = false;
            self.core.nav_bar_set_toggled(true);
        }
    }

    fn update_title(&mut self) -> Task<Message> {
        self.sync_nav();
        // With the sidebar hidden during an edit, the title bar is the only
        // thing left saying where you are.
        let title = match self.screen {
            Screen::Browsing => match &self.editor {
                Some(e) if e.is_new() => fl!("title-new-item"),
                Some(_) => fl!("title-editing"),
                None => fl!("title-page", page = self.category().label()),
            },
            Screen::Unlocking => fl!("title-unlocking"),
            Screen::Locked => fl!("title-locked"),
        };
        self.set_header_title(title.clone());
        match self.core.main_window_id() {
            Some(id) => self.set_window_title(title, id),
            None => Task::none(),
        }
    }
}

/// Suggest a strong password for new items.
#[allow(dead_code)]
pub fn suggest_password() -> String {
    generator::password(&PasswordRecipe::default())
        .map(|s| s.expose().to_owned())
        .unwrap_or_default()
}

/// Well-known field display order, so a login always reads
/// username → password → URL rather than in insertion order.
#[allow(dead_code)]
pub const FIELD_ORDER: &[&str] = &[
    field_names::USERNAME,
    field_names::PASSWORD,
    field_names::TOTP,
    field_names::URL,
    field_names::NOTES,
];

#[cfg(test)]
mod tests {
    use super::*;

    /// A passkey is stored as a login, and is listed as a passkey only.
    #[test]
    fn a_passkey_is_not_listed_among_the_logins() {
        let login = Item::new(ItemKind::Login, "GitHub").with_secret("x");
        let passkey =
            Item::new(ItemKind::Login, "github.com").with_field(locket_core::model::Field::new(
                field_names::PASSKEY_PRIVATE_KEY,
                FieldKind::PrivateKey,
                "key",
            ));
        let logins = Category::Kind(ItemKind::Login);
        assert!(logins.matches(&login) && !Category::Passkeys.matches(&login));
        assert!(Category::Passkeys.matches(&passkey) && !logins.matches(&passkey));
        assert!(Category::All.matches(&passkey));
        assert!(FieldKind::PrivateKey.is_sensitive(), "shown in clear");
    }

    /// The window polls the vault file every few seconds while it is open. If
    /// that counted as somebody being there, the idle lock could never fire.
    #[test]
    fn background_messages_do_not_count_as_activity() {
        for background in [
            Message::Tick,
            Message::IdleCheck,
            Message::ReloadVaultFile,
            Message::ClearClipboard(1),
            Message::ClipboardChecked(None),
            Message::SettingsChanged(Settings::default()),
            Message::WindowUnfocused,
            Message::AutoTyped(Ok(String::new())),
            Message::BreachesChecked(Ok(Vec::new())),
        ] {
            assert!(
                !background.is_user_activity(),
                "{background:?} reset the idle timer"
            );
        }
        for deliberate in [
            Message::SearchChanged("git".into()),
            Message::Select(Uuid::nil()),
            Message::NewItem,
        ] {
            assert!(
                deliberate.is_user_activity(),
                "{deliberate:?} did not count as somebody being here"
            );
        }
    }

    fn vault(dir: &tempfile::TempDir) -> Vault {
        Vault::create(dir.path().join("v.vault"), "pw", KdfParams::insecure_fast()).unwrap()
    }

    /// With the history at its bound, filing the current state first evicts
    /// the oldest revision and shifts every index — so the click would restore
    /// a different revision, and the one asked for would be gone.
    #[test]
    fn restoring_from_a_full_history_restores_the_revision_that_was_clicked() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = vault(&dir);
        let id = vault.add_item_default(Item::new(ItemKind::Login, "Site").with_secret("v0"));
        for n in 1..=locket_core::model::MAX_REVISIONS {
            vault
                .edit_item(id, |item| item.secret = format!("v{n}").into())
                .unwrap();
        }
        let history = &vault.item(id).unwrap().history;
        assert_eq!(history.len(), locket_core::model::MAX_REVISIONS);
        assert_eq!(history[0].item.secret.expose(), "v0");

        restore_revision(&mut vault, id, 0).unwrap();

        assert_eq!(
            vault.item(id).unwrap().secret.expose(),
            "v0",
            "a different revision came back"
        );
    }

    /// An item deleted elsewhere while its editor was open: saving the edit
    /// has nothing to land on, and must say so rather than report success.
    #[test]
    fn saving_an_edit_to_a_vanished_item_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = vault(&dir);
        let original = Item::new(ItemKind::Login, "Site").with_secret("old");
        let id = vault.add_item_default(original.clone());
        let mut editor = Editor::from_item(&original);
        vault.remove_item(id);

        editor.update(EditorMessage::Secret("new".into()));
        let Outcome::Save { id, item } = editor.update(EditorMessage::Save) else {
            panic!("the editor did not save");
        };
        assert!(
            apply_edit(&mut vault, id, *item, Some(original.modified)).is_err(),
            "an edit to a deleted item was accepted"
        );
    }

    /// Another application replaced the password while the editor was open
    /// on the item's name: saving the stale draft must not silently put the
    /// old password back.
    #[test]
    fn a_draft_older_than_the_item_is_not_applied_silently() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = vault(&dir);
        let id = vault.add_item_default(Item::new(ItemKind::Login, "Site").with_secret("old"));
        let mut editor = Editor::from_item(vault.item(id).unwrap());
        let changed = {
            let theirs = vault.item_mut(id).unwrap();
            theirs.secret = "theirs".into();
            theirs.modified += 1;
            theirs.modified
        };

        editor.update(EditorMessage::Label("Site (work)".into()));
        let Outcome::Save { id: target, item } = editor.update(EditorMessage::Save) else {
            panic!("the editor did not save");
        };
        assert_eq!(
            apply_edit(&mut vault, target, *item.clone(), editor.base_modified),
            Err(EditRefused::ChangedElsewhere(changed))
        );
        assert_eq!(vault.item(id).unwrap().secret.expose(), "theirs");

        // Told, and saving again: that is a decision, and it goes through.
        assert_eq!(apply_edit(&mut vault, target, *item, Some(changed)), Ok(()));
        assert_eq!(vault.item(id).unwrap().label, "Site (work)");
    }

    /// The trash's retention window is enforced when the vault is opened.
    /// Purged only in memory, the items stayed in the file — and came back on
    /// the next reload — until some unrelated edit happened to save.
    #[test]
    fn trash_purged_on_opening_is_written_back() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.vault");
        let mut vault = vault(&dir);
        let id = vault.add_item_default(Item::new(ItemKind::Login, "Old"));
        vault.trash_item(id).unwrap();
        vault.data_mut().trash[0].deleted = 1;
        vault.save().unwrap();
        drop(vault);

        let mut opened = Vault::open(&path, "pw").unwrap();
        assert!(opened.data().trash.is_empty() && opened.is_dirty());
        assert!(persist_opening(&mut opened).unwrap());

        let reopened = Vault::open(&path, "pw").unwrap();
        assert!(
            !reopened.is_dirty(),
            "the purge never reached the file, so it ran again"
        );
    }

    /// Import, enrolment, a passphrase change and a kdbx export hold the
    /// vault on a worker. Locking meanwhile must not end with the vault back
    /// in a window that shows the unlock screen.
    #[test]
    fn a_vault_coming_back_from_a_worker_after_a_lock_is_dropped() {
        let (locked, open) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        assert!(readmit(Screen::Locked, Some(vault(&locked))).is_none());
        assert!(readmit(Screen::Browsing, Some(vault(&open))).is_some());
    }

    /// On Wayland the clipboard can be neither read nor written by a client
    /// without the keyboard, and after copying a password the window that
    /// has it is the one being pasted into. Not being able to look is not
    /// "somebody copied something else".
    #[test]
    fn an_unreadable_clipboard_is_retried_not_forgotten() {
        assert_eq!(
            clear_decision(None, Some("hunter2"), false),
            ClearDecision::RetryWhenFocused
        );
        assert_eq!(
            clear_decision(Some("hunter2"), Some("hunter2"), true),
            ClearDecision::Clear
        );
        assert_eq!(
            clear_decision(Some("mine"), Some("hunter2"), true),
            ClearDecision::Leave
        );
        // Focused and still nothing readable: an image, or an empty
        // clipboard — not ours either way.
        assert_eq!(
            clear_decision(None, Some("hunter2"), true),
            ClearDecision::Leave
        );
        assert_eq!(clear_decision(Some("x"), None, false), ClearDecision::Leave);
    }

    /// The window holds its own copy of the key, so a locked daemon did not
    /// lock it. Someone asking — the panel's "Lock now", another window —
    /// the screen locking and the machine suspending are all a person saying
    /// "lock"; the daemon's own idle timer is not, because work in this
    /// window is not use the daemon can see, and shutdown and errors are not
    /// about the person at all.
    #[test]
    fn the_window_locks_with_the_daemon_when_a_person_would_expect_it() {
        for reason in ["request", "session", "suspend"] {
            assert!(follows_daemon_lock(reason), "{reason}");
        }
        for reason in ["idle", "shutdown", "error", "something new"] {
            assert!(!follows_daemon_lock(reason), "{reason}");
        }
    }

    /// Messages are cloned and can be logged with `{:?}`, and the import job
    /// travels to a worker thread. None of them may carry a passphrase or PIN
    /// in a form that prints, or that is left behind in freed memory.
    #[test]
    fn passphrases_do_not_show_in_debug_output() {
        let typed = "hunter2-passphrase";
        let shown = [
            format!("{:?}", Message::PassphraseChanged(typed.into())),
            format!("{:?}", Message::ConfirmChanged(typed.into())),
            format!("{:?}", Message::ExportKdbxPassphrase(typed.into())),
            format!("{:?}", Message::ExportKdbxConfirm(typed.into())),
            format!("{:?}", prompt::Message::PassphraseChanged(typed.into())),
            format!("{:?}", security::Message::PinChanged(typed.into())),
            format!("{:?}", security::Message::CurrentPassphrase(typed.into())),
            format!("{:?}", security::Message::NewPassphrase(typed.into())),
            format!("{:?}", security::Message::ConfirmPassphrase(typed.into())),
            format!(
                "{:?}",
                import::Message::DatabasePasswordChanged(typed.into())
            ),
            format!(
                "{:?}",
                import::Job::from(&import::Import {
                    database_password: typed.into(),
                    ..Default::default()
                })
            ),
        ];
        for text in shown {
            assert!(!text.contains(typed), "printed: {text}");
        }
    }

    /// The window unlocking or locking says nothing about the daemon unless
    /// the daemon was told and answered. A refusal leaves every libsecret
    /// application seeing a different state from the window, and that has
    /// to be said; no daemon at all is a supported setup and is not.
    #[test]
    fn a_daemon_that_refused_is_reported_and_a_missing_one_is_not() {
        use daemon::Reply;
        for asked in [DaemonAsked::Unlock, DaemonAsked::Lock] {
            assert!(daemon_notice(asked, Reply::Refused).is_some(), "{asked:?}");
            assert!(daemon_notice(asked, Reply::NoDaemon).is_none(), "{asked:?}");
        }
        assert!(daemon_notice(DaemonAsked::Unlock, Reply::Done).is_some());
        assert!(daemon_notice(DaemonAsked::Lock, Reply::Done).is_none());
    }

    /// An empty report reads as "Nothing to report: passwords look strong,
    /// unique and current". A worker that died has not looked at anything.
    #[test]
    fn a_health_worker_that_died_is_not_reported_as_a_clean_vault() {
        assert!(matches!(
            health_outcome::<&str>(Err("the worker panicked")),
            Message::HealthFailed(_)
        ));
        assert!(matches!(
            health_outcome::<&str>(Ok(Default::default())),
            Message::HealthReady(_)
        ));
    }

    /// An attachment is at most 10 MiB; a larger file is refused before it
    /// is read into memory, not after.
    #[tokio::test]
    async fn an_oversized_file_is_refused_before_it_is_read() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("disk.img");
        let file = std::fs::File::create(&path).unwrap();
        file.set_len(locket_core::model::MAX_ATTACHMENT_BYTES as u64 + 1)
            .unwrap();
        assert!(read_attachment(&path).await.is_err());

        std::fs::write(&path, b"small").unwrap();
        assert_eq!(read_attachment(&path).await.unwrap(), b"small");
    }

    /// Copy A, then B ten seconds later: A's timer must leave B alone, or B
    /// is gone twenty seconds before the toast said it would be.
    #[test]
    fn an_older_timer_does_not_clear_a_newer_copy() {
        assert!(!timer_is_current(1, 2));
        assert!(timer_is_current(2, 2));
    }

    /// Refusing needs a round trip to the daemon; ending the process first
    /// would drop it, leaving the application that asked to wait out the
    /// daemon's two-minute timeout.
    #[test]
    fn turning_the_dialog_down_refuses_before_the_process_ends() {
        for only_window in [true, false] {
            let steps = dismissal(only_window);
            let refuse = steps.iter().position(|s| *s == Dismissal::Refuse);
            assert!(refuse.is_some(), "{steps:?} never refuses");
            if let Some(exit) = steps.iter().position(|s| *s == Dismissal::Exit) {
                assert!(refuse < Some(exit), "{steps:?} exits before refusing");
            }
            assert_eq!(steps.contains(&Dismissal::Exit), only_window);
        }
    }

    /// Locking drops the vault; this is everything else that came out of it
    /// or was typed next to it, and in-flight work that would act on it.
    #[test]
    fn locking_forgets_everything_the_open_vault_put_on_screen() {
        let mut selected = Some(Uuid::nil());
        let mut revealed = HashSet::from(["__secret".to_owned()]);
        let mut qr = Some((
            "totp".to_owned(),
            widget::qr_code::Data::new("otpauth://totp/x?secret=JBSWY3DP").unwrap(),
        ));
        let mut search = "bank".to_owned();
        let mut editor = Some(Editor::from_item(
            &Item::new(ItemKind::Login, "Bank").with_secret("hunter2"),
        ));
        let mut import = Some(import::Import {
            database_password: "kdbx pass".into(),
            ..Default::default()
        });
        let mut export = ExportFlow {
            pending: Some(ExportFormat::Kdbx),
            kdbx_passphrase: "export pass".into(),
            kdbx_confirm: "export pass".into(),
            error: None,
        };
        let mut security = Security {
            pin: "1234".into(),
            current: "old".into(),
            new1: "new".into(),
            new2: "new".into(),
            busy: Some(security::Factor::SecurityKey),
            ..Default::default()
        };
        let mut health = Some(locket_core::health::HealthReport::default());
        let mut breaches = Some(Ok(vec![(Uuid::nil(), 3)]));
        let mut checking_breaches = true;
        let mut breach_check = Some(cosmic::iced::Task::<()>::none().abortable().1);
        let wanted = Arc::new(AtomicBool::new(true));
        let mut autotype = Some(wanted.clone());
        let mut pending_delete = Some(Uuid::nil());
        let mut pending_purge = Some(PurgeTarget::All);
        let mut pending_forget = Some(Uuid::nil());

        Exposed {
            selected: &mut selected,
            revealed: &mut revealed,
            qr: &mut qr,
            search: &mut search,
            editor: &mut editor,
            import: &mut import,
            export: &mut export,
            security: &mut security,
            health: &mut health,
            breaches: &mut breaches,
            checking_breaches: &mut checking_breaches,
            breach_check: &mut breach_check,
            autotype: &mut autotype,
            pending_delete: &mut pending_delete,
            pending_purge: &mut pending_purge,
            pending_forget: &mut pending_forget,
        }
        .forget();

        assert!(selected.is_none() && revealed.is_empty() && qr.is_none() && search.is_empty());
        assert!(editor.is_none(), "an editor draft survived the lock");
        assert!(import.is_none(), "the import form survived the lock");
        assert!(
            export.pending.is_none()
                && export.kdbx_passphrase.is_empty()
                && export.kdbx_confirm.is_empty(),
            "the export passphrase survived the lock"
        );
        assert!(
            security.pin.is_empty()
                && security.current.is_empty()
                && security.new1.is_empty()
                && security.new2.is_empty(),
            "the security form survived the lock"
        );
        // A worker still holds the vault; its completion clears this.
        assert_eq!(security.busy, Some(security::Factor::SecurityKey));
        assert!(health.is_none() && breaches.is_none() && !checking_breaches);
        assert!(breach_check.is_none(), "the breach check kept running");
        assert!(autotype.is_none() && !wanted.load(Ordering::SeqCst));
        assert!(pending_delete.is_none() && pending_purge.is_none() && pending_forget.is_none());
    }

    /// libcosmic pads its nav slot whenever its own nav state is on, so that
    /// state is off while the sidebar is hidden (locked, editing) and back on
    /// after it, and a sidebar the user collapsed stays collapsed.
    ///
    /// The state is set directly rather than through messages that also close
    /// the context drawer: that re-measures a `Core::default()` window, whose
    /// width is 0, as condensed, and a condensed window is not restored.
    #[test]
    fn the_nav_state_follows_the_sidebar_and_keeps_a_collapse() {
        let dir = tempfile::tempdir().unwrap();
        let (mut app, _) = <App as cosmic::Application>::init(
            Core::default(),
            Flags::new(dir.path().join("v.vault"), false),
        );
        assert_eq!(app.screen, Screen::Locked);
        assert!(!app.core.nav_bar_active());

        app.screen = Screen::Browsing;
        let _ = app.update_title();
        assert!(app.core.nav_bar_active());

        app.editor = Some(Editor::new(ItemKind::Login));
        let _ = app.update_title();
        assert!(!app.core.nav_bar_active());
        let _ = cosmic::Application::on_escape(&mut app);
        assert!(app.editor.is_none());
        assert!(app.core.nav_bar_active());

        app.core.nav_bar_toggle();
        app.screen = Screen::Locked;
        let _ = app.update_title();
        app.screen = Screen::Browsing;
        let _ = app.update_title();
        assert!(!app.core.nav_bar_active());
    }
}
