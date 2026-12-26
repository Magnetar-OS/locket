//! The C interface the Swift app calls. `macos/Sources/CLocket/locket.h` is
//! the other half; keep the two together.
//!
//! Text is NUL-terminated UTF-8. A string returned from here is freed with
//! [`locket_string_free`]; one passed in stays the caller's. Calls that can
//! fail return the reason, or null when they worked.

use std::ffi::{CStr, CString, c_char, c_void};
use std::path::PathBuf;
use std::sync::Arc;

use locket_web::{Question, display_safe};
use zeroize::Zeroizing;

use crate::browsers;
use crate::engine::{Engine, IDLE_LIMIT};
use crate::socket;
use crate::sync::Sync;

/// Puts a question, as JSON, to the person. Returns which of its choices they
/// allowed, or a negative number for no. Called from threads of this library.
pub type Ask = unsafe extern "C" fn(context: *mut c_void, question: *const c_char) -> i32;

/// What the app holds on to.
pub struct Handle {
    engine: Arc<Engine>,
    sync: Sync,
}

struct Context(*mut c_void);
// SAFETY: the pointer is only ever handed back to the app's own callback,
// which `locket_start` requires to be callable from any thread.
unsafe impl Send for Context {}
// SAFETY: as above.
unsafe impl std::marker::Sync for Context {}

impl Context {
    fn get(&self) -> *mut c_void {
        self.0
    }
}

/// Start answering browsers for the vault at `vault_path`, which need not
/// exist yet. On failure returns null, with the reason in `error`.
///
/// # Safety
///
/// `vault_path` is a valid C string, `error` a valid place for a pointer, and
/// `ask` may be called with `context` from any thread for as long as the
/// process lives.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn locket_start(
    vault_path: *const c_char,
    ask: Ask,
    context: *mut c_void,
    error: *mut *mut c_char,
) -> *mut Handle {
    let context = Context(context);
    let put = move |question: &Question| {
        let json = serde_json::to_string(&shown(question)).ok()?;
        let json = CString::new(json).ok()?;
        // SAFETY: the caller promised that `ask` can be called with `context`.
        let answer = unsafe { ask(context.get(), json.as_ptr()) };
        usize::try_from(answer).ok()
    };
    // SAFETY: the caller passed a valid C string.
    let started = unsafe { text(vault_path) }.and_then(|path| {
        let engine = Arc::new(Engine::new(PathBuf::from(path), Box::new(put)));
        let socket = socket::path().ok_or("this user has no home folder")?;
        socket::serve(&socket, engine.clone()).map_err(|e| e.to_string())?;
        // Beside the socket: this machine's, and never in the vault's folder.
        let sync = Sync::new(engine.clone(), socket.with_file_name("sync.json"))?;
        Ok(Handle { engine, sync })
    });
    match started {
        Ok(handle) => Box::into_raw(Box::new(handle)),
        Err(reason) => {
            // SAFETY: the caller passed a valid place for a pointer.
            unsafe { *error = give(reason) };
            std::ptr::null_mut()
        }
    }
}

/// Whether the vault is open.
///
/// # Safety
///
/// `handle` came from [`locket_start`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn locket_is_unlocked(handle: *const Handle) -> bool {
    // SAFETY: the caller passed a live handle, and handles are never freed.
    unsafe { &*handle }.engine.is_unlocked()
}

/// Open the vault. Takes as long as Argon2id does.
///
/// # Safety
///
/// `handle` came from [`locket_start`], and `passphrase` points at `length`
/// readable bytes. They are not wiped here; the caller does that.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn locket_unlock(
    handle: *const Handle,
    passphrase: *const u8,
    length: usize,
) -> *mut c_char {
    // SAFETY: as the caller promised.
    let (engine, passphrase) = unsafe { (&(*handle).engine, secret(passphrase, length)) };
    outcome(passphrase.and_then(|p| engine.unlock(&p).map_err(|e| e.to_string())))
}

/// Make a new vault under this passphrase, and leave it open.
///
/// # Safety
///
/// As [`locket_unlock`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn locket_create(
    handle: *const Handle,
    passphrase: *const u8,
    length: usize,
) -> *mut c_char {
    // SAFETY: as the caller promised.
    let (engine, passphrase) = unsafe { (&(*handle).engine, secret(passphrase, length)) };
    outcome(passphrase.and_then(|p| engine.create(&p).map_err(|e| e.to_string())))
}

/// Drop the key.
///
/// # Safety
///
/// `handle` came from [`locket_start`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn locket_lock(handle: *const Handle) {
    // SAFETY: as the caller promised.
    unsafe { &*handle }.engine.lock();
}

/// To be called every few seconds. See [`Engine::tick`].
///
/// # Safety
///
/// `handle` came from [`locket_start`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn locket_tick(handle: *const Handle) -> *mut c_char {
    // SAFETY: as the caller promised.
    let engine = unsafe { &(*handle).engine };
    outcome(engine.tick(IDLE_LIMIT).map_err(|e| e.to_string()))
}

/// Let the extension in this Mac's browsers reach the app. `host` is the
/// program they start, `extension` the folder the extension is loaded from,
/// and `other_id` the id of one loaded from elsewhere, or empty. Returns the
/// browsers that were set up, one to a line; empty when none was found, and
/// null with the reason in `error` when it did not work.
///
/// # Safety
///
/// The first three are valid C strings, `error` a valid place for a pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn locket_set_up_browsers(
    host: *const c_char,
    extension: *const c_char,
    other_id: *const c_char,
    error: *mut *mut c_char,
) -> *mut c_char {
    // SAFETY: the caller passed valid C strings.
    let given = unsafe { (text(host), text(extension), text(other_id)) };
    let set_up = || {
        let (host, extension, other_id) = (given.0?, given.1?, given.2?);
        let home = std::env::home_dir().ok_or("this user has no home folder")?;
        browsers::set_up(&home, &host, &extension, &other_id)
    };
    match set_up() {
        Ok(names) => give(names.join("\n")),
        Err(reason) => {
            // SAFETY: the caller passed a valid place for a pointer.
            unsafe { *error = give(reason) };
            std::ptr::null_mut()
        }
    }
}

/// The sync server this Mac is signed in to, or null.
///
/// # Safety
///
/// `handle` came from [`locket_start`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn locket_sync_server(handle: *const Handle) -> *mut c_char {
    // SAFETY: as the caller promised.
    match unsafe { &(*handle).sync }.server() {
        Some(server) => give(server),
        None => std::ptr::null_mut(),
    }
}

/// Start signing in to `server`. Returns the code to show and, on the next
/// line, the page to open; null with the reason in `error` when it failed.
///
/// # Safety
///
/// `handle` came from [`locket_start`], `server` is a valid C string and
/// `error` a valid place for a pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn locket_sync_begin(
    handle: *const Handle,
    server: *const c_char,
    error: *mut *mut c_char,
) -> *mut c_char {
    // SAFETY: as the caller promised.
    let (sync, server) = unsafe { (&(*handle).sync, text(server)) };
    match server.and_then(|server| sync.begin(&server)) {
        Ok((code, page)) => give(format!("{code}\n{page}")),
        Err(reason) => {
            // SAFETY: the caller passed a valid place for a pointer.
            unsafe { *error = give(reason) };
            std::ptr::null_mut()
        }
    }
}

/// Wait until the code [`locket_sync_begin`] gave is approved, for as long as
/// it is good or until [`locket_sync_cancel`].
///
/// # Safety
///
/// `handle` came from [`locket_start`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn locket_sync_finish(handle: *const Handle) -> *mut c_char {
    // SAFETY: as the caller promised.
    outcome(unsafe { &(*handle).sync }.finish())
}

/// Stop waiting for a code to be approved.
///
/// # Safety
///
/// `handle` came from [`locket_start`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn locket_sync_cancel(handle: *const Handle) {
    // SAFETY: as the caller promised.
    unsafe { &(*handle).sync }.cancel();
}

/// Sync once, if this Mac is signed in anywhere. Takes as long as the network.
///
/// # Safety
///
/// `handle` came from [`locket_start`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn locket_sync_run(handle: *const Handle) -> *mut c_char {
    // SAFETY: as the caller promised.
    outcome(unsafe { &(*handle).sync }.run())
}

/// Sign out of the sync server. The vault stays, here and there.
///
/// # Safety
///
/// `handle` came from [`locket_start`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn locket_sync_sign_out(handle: *const Handle) -> *mut c_char {
    // SAFETY: as the caller promised.
    outcome(unsafe { &(*handle).sync }.sign_out())
}

/// Free a string this library returned. Null is fine.
///
/// # Safety
///
/// `string` came from this library and has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn locket_string_free(string: *mut c_char) {
    if !string.is_null() {
        // SAFETY: it came from `CString::into_raw`, in `give`.
        drop(unsafe { CString::from_raw(string) });
    }
}

/// The question with every name in it fit to be shown.
fn shown(question: &Question) -> Question {
    match question {
        Question::Signing { key } => Question::Signing {
            key: display_safe(key),
        },
        Question::Fill { site, entry } => Question::Fill {
            site: display_safe(site),
            entry: display_safe(entry),
        },
        Question::PasskeyCreate { site, account } => Question::PasskeyCreate {
            site: display_safe(site),
            account: display_safe(account),
        },
        Question::PasskeyUse { site, accounts } => Question::PasskeyUse {
            site: display_safe(site),
            accounts: accounts.iter().map(|a| display_safe(a)).collect(),
        },
        Question::Code { entry } => Question::Code {
            entry: display_safe(entry),
        },
    }
}

/// # Safety
///
/// `text` is a valid C string.
unsafe fn text(text: *const c_char) -> Result<String, String> {
    // SAFETY: as the caller promised.
    unsafe { CStr::from_ptr(text) }
        .to_str()
        .map(str::to_owned)
        .map_err(|_| "not UTF-8 text".into())
}

/// # Safety
///
/// `bytes` points at `length` readable bytes.
unsafe fn secret(bytes: *const u8, length: usize) -> Result<Zeroizing<String>, String> {
    if length == 0 {
        return Ok(Zeroizing::new(String::new()));
    }
    // SAFETY: as the caller promised.
    let bytes = unsafe { std::slice::from_raw_parts(bytes, length) };
    std::str::from_utf8(bytes)
        .map(|text| Zeroizing::new(text.to_owned()))
        .map_err(|_| "the passphrase is not UTF-8 text".into())
}

fn outcome(result: Result<(), String>) -> *mut c_char {
    result.map_or_else(give, |()| std::ptr::null_mut())
}

fn give(text: String) -> *mut c_char {
    // A NUL inside a message would end it early anyway.
    CString::new(text.replace('\0', " "))
        .unwrap_or_default()
        .into_raw()
}
