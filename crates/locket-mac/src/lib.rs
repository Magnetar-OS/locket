//! The part of locket's macOS app that holds the vault.
//!
//! The app is Swift and owns everything a person sees; this library is linked
//! into it and owns everything secret. [`engine`] keeps the open vault and
//! answers the browser extension, [`socket`] is how the extension's native
//! host reaches it, [`sync`] exchanges its file with a
//! sync server when somebody signed in to one, and [`ffi`] is the C interface the Swift side calls.
//!
//! The socket carries questions *to* the vault and never the person's answers:
//! a dialog is put up by this process and answered in this process, so another
//! program that can open the socket can ask for a password and cannot allow
//! itself one.

pub mod browsers;
pub mod engine;
pub mod ffi;
pub mod socket;
pub mod sync;
