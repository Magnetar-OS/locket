//! What a web page may have from a vault, on every platform locket runs on.
//!
//! The browser extension is not trusted and neither is the page behind it, so
//! the rules here are the ones that hold whatever either of them claims. See
//! [`protocol`] for the messages, [`login`] for whose password is whose, and
//! [`passkey`] for WebAuthn.
//!
//! Nothing here talks to a person. An operation that needs their yes says so
//! with a [`Question`], and the platform puts it to them.

#![forbid(unsafe_code)]

pub mod login;
pub mod passkey;
pub mod protocol;
mod question;

pub use question::{Question, display_safe};
