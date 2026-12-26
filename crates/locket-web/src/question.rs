use serde::{Deserialize, Serialize};

/// One use of a secret that needs a person's yes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Question {
    /// Sign with the SSH key known by this comment.
    Signing { key: String },
    /// Hand the password of the entry labelled `entry` to the browser, to type
    /// into a page on `site`.
    Fill { site: String, entry: String },
    /// Make a passkey for this account on `site` and keep it in the vault.
    PasskeyCreate { site: String, account: String },
    /// Sign in to `site` with the passkey of one of these accounts. The answer
    /// says which.
    PasskeyUse { site: String, accounts: Vec<String> },
    /// Hand out the current one-time code of the entry labelled `entry`.
    Code { entry: String },
}
