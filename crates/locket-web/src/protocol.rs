//! Chrome/Firefox native messaging framing and message types.
//!
//! The transport is trivial — a 32-bit **native-endian** length followed by
//! UTF-8 JSON — and both browsers cap a message at 1 MiB. The interesting part
//! is the message design, which is shaped by one assumption:
//!
//! **A browser extension is not trusted.** It runs alongside every page you
//! visit and is one supply-chain compromise away from hostile. So the host
//! never exposes the vault wholesale:
//!
//! * `Search` returns *metadata only* — labels and usernames, never a
//!   password — for entries matching the origin the caller names. The host
//!   has no view of the browser's tabs, so "the origin the caller names" is
//!   whatever the extension says: a hostile extension can list the labels
//!   and usernames saved for any site it cares to ask about.
//! * `Get` returns exactly one secret, and only after the person at the
//!   keyboard allowed it in a dialog of locket's own that names the entry and
//!   the site. The extension cannot answer that dialog; it can only ask.
//! * `PasskeyCreate` and `PasskeyGet` are relayed to the daemon, which checks
//!   the site, asks the person in the same way, and signs. No private key
//!   comes back through here.
//! * Nothing unlocks the vault. A locked vault answers `Locked` and stops;
//!   the passphrase is typed into locket's own window, never a web page.

use crate::passkey::{CreateRequest, GetRequest, Outcome};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

/// Cap on a single message, in either direction.
///
/// The browser's limits are asymmetric: 1 MB from host to browser, 64 MiB from
/// browser to host. One cap of 1 MiB satisfies the binding direction and is
/// far more than a credential lookup needs, so an oversized request is refused
/// rather than allocated for.
pub const MAX_MESSAGE_LEN: usize = 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("message of {0} bytes exceeds the 1 MiB native messaging limit")]
    TooLarge(usize),
    #[error("malformed message: {0}")]
    Malformed(String),
    #[error("{0}")]
    Io(#[from] std::io::Error),
}

/// What the extension asks for.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Request {
    /// Is a vault reachable, and is it unlocked?
    Status,
    /// Credentials whose stored URL matches this origin. Metadata only.
    Search { url: String },
    /// One secret, by an id previously returned from `Search`.
    ///
    /// `url` is the page the secret is about to be typed into, and the host
    /// checks the item against it before releasing anything. Without that the
    /// id alone would be the whole authorisation: a tab that navigated between
    /// the search and the click would be filled with another site's password,
    /// which is the exact failure autofill is supposed to prevent.
    ///
    /// Then it asks the person, in locket's own dialog, and answers `Refused`
    /// unless they allow it: `url` comes from the extension, so the origin
    /// check cannot stop an extension that is itself hostile.
    Get { id: String, url: String },
    /// Store a credential the user just submitted, after they confirmed the
    /// save in the popup.
    ///
    /// Writing is deliberately less guarded than reading — a hostile
    /// extension gains nothing by *adding* secrets, and an update files the
    /// value it replaces into the item's history, so even a poisoned write
    /// is recoverable. The one rule enforced here: an update only lands on
    /// an item already saved for this origin and username, so a write can
    /// never silently retarget some other site's credential.
    Save {
        url: String,
        username: String,
        password: String,
    },
    /// Make a passkey for a site.
    PasskeyCreate { request: CreateRequest },
    /// Sign in to a site with a passkey.
    PasskeyGet { request: GetRequest },
}

/// What the host answers.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Response {
    Status {
        unlocked: bool,
        daemon: bool,
    },
    /// Deliberately carries no passwords.
    Matches {
        items: Vec<Match>,
    },
    Secret {
        id: String,
        password: String,
    },
    /// The save landed; `updated` says whether an existing entry was
    /// changed (its old value now in history) rather than a new one made.
    Saved {
        updated: bool,
    },
    /// The entry saved for this origin and username already holds exactly
    /// this password; nothing was written.
    Unchanged,
    /// How a passkey request ended.
    Passkey {
        result: Outcome,
    },
    /// The vault is locked; the user must unlock in locket itself.
    Locked,
    /// The person did not allow the secret out: refused, or did not answer.
    Refused,
    Error {
        message: String,
    },
}

/// One candidate credential, without its secret.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Match {
    pub id: String,
    pub label: String,
    pub username: String,
    pub url: String,
}

/// Read one framed message from `reader`: a [`Request`] from the browser, or
/// a [`Response`] where a host passes requests on.
///
/// Returns `Ok(None)` at clean EOF, which is how the browser says "the
/// extension went away" and is not an error.
pub fn read_message<M: DeserializeOwned>(
    reader: &mut impl std::io::Read,
) -> Result<Option<M>, Error> {
    let mut len = [0u8; 4];
    match reader.read_exact(&mut len) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(Error::Io(e)),
    }

    // Native endianness, per the native messaging specification — not network
    // byte order, which is the easy mistake here.
    let len = u32::from_ne_bytes(len) as usize;
    if len > MAX_MESSAGE_LEN {
        return Err(Error::TooLarge(len));
    }

    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf)?;
    serde_json::from_slice(&buf)
        .map(Some)
        .map_err(|e| Error::Malformed(e.to_string()))
}

/// Frame and write one message.
pub fn write_message(
    writer: &mut impl std::io::Write,
    message: &impl Serialize,
) -> Result<(), Error> {
    let body = serde_json::to_vec(message).map_err(|e| Error::Malformed(e.to_string()))?;
    if body.len() > MAX_MESSAGE_LEN {
        return Err(Error::TooLarge(body.len()));
    }
    writer.write_all(&(body.len() as u32).to_ne_bytes())?;
    writer.write_all(&body)?;
    writer.flush()?;
    Ok(())
}

/// Reduce a URL to the host used for matching.
///
/// `www.` is dropped so a credential saved on `www.example.com` still matches
/// `example.com`; anything unparseable falls back to the raw string so a bare
/// hostname works too.
///
/// Only text that does not parse falls back. A URL that parses without a
/// host (`data:`, `file:`, `about:`) has no origin and yields `""`: its text
/// is the page's own, and `data:text/html,….example.com` would otherwise end
/// in `.example.com` and pass [`origin_matches`].
pub fn origin_of(url: &str) -> String {
    let host = match url::Url::parse(url) {
        Ok(parsed) => match parsed.host_str() {
            Some(host) => host.to_owned(),
            None => return String::new(),
        },
        Err(_) => url.trim().to_owned(),
    };
    host.strip_prefix("www.").unwrap_or(&host).to_lowercase()
}

/// The scheme of a URL, when it is one; a bare hostname has none.
fn scheme_of(url: &str) -> Option<String> {
    url::Url::parse(url)
        .ok()
        .filter(|u| u.host_str().is_some())
        .map(|u| u.scheme().to_owned())
}

/// Whether a stored credential belongs to the origin being asked about.
///
/// Matching is on registrable-ish suffix boundaries: `mail.example.com`
/// matches a credential for `example.com`, but `notexample.com` must not, and
/// `example.com.evil.test` must not either. Getting this wrong is how a
/// password manager hands credentials to a lookalike domain.
pub fn origin_matches(stored: &str, requested: &str) -> bool {
    // A credential saved from an `https://` page is not typed into the
    // plain-`http://` page of the same host, where anyone on the path can
    // read the form. The other way round is an upgrade, and fine.
    if scheme_of(stored).as_deref() == Some("https")
        && scheme_of(requested).as_deref() == Some("http")
    {
        return false;
    }
    let stored = origin_of(stored);
    let requested = origin_of(requested);
    if stored.is_empty() || requested.is_empty() {
        return false;
    }
    if stored == requested {
        return true;
    }
    // Only accept the request being a subdomain of what was stored.
    requested.ends_with(&format!(".{stored}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn framing_roundtrips() {
        let mut buf = Vec::new();
        write_message(
            &mut buf,
            &Response::Status {
                unlocked: true,
                daemon: true,
            },
        )
        .unwrap();

        // The length prefix is native-endian, not big-endian.
        let len = u32::from_ne_bytes(buf[..4].try_into().unwrap()) as usize;
        assert_eq!(len, buf.len() - 4);

        let request = serde_json::to_vec(&Request::Status).unwrap();
        let mut framed = Vec::new();
        framed.extend_from_slice(&(request.len() as u32).to_ne_bytes());
        framed.extend_from_slice(&request);
        let mut cursor = std::io::Cursor::new(framed);
        assert_eq!(
            read_message::<Request>(&mut cursor).unwrap(),
            Some(Request::Status)
        );
    }

    #[test]
    fn clean_eof_is_not_an_error() {
        let mut empty = std::io::Cursor::new(Vec::new());
        assert_eq!(read_message::<Request>(&mut empty).unwrap(), None);
    }

    #[test]
    fn an_oversized_length_is_refused_before_allocating() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&(MAX_MESSAGE_LEN as u32 + 1).to_ne_bytes());
        let mut cursor = std::io::Cursor::new(buf);
        assert!(matches!(
            read_message::<Request>(&mut cursor),
            Err(Error::TooLarge(_))
        ));
    }

    #[test]
    fn garbage_json_is_reported_not_panicked_on() {
        let body = b"{not json";
        let mut buf = Vec::new();
        buf.extend_from_slice(&(body.len() as u32).to_ne_bytes());
        buf.extend_from_slice(body);
        let mut cursor = std::io::Cursor::new(buf);
        assert!(matches!(
            read_message::<Request>(&mut cursor),
            Err(Error::Malformed(_))
        ));
    }

    #[test]
    fn requests_parse_from_the_wire_shape_the_extension_sends() {
        let search: Request =
            serde_json::from_str(r#"{"type":"search","url":"https://github.com/login"}"#).unwrap();
        assert_eq!(
            search,
            Request::Search {
                url: "https://github.com/login".into()
            }
        );
        let get: Request =
            serde_json::from_str(r#"{"type":"get","id":"abc","url":"https://github.com/"}"#)
                .unwrap();
        assert_eq!(
            get,
            Request::Get {
                id: "abc".into(),
                url: "https://github.com/".into()
            }
        );
    }

    #[test]
    fn origin_extraction_handles_the_shapes_pages_send() {
        assert_eq!(
            origin_of("https://www.example.com/login?next=1"),
            "example.com"
        );
        assert_eq!(origin_of("http://Example.COM:8443/"), "example.com");
        assert_eq!(origin_of("example.com"), "example.com");
        assert_eq!(origin_of(""), "");
    }

    #[test]
    fn subdomains_match_but_lookalikes_do_not() {
        assert!(origin_matches("example.com", "example.com"));
        assert!(origin_matches(
            "https://example.com",
            "https://mail.example.com/x"
        ));

        // The attacks this guards against.
        assert!(!origin_matches("example.com", "notexample.com"));
        assert!(!origin_matches("example.com", "example.com.evil.test"));
        assert!(!origin_matches("example.com", "evil.test"));
        // And the reverse direction: a credential for a subdomain must not
        // leak to the parent.
        assert!(!origin_matches("mail.example.com", "example.com"));
        assert!(!origin_matches("", "example.com"));
    }

    /// A credential saved on the secure page does not go to the insecure one.
    #[test]
    fn an_https_credential_is_not_offered_to_an_http_page() {
        assert!(!origin_matches(
            "https://example.com",
            "http://example.com/login"
        ));
        assert!(origin_matches(
            "http://example.com",
            "https://example.com/login"
        ));
        assert!(origin_matches("example.com", "http://example.com/login"));
        assert!(origin_matches(
            "https://example.com",
            "https://example.com/login"
        ));
    }

    /// A URL that parses but has no host — `data:`, `file:` — names no
    /// origin. Treating its text as a hostname would run the suffix check
    /// over characters the page chose.
    #[test]
    fn a_page_without_a_host_matches_nothing() {
        assert!(!origin_matches(
            "example.com",
            "data:text/html,<form>login</form>.example.com"
        ));
        assert!(!origin_matches(
            "example.com",
            "file:///tmp/login.example.com"
        ));
        assert_eq!(origin_of("data:text/html,x.example.com"), "");
    }

    #[test]
    fn a_get_request_names_the_page_the_secret_is_going_into() {
        // The id is not the authorisation; the origin at release time is.
        let json = r#"{"type":"get","id":"/org/freedesktop/secrets/collection/c1/i2","url":"https://example.com/login"}"#;
        match serde_json::from_str::<Request>(json).unwrap() {
            Request::Get { id, url } => {
                assert!(id.ends_with("/i2"));
                assert_eq!(url, "https://example.com/login");
            }
            other => panic!("parsed as {other:?}"),
        }
    }

    #[test]
    fn a_get_without_an_origin_is_rejected_outright() {
        // An older extension that omits it must fail loudly rather than be
        // served a secret with no origin check at all.
        let json = r#"{"type":"get","id":"/org/freedesktop/secrets/collection/c1/i2"}"#;
        assert!(serde_json::from_str::<Request>(json).is_err());
    }

    #[test]
    fn a_save_request_parses_from_the_wire_shape_the_extension_sends() {
        let json = r#"{"type":"save","url":"https://example.com/login","username":"ada","password":"hunter2"}"#;
        assert_eq!(
            serde_json::from_str::<Request>(json).unwrap(),
            Request::Save {
                url: "https://example.com/login".into(),
                username: "ada".into(),
                password: "hunter2".into(),
            }
        );
        // A save without a password is not a save.
        let missing = r#"{"type":"save","url":"https://example.com","username":"ada"}"#;
        assert!(serde_json::from_str::<Request>(missing).is_err());
    }

    #[test]
    fn a_match_carries_no_password() {
        // Compile-time-ish guarantee: serialising a Match must not produce a
        // password field, whatever else changes about the struct.
        let json = serde_json::to_string(&Match {
            id: "1".into(),
            label: "GitHub".into(),
            username: "ada".into(),
            url: "https://github.com".into(),
        })
        .unwrap();
        assert!(!json.contains("password"), "Match leaked a password field");
    }
}
