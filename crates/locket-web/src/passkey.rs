//! Passkeys: WebAuthn credentials kept in the vault.
//!
//! The daemon is the authenticator. A browser extension relays what a page
//! asked for, through the native host and the process holding the vault, and
//! gets back a finished registration or assertion. The private key is made
//! here, signs here, and never crosses the bus.
//!
//! # What is trusted
//!
//! Not the caller. The origin is the extension's word, exactly as it is for a
//! password, so every ceremony is put to the person in locket's own dialog
//! naming the site. What the daemon does decide is that the credential fits
//! the origin it was asked for ([`Site::new`]), and the client data that gets
//! signed is composed here from that same origin: a signature made for one
//! site cannot say it was made for another.
//!
//! # How one is stored
//!
//! As a [`ItemKind::Login`] whose fields are named in
//! [`field_names`], not as an item kind of its own. The kind is a closed list
//! in the vault's JSON, and a release that does not know a kind cannot read a
//! vault holding one: an older locket on another machine would lose the whole
//! vault to one passkey. Unknown fields it simply shows.
//!
//! The fields are the credential. The [`attr::PASSKEY`] attribute only marks
//! the item for Secret Service clients that would otherwise take it for a
//! login with an empty password; any of them can write attributes, so nothing
//! here reads one.

use base64ct::{Base64UrlUnpadded, Encoding as _};
use locket_core::Vault;
use locket_core::model::{Field, FieldKind, Item, ItemKind, attr, field_names};
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{Signature, SigningKey};
use p256::pkcs8::{DecodePrivateKey as _, EncodePrivateKey as _, EncodePublicKey as _, LineEnding};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use uuid::Uuid;

use crate::Question;

/// COSE's number for ECDSA over P-256 with SHA-256, the one algorithm made
/// here and the one every relying party is told to accept.
const ES256: i64 = -7;

/// WebAuthn's own bound on a user handle.
const MAX_USER_HANDLE: usize = 64;

/// The longest name accepted from a page. They end up on a dialog's command
/// line and in the vault.
const MAX_NAME: usize = 256;

/// Present, verified, eligible for backup and backed up.
///
/// *Verified* stands on the vault being open, which took the passphrase or a
/// hardware factor, and on the person having just answered the dialog. The
/// backup flags are what a key in a file that can be copied and synced is.
const FLAGS: u8 = 0x01 | 0x04 | 0x08 | 0x10;
/// The authenticator data carries a new credential.
const FLAG_ATTESTED: u8 = 0x40;

/// `navigator.credentials.create()`, as the extension relays it. Binary values
/// are base64url without padding, here and in every type below.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateRequest {
    /// The page's origin, from the browser and not from the page.
    pub origin: String,
    pub rp_id: Option<String>,
    pub rp_name: String,
    pub user_id: String,
    pub user_name: String,
    pub challenge: String,
    /// COSE algorithm numbers the site accepts. Empty means the default set,
    /// which has ES256 in it.
    pub algorithms: Vec<i64>,
    /// Credentials the account already has.
    pub exclude: Vec<String>,
}

/// `navigator.credentials.get()`, as the extension relays it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GetRequest {
    pub origin: String,
    pub rp_id: Option<String>,
    pub challenge: String,
    /// The credentials the site will accept; empty means any it has.
    pub allow: Vec<String>,
}

/// How a ceremony ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum Outcome {
    Created {
        credential_id: String,
        client_data: String,
        authenticator_data: String,
        attestation_object: String,
        /// `SubjectPublicKeyInfo`, DER.
        public_key: String,
    },
    Asserted {
        credential_id: String,
        client_data: String,
        authenticator_data: String,
        signature: String,
        user_handle: String,
    },
    /// The vault holds nothing the site would accept.
    NoMatch,
    /// The account already has a passkey here.
    Excluded,
    /// The site accepts no algorithm locket signs with.
    Unsupported,
    /// The person said no, or did not answer.
    Refused,
    Locked,
    Invalid {
        message: String,
    },
}

impl Outcome {
    pub fn invalid(message: impl Into<String>) -> Self {
        Outcome::Invalid {
            message: message.into(),
        }
    }
}

/// An origin and the relying party it may act for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Site {
    origin: String,
    pub rp_id: String,
}

impl Site {
    /// Apply WebAuthn's rule: the relying party is the origin's host, or a
    /// parent of it that somebody could have registered. `example.com` may be
    /// claimed from `login.example.com`; `com` and `github.io` may not be
    /// claimed from anywhere under them, or every site there would share one
    /// passkey.
    pub fn new(origin: &str, rp_id: Option<&str>) -> Result<Self, String> {
        let url = url::Url::parse(origin).map_err(|e| format!("not an origin: {e}"))?;
        let Some(url::Host::Domain(host)) = url.host() else {
            return Err("passkeys need a site with a domain name".into());
        };
        let local = host == "localhost" || host.ends_with(".localhost");
        if !(url.scheme() == "https" || url.scheme() == "http" && local) {
            return Err("passkeys need a secure page".into());
        }
        let rp_id = match rp_id {
            None => host.to_owned(),
            Some(id) => match url::Host::parse(id) {
                Ok(url::Host::Domain(id)) => id,
                _ => return Err("the relying party is not a domain".into()),
            },
        };
        let is_suffix = psl::suffix_str(&rp_id).is_none_or(|suffix| suffix == rp_id);
        if host != rp_id && (is_suffix || !host.ends_with(&format!(".{rp_id}"))) {
            return Err("this page may not use passkeys for that site".into());
        }
        Ok(Self {
            origin: url.origin().ascii_serialization(),
            rp_id,
        })
    }

    /// The client data, in the member order WebAuthn fixes for verifiers that
    /// compare it as text.
    fn client_data(&self, ceremony: &str, challenge: &str) -> String {
        format!(
            r#"{{"type":"webauthn.{ceremony}","challenge":"{challenge}","origin":"{}","crossOrigin":false}}"#,
            self.origin
        )
    }

    /// `SHA-256(rp id) || flags || counter`. The counter stays at zero, which
    /// is how an authenticator says it does not count: one that did would
    /// rewrite the vault on every sign-in, and two synced copies would each
    /// look like a clone of the other.
    fn authenticator_data(&self, flags: u8) -> Vec<u8> {
        let mut data = Sha256::digest(self.rp_id.as_bytes()).to_vec();
        data.push(flags);
        data.extend([0; 4]);
        data
    }
}

/// A challenge, checked to be what it is spliced into the client data as.
fn challenge(encoded: &str) -> Result<&str, String> {
    decode(encoded)
        .filter(|raw| !raw.is_empty())
        .map(|_| encoded)
        .ok_or_else(|| "the challenge is malformed".into())
}

fn encode(raw: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(raw)
}

fn decode(encoded: &str) -> Option<Vec<u8>> {
    Base64UrlUnpadded::decode_vec(encoded).ok()
}

/// A registration that passed every check that needs no vault.
pub struct Registration {
    pub site: Site,
    client_data: String,
    request: CreateRequest,
}

impl Registration {
    pub fn new(request: CreateRequest) -> Result<Self, Outcome> {
        let site =
            Site::new(&request.origin, request.rp_id.as_deref()).map_err(Outcome::invalid)?;
        if !request.algorithms.is_empty() && !request.algorithms.contains(&ES256) {
            return Err(Outcome::Unsupported);
        }
        if !decode(&request.user_id).is_some_and(|id| (1..=MAX_USER_HANDLE).contains(&id.len())) {
            return Err(Outcome::invalid("the user handle is malformed"));
        }
        if request.user_name.len() > MAX_NAME || request.rp_name.len() > MAX_NAME {
            return Err(Outcome::invalid("the account or site name is too long"));
        }
        let client_data = site.client_data(
            "create",
            challenge(&request.challenge).map_err(Outcome::invalid)?,
        );
        Ok(Self {
            site,
            client_data,
            request,
        })
    }

    pub fn account(&self) -> &str {
        &self.request.user_name
    }

    /// Whether `passkey` is one the site said the account already has.
    pub fn excludes(&self, passkey: &Passkey<'_>) -> bool {
        passkey.rp_id == self.site.rp_id
            && self
                .request
                .exclude
                .iter()
                .any(|id| id == passkey.credential_id)
    }

    /// Whether `passkey` is this account's, and so replaced by the new one:
    /// an authenticator holds one per account and site.
    pub fn replaces(&self, passkey: &Passkey<'_>) -> bool {
        passkey.rp_id == self.site.rp_id && passkey.user_handle == self.request.user_id
    }

    /// What to ask before [`Registration::store`].
    pub fn question(&self) -> Question {
        Question::PasskeyCreate {
            site: self.site.rp_id.clone(),
            account: self.account().to_owned(),
        }
    }

    /// Make the passkey and put it in the vault, which the caller saves. Only
    /// after a yes to [`Registration::question`].
    pub fn store(&self, vault: &mut Vault) -> Result<Outcome, Outcome> {
        // Only after the yes: told sooner, a page could ask which accounts
        // this vault holds without anybody noticing.
        if passkeys(vault).any(|(_, p)| self.excludes(&p)) {
            return Err(Outcome::Excluded);
        }
        let replaced = passkeys(vault)
            .find(|(_, p)| self.replaces(p))
            .map(|(item, _)| item.id);
        let (item, outcome) = self.finish().map_err(Outcome::invalid)?;
        match replaced {
            // An edit, so the key it replaces is in the item's history.
            Some(id) => vault
                .edit_item(id, |existing| {
                    existing.attributes.extend(item.attributes);
                    for field in item.fields {
                        existing.set_field(field);
                    }
                })
                .map_err(|e| Outcome::invalid(e.to_string()))?,
            None => {
                vault.add_item_default(item);
            }
        }
        Ok(outcome)
    }

    /// Make the key: the item to store, and the answer for the site.
    pub fn finish(&self) -> Result<(Item, Outcome), String> {
        let mut id = [0u8; 32];
        getrandom::fill(&mut id).map_err(|e| e.to_string())?;
        let key = new_key()?;
        let pem = key
            .to_pkcs8_pem(LineEnding::LF)
            .map_err(|e| format!("could not encode the key: {e}"))?;
        let public_key = key
            .verifying_key()
            .to_public_key_der()
            .map_err(|e| format!("could not encode the public key: {e}"))?;

        let mut data = self.site.authenticator_data(FLAGS | FLAG_ATTESTED);
        // No attestation, so no model identifier either.
        data.extend([0; 16]);
        data.extend((id.len() as u16).to_be_bytes());
        data.extend(id);
        data.extend(cose_key(&key)?);

        let credential_id = encode(&id);
        let label = match self.request.rp_name.trim() {
            "" => self.site.rp_id.as_str(),
            name => name,
        };
        let item = Item::new(ItemKind::Login, label)
            .with_attribute(attr::PASSKEY, &credential_id)
            .with_field(Field::text(field_names::USERNAME, &self.request.user_name))
            .with_field(Field::new(
                field_names::URL,
                FieldKind::Url,
                &self.site.origin,
            ))
            .with_field(Field::text(field_names::PASSKEY_SITE, &self.site.rp_id))
            .with_field(Field::text(
                field_names::PASSKEY_CREDENTIAL_ID,
                &credential_id,
            ))
            .with_field(Field::text(
                field_names::PASSKEY_USER_HANDLE,
                &self.request.user_id,
            ))
            .with_field(Field::new(
                field_names::PASSKEY_PRIVATE_KEY,
                FieldKind::PrivateKey,
                pem.as_str(),
            ));
        let outcome = Outcome::Created {
            credential_id,
            client_data: encode(self.client_data.as_bytes()),
            attestation_object: encode(&attestation_object(&data)),
            authenticator_data: encode(&data),
            public_key: encode(public_key.as_bytes()),
        };
        Ok((item, outcome))
    }
}

/// An assertion that passed every check that needs no vault.
pub struct Assertion {
    pub site: Site,
    client_data: String,
    allow: Vec<String>,
}

impl Assertion {
    pub fn new(request: GetRequest) -> Result<Self, Outcome> {
        let site =
            Site::new(&request.origin, request.rp_id.as_deref()).map_err(Outcome::invalid)?;
        let client_data = site.client_data(
            "get",
            challenge(&request.challenge).map_err(Outcome::invalid)?,
        );
        Ok(Self {
            site,
            client_data,
            allow: request.allow,
        })
    }

    pub fn accepts(&self, passkey: &Passkey<'_>) -> bool {
        passkey.rp_id == self.site.rp_id
            && (self.allow.is_empty() || self.allow.iter().any(|id| id == passkey.credential_id))
    }

    /// The passkeys that would do, most recently changed first, and what to
    /// ask about them. The answer is a position in the list.
    pub fn candidates(&self, vault: &Vault) -> Result<(Vec<Uuid>, Question), Outcome> {
        let mut found: Vec<_> = passkeys(vault)
            .filter(|(_, p)| self.accepts(p))
            .map(|(item, _)| item)
            .collect();
        if found.is_empty() {
            return Err(Outcome::NoMatch);
        }
        found.sort_by_key(|item| std::cmp::Reverse(item.modified));
        let question = Question::PasskeyUse {
            site: self.site.rp_id.clone(),
            accounts: found.iter().map(|i| i.subtitle().to_owned()).collect(),
        };
        Ok((found.into_iter().map(|item| item.id).collect(), question))
    }

    /// Sign with the passkey the person chose from
    /// [`Assertion::candidates`].
    pub fn answer(&self, vault: &Vault, id: Uuid) -> Result<Outcome, Outcome> {
        let passkey = vault
            .item(id)
            .and_then(Passkey::of)
            .filter(|p| self.accepts(p))
            .ok_or(Outcome::NoMatch)?;
        self.sign(&passkey).map_err(Outcome::invalid)
    }

    pub fn sign(&self, passkey: &Passkey<'_>) -> Result<Outcome, String> {
        let key = SigningKey::from_pkcs8_pem(passkey.private_key)
            .map_err(|e| format!("the stored passkey is damaged: {e}"))?;
        let data = self.site.authenticator_data(FLAGS);
        let mut signed = data.clone();
        signed.extend(Sha256::digest(self.client_data.as_bytes()));
        let signature: Signature = key
            .try_sign(&signed)
            .map_err(|e| format!("could not sign: {e}"))?;
        Ok(Outcome::Asserted {
            credential_id: passkey.credential_id.to_owned(),
            client_data: encode(self.client_data.as_bytes()),
            authenticator_data: encode(&data),
            signature: encode(signature.to_der().as_bytes()),
            user_handle: passkey.user_handle.to_owned(),
        })
    }
}

/// The passkey an item holds.
pub struct Passkey<'a> {
    pub rp_id: &'a str,
    pub credential_id: &'a str,
    user_handle: &'a str,
    private_key: &'a str,
}

impl<'a> Passkey<'a> {
    /// `None` for an item that is not one.
    pub fn of(item: &'a Item) -> Option<Self> {
        Some(Self {
            rp_id: item.field_value(field_names::PASSKEY_SITE)?,
            credential_id: item.field_value(field_names::PASSKEY_CREDENTIAL_ID)?,
            user_handle: item.field_value(field_names::PASSKEY_USER_HANDLE)?,
            private_key: item.field_value(field_names::PASSKEY_PRIVATE_KEY)?,
        })
    }
}

/// Every passkey in the vault, with the item holding it.
fn passkeys(vault: &Vault) -> impl Iterator<Item = (&Item, Passkey<'_>)> {
    vault
        .data()
        .all_items()
        .filter_map(|(_, item)| Some((item, Passkey::of(item)?)))
}

fn new_key() -> Result<SigningKey, String> {
    let mut seed = zeroize::Zeroizing::new([0u8; 32]);
    loop {
        getrandom::fill(seed.as_mut_slice()).map_err(|e| e.to_string())?;
        // Refused only for zero and for values past the curve's order, about
        // one draw in four billion.
        if let Ok(key) = SigningKey::from_slice(seed.as_slice()) {
            return Ok(key);
        }
    }
}

/// The public key as COSE writes it: a CBOR map of key type EC2, algorithm
/// ES256, curve P-256 and the two coordinates.
fn cose_key(key: &SigningKey) -> Result<Vec<u8>, String> {
    let point = key.verifying_key().to_sec1_point(false);
    let (Some(x), Some(y)) = (point.x(), point.y()) else {
        return Err("the public key has no coordinates".into());
    };
    let mut cbor = vec![0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20];
    cbor.extend_from_slice(x);
    cbor.extend([0x22, 0x58, 0x20]);
    cbor.extend_from_slice(y);
    Ok(cbor)
}

/// `{"fmt": "none", "attStmt": {}, "authData": …}` in CBOR. The data is always
/// between 24 and 255 bytes long, so its length takes one byte.
fn attestation_object(data: &[u8]) -> Vec<u8> {
    let mut cbor = b"\xa3\x63fmt\x64none\x67attStmt\xa0\x68authData\x58".to_vec();
    cbor.push(data.len() as u8);
    cbor.extend_from_slice(data);
    cbor
}

#[cfg(test)]
mod tests {
    use super::*;

    fn site(origin: &str, rp_id: Option<&str>) -> Result<String, String> {
        Site::new(origin, rp_id).map(|s| s.rp_id)
    }

    #[test]
    fn a_page_may_claim_its_own_host_or_a_registrable_parent() {
        assert_eq!(site("https://example.com", None).unwrap(), "example.com");
        for origin in ["https://example.com", "https://login.example.com:8443"] {
            assert_eq!(site(origin, Some("example.com")).unwrap(), "example.com");
        }
        assert_eq!(site("http://localhost:8080", None).unwrap(), "localhost");
        // A site that *is* a public suffix may still use its own name.
        assert_eq!(
            site("https://github.io", Some("github.io")).unwrap(),
            "github.io"
        );
    }

    /// Each of these is another site's passkey being asked for.
    #[test]
    fn a_page_may_not_claim_another_site() {
        for (origin, rp_id) in [
            ("https://evil.test", "example.com"),
            ("https://notexample.com", "example.com"),
            ("https://example.com.evil.test", "example.com"),
            ("https://example.com", "login.example.com"),
            // Public suffixes: everyone under them would share one passkey.
            ("https://example.com", "com"),
            ("https://attacker.github.io", "github.io"),
            ("https://shop.co.uk", "co.uk"),
            ("https://example.com", ""),
        ] {
            assert!(site(origin, Some(rp_id)).is_err(), "{origin} got {rp_id}");
        }
    }

    #[test]
    fn insecure_and_nameless_origins_have_no_passkeys() {
        for origin in [
            "http://example.com",
            "https://192.0.2.1",
            "data:text/html,x",
            "file:///tmp/x.html",
            "null",
        ] {
            assert!(site(origin, None).is_err(), "{origin}");
        }
    }

    fn create() -> CreateRequest {
        CreateRequest {
            origin: "https://login.example.com".into(),
            rp_id: Some("example.com".into()),
            rp_name: "Example".into(),
            user_id: encode(b"user-1"),
            user_name: "ada".into(),
            challenge: encode(b"register me"),
            algorithms: vec![-257, ES256],
            exclude: Vec::new(),
        }
    }

    /// Check a registration and a sign-in the way a relying party does, from
    /// the bytes it would receive and nothing else.
    #[test]
    fn a_relying_party_can_verify_what_is_signed() {
        use ciborium::value::Value;
        use p256::ecdsa::VerifyingKey;
        use p256::ecdsa::signature::Verifier as _;

        let (item, outcome) = Registration::new(create()).ok().unwrap().finish().unwrap();
        let Outcome::Created {
            credential_id,
            client_data,
            attestation_object,
            authenticator_data,
            public_key,
        } = outcome
        else {
            panic!("not created: {outcome:?}");
        };
        let client: serde_json::Value =
            serde_json::from_slice(&decode(&client_data).unwrap()).unwrap();
        assert_eq!(client["type"], "webauthn.create");
        assert_eq!(client["challenge"], create().challenge);
        assert_eq!(client["origin"], "https://login.example.com");

        let object: Value =
            ciborium::from_reader(decode(&attestation_object).unwrap().as_slice()).unwrap();
        let object = object.into_map().unwrap();
        assert_eq!(object[0], (Value::from("fmt"), Value::from("none")));
        assert_eq!(object[1], (Value::from("attStmt"), Value::Map(Vec::new())));
        let data = object[2].1.as_bytes().unwrap();
        assert_eq!(encode(data), authenticator_data);

        assert_eq!(data[..32], Sha256::digest(b"example.com")[..]);
        assert_eq!(data[32], FLAGS | FLAG_ATTESTED);
        assert_eq!(data[53..55], [0, 32]);
        assert_eq!(encode(&data[55..87]), credential_id);
        let cose: Value = ciborium::from_reader(&data[87..]).unwrap();
        let cose = cose.into_map().unwrap();
        let labels: Vec<i128> = cose
            .iter()
            .map(|(k, _)| k.as_integer().unwrap().into())
            .collect();
        assert_eq!(labels, [1, 3, -1, -2, -3]);
        assert_eq!(cose[1].1, Value::from(ES256));
        let mut sec1 = vec![4];
        sec1.extend(cose[3].1.as_bytes().unwrap());
        sec1.extend(cose[4].1.as_bytes().unwrap());
        let key = VerifyingKey::from_sec1_bytes(&sec1).unwrap();
        assert_eq!(
            encode(key.to_public_key_der().unwrap().as_bytes()),
            public_key
        );

        let assertion = Assertion::new(GetRequest {
            origin: "https://example.com".into(),
            rp_id: None,
            challenge: encode(b"sign me in"),
            allow: vec![credential_id.clone()],
        })
        .ok()
        .unwrap();
        let passkey = Passkey::of(&item).unwrap();
        assert!(assertion.accepts(&passkey));
        let Outcome::Asserted {
            client_data,
            authenticator_data,
            signature,
            user_handle,
            ..
        } = assertion.sign(&passkey).unwrap()
        else {
            panic!("not signed");
        };
        assert_eq!(user_handle, create().user_id);
        let mut signed = decode(&authenticator_data).unwrap();
        assert_eq!(signed.len(), 37);
        signed.extend(Sha256::digest(decode(&client_data).unwrap()));
        let signature = Signature::from_der(&decode(&signature).unwrap()).unwrap();
        key.verify(&signed, &signature).unwrap();
    }

    #[test]
    fn a_passkey_is_only_accepted_for_its_site_and_by_its_id() {
        let (item, _) = Registration::new(create()).ok().unwrap().finish().unwrap();
        let passkey = Passkey::of(&item).unwrap();
        let ask = |origin: &str, allow: Vec<String>| {
            Assertion::new(GetRequest {
                origin: origin.into(),
                rp_id: None,
                challenge: encode(b"c"),
                allow,
            })
            .ok()
            .unwrap()
            .accepts(&passkey)
        };
        assert!(ask("https://example.com", Vec::new()));
        assert!(!ask("https://example.org", Vec::new()));
        assert!(!ask("https://example.com", vec![encode(b"another")]));
    }

    #[test]
    fn requests_that_cannot_be_met_are_turned_away_first() {
        let refused = |change: fn(&mut CreateRequest)| {
            let mut request = create();
            change(&mut request);
            Registration::new(request).err().unwrap()
        };
        assert_eq!(refused(|r| r.algorithms = vec![-257]), Outcome::Unsupported);
        for change in [
            (|r| r.user_id = String::new()) as fn(&mut CreateRequest),
            |r| r.user_id = encode(&[0; 65]),
            // Would otherwise be spliced into the signed client data.
            |r| r.challenge = r#"x","origin":"https://evil.test"#.into(),
            |r| r.user_name = "a".repeat(MAX_NAME + 1),
        ] {
            assert!(matches!(refused(change), Outcome::Invalid { .. }));
        }
    }

    /// A release from before passkeys has to go on opening a vault that holds
    /// one, so the item must stay inside the vocabulary it knows.
    #[test]
    fn a_passkey_is_an_ordinary_login_to_an_older_release() {
        let (item, _) = Registration::new(create()).ok().unwrap().finish().unwrap();
        let json = serde_json::to_value(&item).unwrap();
        assert_eq!(json["kind"], "login");
        for field in json["fields"].as_array().unwrap() {
            let kind = field["kind"].as_str().unwrap();
            assert!(["text", "url", "private-key"].contains(&kind), "{kind}");
        }
        assert!(item.secret.is_empty());
    }
}
