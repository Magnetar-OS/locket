//! Which saved login belongs to which page.

use locket_core::model::{Item, ItemKind, attr};

use crate::protocol::{origin_matches, origin_of};

/// The attributes an entry's site is recorded under, by the programs that
/// write them.
const SITE_ATTRIBUTES: [&str; 4] = ["url", "uri", "service", "host"];

/// The site `url` is on, as this entry recorded it, if it is saved for it.
///
/// Matched against whatever the entry recorded as its location, falling back
/// to the label: plenty of real entries are just named after the site. A
/// passkey matches nothing. It is not a login to fill or to save a password
/// over.
pub fn saved_for<'a>(
    attribute: impl Fn(&str) -> Option<&'a str>,
    label: &'a str,
    url: &str,
) -> Option<&'a str> {
    if attribute(attr::PASSKEY).is_some() {
        return None;
    }
    SITE_ATTRIBUTES
        .into_iter()
        .filter_map(&attribute)
        .chain([label])
        .find(|stored| origin_matches(stored, url))
}

/// An item's attributes, the way the functions here look them up.
pub fn attributes_of<'a>(item: &'a Item) -> impl Fn(&str) -> Option<&'a str> {
    |key| item.attributes.get(key).map(String::as_str)
}

/// The username an entry was saved under, or nothing.
pub fn username<'a>(attribute: impl Fn(&str) -> Option<&'a str>) -> &'a str {
    attribute("username")
        .or_else(|| attribute("user"))
        .unwrap_or_default()
}

/// The label and attributes of a login saved from a page at `url`, written
/// the way locket's importers write them so that the next search finds it.
/// `None` when the page has no site to save one for.
pub fn attributes_for(url: &str, name: &str) -> Option<(String, Vec<(&'static str, String)>)> {
    let site = origin_of(url);
    if site.is_empty() {
        return None;
    }
    let mut attributes = vec![
        ("url", site.clone()),
        ("xdg:schema", "org.freedesktop.Secret.Generic".to_owned()),
    ];
    if !name.is_empty() {
        attributes.push(("username", name.to_owned()));
    }
    Some((site, attributes))
}

/// A new login for the page at `url`. See [`attributes_for`].
pub fn new_login(url: &str, name: &str, password: &str) -> Option<Item> {
    let (label, attributes) = attributes_for(url, name)?;
    let mut item = Item::new(ItemKind::Login, label).with_secret(password);
    for (key, value) in attributes {
        item.attributes.insert(key.to_owned(), value);
    }
    Some(item)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_saved_login_is_found_again_on_its_site_only() {
        let item = new_login("https://www.example.com/login", "ada", "pw").unwrap();
        assert_eq!(item.label, "example.com");
        assert_eq!(username(attributes_of(&item)), "ada");
        let on = |url| saved_for(attributes_of(&item), &item.label, url).is_some();
        assert!(on("https://example.com/other"));
        assert!(on("https://mail.example.com"));
        assert!(!on("https://notexample.com"));
        assert!(new_login("data:text/html,x", "ada", "pw").is_none());
    }

    #[test]
    fn a_passkey_is_never_a_login() {
        let mut item = new_login("https://example.com", "ada", "pw").unwrap();
        item.attributes.insert(attr::PASSKEY.into(), "1".into());
        assert_eq!(
            saved_for(attributes_of(&item), &item.label, "https://example.com"),
            None
        );
    }
}
