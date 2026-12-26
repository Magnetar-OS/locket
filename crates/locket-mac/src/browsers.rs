//! Telling the browsers on a Mac which program answers the extension.

use std::path::Path;

use sha2::{Digest as _, Sha256};

/// The name the extension asks for.
const HOST: &str = "com.magnetaros.locket";
/// Firefox knows the extension by the id in its manifest.
const FIREFOX_ID: &str = "locket@magnetaros.com";

/// Each browser's folder in `~/Library/Application Support`, and the one it
/// reads manifests from. A browser whose own folder is not there is not
/// installed, or was never opened.
const BROWSERS: [(&str, &str, &str); 9] = [
    ("Google Chrome", "Google/Chrome", "Google/Chrome"),
    (
        "Google Chrome Beta",
        "Google/Chrome Beta",
        "Google/Chrome Beta",
    ),
    (
        "Google Chrome Dev",
        "Google/Chrome Dev",
        "Google/Chrome Dev",
    ),
    (
        "Google Chrome Canary",
        "Google/Chrome Canary",
        "Google/Chrome Canary",
    ),
    ("Chromium", "Chromium", "Chromium"),
    (
        "Brave",
        "BraveSoftware/Brave-Browser",
        "BraveSoftware/Brave-Browser",
    ),
    ("Microsoft Edge", "Microsoft Edge", "Microsoft Edge"),
    ("Vivaldi", "Vivaldi", "Vivaldi"),
    ("Firefox", "Firefox", "Mozilla"),
];

/// The id Chromium gives an unpacked extension loaded from `folder`.
fn unpacked_id(folder: &str) -> String {
    Sha256::digest(folder.as_bytes())[..16]
        .iter()
        .flat_map(|byte| [byte >> 4, byte & 15])
        .map(|digit| char::from(b'a' + digit))
        .collect()
}

/// Write the native messaging manifest of every browser there is, and name
/// those browsers. Firefox takes extensions by one field and Chromium by the
/// other, and each refuses a manifest that has both.
pub fn set_up(
    home: &Path,
    host: &str,
    extension: &str,
    other_id: &str,
) -> Result<Vec<String>, String> {
    let other_id = other_id.trim();
    if !other_id.is_empty()
        && !(other_id.len() == 32 && other_id.bytes().all(|b| (b'a'..=b'p').contains(&b)))
    {
        return Err("an extension id is 32 letters from a to p".into());
    }
    let mut origins = vec![format!("chrome-extension://{}/", unpacked_id(extension))];
    if !other_id.is_empty() {
        origins.push(format!("chrome-extension://{other_id}/"));
    }

    let mut done = Vec::new();
    let support = home.join("Library/Application Support");
    for (name, own, reads) in BROWSERS {
        if !support.join(own).is_dir() {
            continue;
        }
        let mut manifest = serde_json::json!({
            "name": HOST,
            "description": "locket native messaging host",
            "path": host,
            "type": "stdio",
        });
        if name == "Firefox" {
            manifest["allowed_extensions"] = [FIREFOX_ID].into();
        } else {
            manifest["allowed_origins"] = origins.clone().into();
        }
        let hosts = support.join(reads).join("NativeMessagingHosts");
        let file = hosts.join(format!("{HOST}.json"));
        std::fs::create_dir_all(&hosts)
            .and_then(|()| std::fs::write(&file, format!("{manifest:#}\n")))
            .map_err(|e| format!("could not write {}: {e}", file.display()))?;
        done.push(name.to_owned());
    }
    Ok(done)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_browsers_that_are_there_are_set_up() {
        let home = tempfile::tempdir().unwrap();
        let support = home.path().join("Library/Application Support");
        for folder in ["Google/Chrome", "Firefox"] {
            std::fs::create_dir_all(support.join(folder)).unwrap();
        }
        let id = "abcdefghijklmnopabcdefghijklmnop";
        let done = set_up(home.path(), "/app/host", "/app/extension", id).unwrap();
        assert_eq!(done, ["Google Chrome", "Firefox"]);
        assert!(!support.join("Chromium").exists());

        let read = |folder: &str| -> serde_json::Value {
            let file = support
                .join(folder)
                .join("NativeMessagingHosts/com.magnetaros.locket.json");
            serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap()
        };
        let chrome = read("Google/Chrome");
        assert_eq!(chrome["path"], "/app/host");
        assert_eq!(chrome["allowed_origins"].as_array().unwrap().len(), 2);
        assert!(chrome.get("allowed_extensions").is_none());
        assert_eq!(read("Mozilla")["allowed_extensions"][0], FIREFOX_ID);
        assert!(set_up(home.path(), "/h", "/e", "nonsense").is_err());
    }
}
