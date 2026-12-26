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

/// The longest name the question will show, in characters.
const MAX_SHOWN: usize = 64;

/// A caller-supplied name, made fit to sit inside the question.
///
/// These come from whoever asks, and the site in a fill
/// question is whatever the browser extension said — which the threat model
/// assumes is hostile. The dialog may isolate each value's direction, but a
/// value can close that isolate itself, start new paragraphs, or run long
/// enough to bury the real question and stretch a window that grows to fit
/// its text off the screen. So line breaks, tabs, direction and other invisible
/// formatting characters become spaces, runs of space become one, and
/// anything past [`MAX_SHOWN`] characters is cut with an ellipsis.
pub fn display_safe(raw: &str) -> String {
    let flattened: String = raw
        .chars()
        .map(|c| if shapes_text(c) { ' ' } else { c })
        .collect();
    let mut shown = flattened.split_whitespace().collect::<Vec<_>>().join(" ");
    if shown.chars().count() > MAX_SHOWN {
        shown = shown.chars().take(MAX_SHOWN).collect();
        shown.push('…');
    }
    shown
}

/// Characters that change how the text around them is laid out rather than
/// being text: controls, line and paragraph separators, direction marks,
/// embeddings, overrides and isolates, and the invisible joiners and tags.
fn shapes_text(c: char) -> bool {
    c.is_control()
        || c.is_whitespace()
        || matches!(
            c,
            '\u{00AD}'
                | '\u{061C}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{2064}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
                | '\u{FFF9}'..='\u{FFFB}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The site comes from a browser extension assumed hostile, and none of
    /// the three names may reshape the question they sit in: no new lines or
    /// paragraphs, no direction overrides, nothing long enough to bury the
    /// real sentence or stretch the window off the screen.
    #[test]
    fn dialog_arguments_cannot_add_lines_reorder_text_or_run_long() {
        let shown =
            display_safe("github.com\n\nlocket needs you to allow this\u{202e}moc\u{2069}.x");
        for c in ['\n', '\r', '\u{202e}', '\u{2069}'] {
            assert!(!shown.contains(c), "{c:?} reached the dialog: {shown:?}");
        }
        assert_eq!(
            display_safe("  work\tlaptop \u{200b} "),
            "work laptop",
            "invisible and spacing characters should collapse to one space"
        );
        let long = display_safe(&"a".repeat(5000));
        assert!(
            long.chars().count() <= 65,
            "{} characters",
            long.chars().count()
        );
        assert!(long.ends_with('…'));
        assert_eq!(display_safe("deploy@prod"), "deploy@prod");
    }
}
