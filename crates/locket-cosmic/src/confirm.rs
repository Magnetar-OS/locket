//! The dialog that allows one use of one secret.
//!
//! Started by whatever needs the yes — `locketd` for an SSH signature with a
//! `confirm-each-use` key, `locket-native-host` for a password the browser
//! extension wants to fill, `locketd` again for a passkey or a one-time code — as
//! `locket --confirm-signing <key>`, `--confirm-code <entry>`, `--confirm-fill <site> <entry>`,
//! `--confirm-passkey-create <site> <account>` or
//! `--confirm-passkey-use <site> <account>…`. It is its own process, never a
//! hand-off to a running window, and it answers on standard output: the line
//! [`locket_secret::frontend::allow_line`] and a clean exit, or nothing. The asking
//! process holds the other end of that pipe and nobody else does, which is the
//! whole point — see [`locket_secret::frontend`] for the attack a bus-borne
//! answer allowed.

use std::sync::{Arc, OnceLock};

use cosmic::app::{Core, Task};
use cosmic::prelude::*;
use cosmic::widget;
use locket_secret::frontend::{
    CONFIRM_CODE_FLAG, CONFIRM_FILL_FLAG, CONFIRM_PASSKEY_CREATE_FLAG, CONFIRM_PASSKEY_USE_FLAG,
    CONFIRM_SIGNING_FLAG, Question,
};

use locket_web::display_safe;

use crate::fl;

/// The question this process was started to ask, if it was.
///
/// `Err` is a confirmation flag with the wrong number of arguments: that start
/// must still end in a refusal, not fall through to the full application.
pub fn question_from_args(args: &[String]) -> Option<Result<Question, String>> {
    let (flag, rest) = args.split_first()?;
    match flag.as_str() {
        CONFIRM_SIGNING_FLAG => Some(match rest {
            [key] => Ok(Question::Signing { key: key.clone() }),
            _ => Err(format!("{CONFIRM_SIGNING_FLAG} takes one key name")),
        }),
        CONFIRM_FILL_FLAG => Some(match rest {
            [site, entry] => Ok(Question::Fill {
                site: site.clone(),
                entry: entry.clone(),
            }),
            _ => Err(format!("{CONFIRM_FILL_FLAG} takes a site and an entry")),
        }),
        CONFIRM_CODE_FLAG => Some(match rest {
            [entry] => Ok(Question::Code {
                entry: entry.clone(),
            }),
            _ => Err(format!("{CONFIRM_CODE_FLAG} takes one entry")),
        }),
        CONFIRM_PASSKEY_CREATE_FLAG => Some(match rest {
            [site, account] => Ok(Question::PasskeyCreate {
                site: site.clone(),
                account: account.clone(),
            }),
            _ => Err(format!(
                "{CONFIRM_PASSKEY_CREATE_FLAG} takes a site and an account"
            )),
        }),
        CONFIRM_PASSKEY_USE_FLAG => Some(match rest {
            [site, accounts @ ..] if !accounts.is_empty() => Ok(Question::PasskeyUse {
                site: site.clone(),
                accounts: accounts.to_vec(),
            }),
            _ => Err(format!(
                "{CONFIRM_PASSKEY_USE_FLAG} takes a site and at least one account"
            )),
        }),
        _ => None,
    }
}

#[derive(Clone, Debug)]
pub enum Message {
    Allow,
    /// Another of the accounts was picked.
    Choose(usize),
    Refuse,
    /// The header bar was dragged.
    Drag,
}

/// What the dialog needs: the question, and where to put a yes.
#[derive(Clone)]
pub struct Flags {
    pub question: Question,
    /// Which choice was allowed; empty is a no.
    pub allowed: Arc<OnceLock<usize>>,
}

pub struct Confirm {
    core: Core,
    question: Question,
    allowed: Arc<OnceLock<usize>>,
    chosen: usize,
}

impl cosmic::Application for Confirm {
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

    fn init(mut core: Core, flags: Self::Flags) -> (Self, Task<Self::Message>) {
        // The header bar is drawn by `view`, inside the window that sizes
        // itself to its content: libcosmic's own sits outside `view`, where
        // the size `dialog::window` asks for would not count it.
        core.window.show_headerbar = false;
        core.window.content_container = false;
        let mut dialog = Confirm {
            core,
            question: flags.question,
            allowed: flags.allowed,
            chosen: 0,
        };
        dialog.set_header_title(fl!("app-title"));
        let title = match dialog.core.main_window_id() {
            Some(id) => dialog.set_window_title(fl!("app-title"), id),
            None => Task::none(),
        };
        (dialog, title)
    }

    fn update(&mut self, message: Self::Message) -> Task<Self::Message> {
        match message {
            Message::Allow => {
                // Set once at most: this exits.
                let _ = self.allowed.set(self.chosen);
                cosmic::iced::exit()
            }
            Message::Choose(index) => {
                self.chosen = index;
                Task::none()
            }
            Message::Refuse => cosmic::iced::exit(),
            Message::Drag => self.core.drag(None),
        }
    }

    fn view(&self) -> Element<'_, Self::Message> {
        let (icon, title, body) = match &self.question {
            Question::Signing { key } => (
                "dialog-password-symbolic",
                fl!("dialog-ssh-title"),
                fl!("dialog-ssh-body", key = display_safe(key)),
            ),
            Question::Fill { site, entry } => (
                "web-browser-symbolic",
                fl!("dialog-fill-title"),
                fl!(
                    "dialog-fill-body",
                    entry = display_safe(entry),
                    site = display_safe(site)
                ),
            ),
            Question::Code { entry } => (
                "dialog-password-symbolic",
                fl!("dialog-code-title"),
                fl!("dialog-code-body", entry = display_safe(entry)),
            ),
            Question::PasskeyCreate { site, account } => (
                "dialog-password-symbolic",
                fl!("dialog-passkey-create-title"),
                fl!(
                    "dialog-passkey-create-body",
                    account = display_safe(account),
                    site = display_safe(site)
                ),
            ),
            Question::PasskeyUse { site, accounts } => (
                "dialog-password-symbolic",
                fl!("dialog-passkey-use-title"),
                match accounts.as_slice() {
                    [account] => fl!(
                        "dialog-passkey-use-body",
                        account = display_safe(account),
                        site = display_safe(site)
                    ),
                    _ => fl!("dialog-passkey-choose-body", site = display_safe(site)),
                },
            ),
        };
        let choices = match &self.question {
            Question::PasskeyUse { accounts, .. } if accounts.len() > 1 => {
                let spacing = cosmic::theme::spacing();
                let list = accounts.iter().enumerate().fold(
                    widget::column::with_capacity(accounts.len()).spacing(spacing.space_xxs),
                    |list, (index, account)| {
                        list.push(widget::radio(
                            widget::text::body(display_safe(account)),
                            index,
                            Some(self.chosen),
                            Message::Choose,
                        ))
                    },
                );
                // Past this the window would outgrow a small screen.
                Some(
                    widget::container(widget::scrollable(list))
                        .max_height(240.0)
                        .into(),
                )
            }
            _ => None,
        };
        let focused = self
            .core
            .focus_chain()
            .iter()
            .any(|id| Some(*id) == self.core.main_window_id());
        crate::dialog::window(
            widget::header_bar()
                .title(fl!("app-title"))
                .focused(focused)
                .on_close(Message::Refuse)
                .on_drag(Message::Drag),
            icon,
            title,
            body,
            choices,
            None,
            [
                widget::button::standard(fl!("dialog-refuse"))
                    .on_press(Message::Refuse)
                    .into(),
                widget::button::suggested(fl!("dialog-allow-once"))
                    .on_press(Message::Allow)
                    .into(),
            ],
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn the_confirmation_flags_carry_their_question() {
        assert_eq!(
            question_from_args(&args(&["--confirm-signing", "work"])),
            Some(Ok(Question::Signing { key: "work".into() }))
        );
        assert_eq!(
            question_from_args(&args(&["--confirm-fill", "github.com", "GitHub"])),
            Some(Ok(Question::Fill {
                site: "github.com".into(),
                entry: "GitHub".into()
            }))
        );
        assert_eq!(
            question_from_args(&args(&["--confirm-passkey-use", "github.com", "ada", "bo"])),
            Some(Ok(Question::PasskeyUse {
                site: "github.com".into(),
                accounts: vec!["ada".into(), "bo".into()]
            }))
        );
    }

    /// A malformed confirmation start is still a confirmation start: it must
    /// be refused, not treated as "open locket".
    #[test]
    fn a_malformed_confirmation_is_not_an_ordinary_start() {
        assert!(matches!(
            question_from_args(&args(&["--confirm-signing"])),
            Some(Err(_))
        ));
        assert!(matches!(
            question_from_args(&args(&["--confirm-fill", "github.com"])),
            Some(Err(_))
        ));
        for short in [
            &["--confirm-passkey-create", "github.com"][..],
            &["--confirm-passkey-use", "github.com"],
        ] {
            assert!(matches!(question_from_args(&args(short)), Some(Err(_))));
        }
        assert_eq!(question_from_args(&args(&["--prompt"])), None);
        assert_eq!(question_from_args(&[]), None);
    }
}
