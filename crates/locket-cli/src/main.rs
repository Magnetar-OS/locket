//! `locket-cli` — scriptable access to a locket vault.
//!
//! Operates directly on the vault file. It deliberately does not go through
//! `locketd`, so it keeps working for recovery when the daemon will not start.
//!
//! After it has written the file it tells a daemon that is already running,
//! and serving that file, to re-read it — the daemon's libsecret clients and
//! SSH agent would otherwise go on serving what it read before. That is the
//! whole of its dealings with the daemon: it never starts one, never waits
//! long for one, and nothing it does depends on the answer.

#![forbid(unsafe_code)]

mod launcher;
mod sync;

use std::path::PathBuf;

use clap::{Parser, Subcommand};
use locket_core::{
    Vault,
    crypto::{KdfParams, SymKey},
    generator::{self, PasswordRecipe},
    model::{Field, Item, ItemKind, field_names},
    slots::{RawKeyOpener, Slot, SlotKind},
};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(name = "locket-cli", version, about = "locket command line interface")]
struct Args {
    /// Vault file. Defaults to $XDG_DATA_HOME/locket/default.vault
    #[arg(long, global = true)]
    vault: Option<PathBuf>,

    /// Read the passphrase from this environment variable instead of the tty.
    #[arg(long, global = true, value_name = "VAR")]
    passphrase_env: Option<String>,

    /// Open the vault with this factor instead of the passphrase.
    ///
    /// `tpm` asks for the factor's PIN and this machine's TPM releases the
    /// key; `security-key` asks for the token's PIN, if it has one, and then
    /// for a touch. Either opens a vault whose passphrase is not to hand —
    /// `passwd` then sets a new one.
    #[arg(long, global = true, value_enum, default_value_t = UnlockWith::Passphrase)]
    unlock_with: UnlockWith,

    /// Read the TPM or security-key PIN from this environment variable
    /// instead of the tty.
    #[arg(long, global = true, value_name = "VAR")]
    pin_env: Option<String>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create a new vault.
    Init,
    /// What the Jump launcher plugin runs. Asks the running daemon; never
    /// opens the vault file.
    #[command(subcommand, hide = true)]
    Launcher(LauncherCommand),
    /// Keep the vault in step with your other machines through a sync server.
    #[command(subcommand)]
    Sync(sync::SyncCommand),
    /// List items, optionally filtered.
    List {
        /// Substring match on label, tags and non-secret fields.
        query: Option<String>,
        /// Emit JSON metadata (never secret values).
        #[arg(long)]
        json: bool,
    },
    /// Print one item's secret to stdout.
    Get {
        /// Label or id, matched case-insensitively.
        query: String,
        /// Print a named field instead of the primary secret.
        #[arg(long)]
        field: Option<String>,
    },
    /// Add a login.
    Add {
        label: String,
        #[arg(long)]
        username: Option<String>,
        #[arg(long)]
        url: Option<String>,
        /// Generate the password instead of prompting for it.
        #[arg(long)]
        generate: bool,
        #[arg(long, default_value_t = 20)]
        length: usize,
    },
    /// Change an item in place.
    ///
    /// Every part is optional; what you do not name is left alone. This is the
    /// recovery-shaped counterpart to the GUI editor — enough to fix a wrong
    /// username or rotate a password from a terminal, without a mouse.
    Edit {
        /// Label or id, matched case-insensitively.
        query: String,
        /// New label.
        #[arg(long)]
        label: Option<String>,
        /// Replace the primary secret. Prompts unless --generate is given.
        #[arg(long)]
        secret: bool,
        /// Generate the new secret instead of prompting for it.
        #[arg(long, requires = "secret")]
        generate: bool,
        #[arg(long, default_value_t = 20, requires = "generate")]
        length: usize,
        /// Set a field: `--set username=ada`. Repeatable.
        #[arg(long, value_name = "NAME=VALUE")]
        set: Vec<String>,
        /// Remove a field by name. Repeatable.
        #[arg(long, value_name = "NAME")]
        unset: Vec<String>,
        /// Mark or unmark as a favourite.
        #[arg(long)]
        favorite: Option<bool>,
        /// Set when the item expires: `YYYY-MM-DD`, or `never` to clear.
        #[arg(long, value_name = "DATE")]
        expires: Option<String>,
    },

    /// Move an item to the trash.
    ///
    /// The item disappears from every application reading it over the Secret
    /// Service, but stays recoverable with `trash restore` until the vault's
    /// retention window purges it.
    Rm {
        /// Label or id, matched case-insensitively.
        query: String,
        /// Do not ask for confirmation.
        #[arg(long, short)]
        yes: bool,
        /// Delete immediately and permanently, skipping the trash.
        #[arg(long)]
        permanent: bool,
    },

    /// List, restore or empty the trash.
    #[command(subcommand)]
    Trash(TrashCommand),

    /// Show an item's edit history, or restore a revision.
    ///
    /// Every edit files the state it replaced, up to a bounded number of
    /// revisions. Restoring is itself an edit, so it can be undone the same
    /// way.
    History {
        /// Label or id, matched case-insensitively.
        query: String,
        /// Restore this revision (as numbered by the listing).
        #[arg(long, value_name = "N")]
        restore: Option<usize>,
        /// Drop every recorded revision, permanently.
        ///
        /// What to run after rotating a credential that leaked: history
        /// exists to make a replaced value recoverable, which is the last
        /// thing you want for the one you just rotated away from.
        #[arg(long, conflicts_with = "restore")]
        forget: bool,
    },

    /// Add, list, save or remove an item's file attachments.
    #[command(subcommand)]
    Attach(AttachCommand),

    /// Merge another copy of this vault — a sync conflict — into this one.
    ///
    /// Matched by id, decided by timestamp: the newer edit wins and the
    /// losing state is filed in the winner's history, so neither side's work
    /// is discarded. The other file is read, never written.
    Merge {
        /// The diverged copy, e.g. `default.sync-conflict-….vault`.
        other: PathBuf,
        /// Read the other copy's passphrase from this environment variable.
        /// Without it, the passphrase that opened this vault is tried first,
        /// then the tty is prompted.
        #[arg(long, value_name = "VAR")]
        other_passphrase_env: Option<String>,
        /// Report what would change without writing anything.
        #[arg(long)]
        dry_run: bool,
    },

    /// List the vault's unlock factors, add a TPM factor, or remove one.
    Slots {
        #[command(subcommand)]
        command: Option<SlotsCommand>,
    },
    /// Import every readable secret from a running Secret Service.
    ///
    /// Reads from gnome-keyring by default. Idempotent: an item whose
    /// attributes already exist in the vault is skipped, so re-running after
    /// adding a few secrets does not duplicate anything.
    Import {
        /// Bus name to read from.
        #[arg(long, default_value = "org.freedesktop.secrets")]
        from: String,
        /// Put everything in one named collection instead of mirroring the
        /// source's layout.
        #[arg(long)]
        into: Option<String>,
        /// Report what would be imported without writing anything.
        #[arg(long)]
        dry_run: bool,
        /// Overwrite items the vault already holds instead of skipping them.
        ///
        /// The way out of a bad import: the attributes match, but the secret
        /// in the vault is not the secret the source has.
        #[arg(long)]
        replace: bool,
    },
    /// Import a `pass` (password-store) tree.
    ImportPass {
        /// Store directory. Defaults to $PASSWORD_STORE_DIR or ~/.password-store
        #[arg(long)]
        store: Option<PathBuf>,
        /// gpg binary to decrypt with.
        #[arg(long, default_value = "gpg")]
        gpg: String,
        #[arg(long)]
        into: Option<String>,
    },
    /// Import a KeePass/KeePassXC `.kdbx` database.
    ImportKeepass {
        /// Path to the .kdbx file.
        database: PathBuf,
        /// Read the database password from this environment variable.
        #[arg(long, value_name = "VAR")]
        db_passphrase_env: Option<String>,
        /// Optional key file.
        #[arg(long)]
        keyfile: Option<PathBuf>,
        #[arg(long)]
        into: Option<String>,
    },
    /// Import a Bitwarden JSON export.
    ///
    /// The JSON export carries what the CSV cannot: custom fields, TOTP
    /// seeds, cards, identities and folders. A password-protected export is
    /// refused; export again without a file password.
    ImportBitwarden {
        /// The exported .json file.
        file: PathBuf,
        #[arg(long)]
        into: Option<String>,
    },
    /// Import a 1Password .1pux export.
    ImportOnepassword {
        /// The exported .1pux file.
        file: PathBuf,
        #[arg(long)]
        into: Option<String>,
    },
    /// Import a Proton Pass zip export.
    ///
    /// The non-encrypted export; a PGP-encrypted one is refused.
    ImportProtonpass {
        /// The exported .zip file.
        file: PathBuf,
        #[arg(long)]
        into: Option<String>,
    },
    /// Import a browser/manager CSV export.
    ///
    /// Understands Chrome, Edge, Brave, Firefox, Safari, Bitwarden, 1Password
    /// and KeePassXC exports by matching column aliases rather than guessing a
    /// dialect, so a renamed column does not break the import.
    ImportCsv {
        /// The exported .csv file.
        file: PathBuf,
        #[arg(long)]
        into: Option<String>,
    },
    /// Import `.env` files from a tree of projects.
    ///
    /// Walks the directory, skipping `node_modules`, `target`, `.git` and
    /// friends, and ignoring `.env.example`-style templates. Source files are
    /// never modified — the project still needs them until it reads its
    /// configuration from locket instead.
    ImportEnv {
        /// Directory to scan, e.g. ~/GitHub
        dir: PathBuf,
        /// How to slice variables into items.
        #[arg(long, value_enum, default_value_t = EnvGrouping::File)]
        group_by: EnvGrouping,
        /// List what would be imported without opening the vault.
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        into: Option<String>,
    },
    /// Import SSH private keys so the built-in agent can serve them.
    ///
    /// Your key files are copied, not moved: OpenSSH keeps reading them and
    /// nothing breaks if you decide against this.
    ImportSsh {
        /// Directory to scan. Defaults to ~/.ssh
        #[arg(long)]
        dir: Option<PathBuf>,
        #[arg(long)]
        into: Option<String>,
    },
    /// Import credentials the aws, gcloud, az, gh, docker and npm CLIs leave
    /// unencrypted in your home directory.
    ImportCloud {
        /// Home directory to scan. Defaults to yours.
        #[arg(long)]
        home: Option<PathBuf>,
        /// Binary used to read gcloud's SQLite store.
        #[arg(long, default_value = "sqlite3")]
        sqlite: String,
        /// List what would be imported without opening the vault.
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        into: Option<String>,
    },
    /// Import TOTP seeds from an authenticator export.
    ///
    /// Accepts a list of `otpauth://` URIs, or a plain-text Aegis or andOTP
    /// export. Encrypted backups are refused rather than half-read.
    ImportTotp {
        /// The export file.
        file: PathBuf,
        #[arg(long)]
        into: Option<String>,
    },
    /// Change the vault's passphrase.
    ///
    /// Rewraps the data-encryption key under a key derived from the new
    /// passphrase; the vault body is not re-encrypted, so this is fast even on
    /// a large vault. Every other unlock factor keeps working.
    Passwd {
        /// Read the new passphrase from this environment variable instead of
        /// the tty.
        #[arg(long, value_name = "VAR")]
        new_passphrase_env: Option<String>,
        /// Argon2id memory cost in MiB (default 64).
        #[arg(long, value_name = "MIB")]
        memory_mib: Option<u32>,
        /// Argon2id passes (default 3).
        #[arg(long, value_name = "N")]
        passes: Option<u32>,
        /// Argon2id lanes (default 4).
        #[arg(long, value_name = "N")]
        parallelism: Option<u32>,
        /// Keep the current passphrase and only re-derive at the new cost.
        ///
        /// This is how a vault created years ago catches up with current
        /// parameters without anyone memorising anything new: the DEK is
        /// rewrapped under a key derived at the new cost, ~32 bytes of work.
        #[arg(long, conflicts_with = "new_passphrase_env")]
        rederive_only: bool,
    },

    /// Write every item, secrets included, to another format.
    ///
    /// The way *out*. A password manager you cannot leave is a trap, so
    /// leaving is as supported as arriving: complete JSON, the flat CSV every
    /// manager imports, or an encrypted .kdbx that KeePassXC opens directly.
    /// The plaintext formats write 0600 and tell you to delete the file,
    /// exactly as the importers say about the files they read.
    Export {
        /// Where to write. Refused if it already exists.
        file: PathBuf,
        /// json (every item, field and attachment), csv (flat; says what it dropped), or kdbx
        /// (encrypted, needs --kdbx-passphrase-env or a prompt).
        #[arg(long, value_enum, default_value_t = ExportFormat::Json)]
        format: ExportFormat,
        /// Required for the plaintext formats, so nobody produces a plaintext
        /// copy of every credential they own by tab-completing --help.
        #[arg(long)]
        i_understand_this_is_plaintext: bool,
        /// Read the new database's passphrase from this environment variable.
        #[arg(long, value_name = "VAR")]
        kdbx_passphrase_env: Option<String>,
    },

    /// Report weak, reused, old and expiring secrets.
    ///
    /// Runs entirely offline unless --check-breaches is given. That flag
    /// queries Have I Been Pwned by k-anonymity range: five hex characters
    /// of each secret's SHA-1 leave the machine, never the secret and never
    /// its full hash.
    Health {
        /// Also check each flagged-or-not text secret against known breaches.
        #[arg(long)]
        check_breaches: bool,
        /// Emit the report as JSON (labels and findings; never secrets).
        #[arg(long)]
        json: bool,
    },

    /// Generate a password without storing it.
    Generate {
        #[arg(long, default_value_t = 20)]
        length: usize,
        #[arg(long)]
        no_symbols: bool,
    },
}

#[derive(Subcommand)]
enum TrashCommand {
    /// List what the trash holds and when each item was deleted.
    List,
    /// Put a trashed item back in the collection it came from.
    Restore {
        /// Label or id of the trashed item.
        query: String,
    },
    /// Permanently delete one trashed item.
    Purge {
        /// Label or id of the trashed item.
        query: String,
        /// Do not ask for confirmation.
        #[arg(long, short)]
        yes: bool,
    },
    /// Permanently delete everything in the trash.
    Empty {
        /// Do not ask for confirmation.
        #[arg(long, short)]
        yes: bool,
    },
    /// Set how long trashed items survive before unlock purges them.
    ///
    /// Stored in the vault itself, so every process that opens it — the
    /// daemon, the GUI, this tool — enforces the same window.
    Retain {
        /// Days to keep trashed items, or `never` to keep them until emptied
        /// by hand.
        days: String,
    },
}

#[derive(Subcommand)]
enum SlotsCommand {
    /// Seal the vault key to this machine's TPM, released by a PIN.
    ///
    /// Adds a way in; the passphrase keeps working. What holds a short PIN
    /// up is the chip's lockout after a handful of wrong ones — which is
    /// shared by everything else on the machine that uses the TPM.
    AddTpm {
        /// Read the new factor's PIN from this environment variable instead
        /// of the tty.
        #[arg(long, value_name = "VAR")]
        new_pin_env: Option<String>,
    },
    /// Remove a factor, by the id `slots` prints.
    ///
    /// The last passphrase cannot be removed: hardware breaks and gets lost.
    Rm {
        /// The factor's id.
        id: uuid::Uuid,
    },
}

#[derive(Subcommand)]
enum AttachCommand {
    /// Attach a file to an item.
    Add {
        /// Label or id, matched case-insensitively.
        query: String,
        /// The file to attach. Read once and stored encrypted; the original
        /// is untouched.
        file: PathBuf,
    },
    /// List an item's attachments.
    List {
        /// Label or id, matched case-insensitively.
        query: String,
    },
    /// Write an attachment back out as a file.
    Save {
        /// Label or id, matched case-insensitively.
        query: String,
        /// Attachment name or id, as shown by `attach list`.
        name: String,
        /// Where to write it. Defaults to the attachment's own name in the
        /// current directory. Refused if it already exists.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Remove an attachment from an item.
    Rm {
        /// Label or id, matched case-insensitively.
        query: String,
        /// Attachment name or id, as shown by `attach list`.
        name: String,
    },
}

#[derive(Subcommand)]
enum LauncherCommand {
    /// Print the rows matching this text, as JSON.
    Query {
        #[arg(default_value = "")]
        text: String,
    },
    /// Act on a chosen row.
    Activate { arg: String },
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();

    if let Command::Launcher(command) = &args.command {
        return tokio::runtime::Runtime::new()?.block_on(async {
            match command {
                LauncherCommand::Query { text } => launcher::query(text).await,
                LauncherCommand::Activate { arg } => launcher::activate(arg).await,
            }
        });
    }

    // Sync hands the merging to locketd, which has the vault open.
    if let Command::Sync(command) = &args.command {
        let path = match &args.vault {
            Some(path) => path.clone(),
            None => Vault::default_path()?,
        };
        return tokio::runtime::Runtime::new()?.block_on(sync::run(command, &path));
    }

    // Generation needs no vault, so handle it before asking for a passphrase.
    if let Command::Generate { length, no_symbols } = &args.command {
        let recipe = PasswordRecipe {
            length: *length,
            symbols: !no_symbols,
            ..Default::default()
        };
        let pw = generator::password(&recipe)?;
        eprintln!("~{:.0} bits of entropy", recipe.entropy_bits());
        println!("{}", pw.expose());
        return Ok(());
    }

    if let Command::ImportCloud {
        home,
        dry_run: true,
        ..
    } = &args.command
    {
        let home = match home.clone().or_else(locket_import::cloud::home) {
            Some(h) => h,
            None => return Err("cannot find your home directory".into()),
        };
        let found = locket_import::cloud::scan(&home);
        if found.is_empty() {
            println!("no known credential stores under {}", home.display());
        }
        for f in &found {
            println!("{:<20} {}", f.store.label(), f.path.display());
        }
        return Ok(());
    }

    // Likewise a dry-run scan: it reads .env files but never the vault, so it
    // is safe to point at a directory you are not sure about.
    if let Command::ImportEnv {
        dir, dry_run: true, ..
    } = &args.command
    {
        let scan = locket_import::dotenv::scan_reporting(dir)?;
        let files = scan.files;
        // The scan passes over a directory it cannot read, as the import
        // does; say which, so the listing is not mistaken for the whole tree.
        for path in &scan.unreadable {
            println!("{:<56} unreadable directory, skipped", path.display());
        }
        let (mut vars, mut secrets) = (0usize, 0usize);
        for f in &files {
            // A file the import would fail on is shown as such, not as one
            // that holds nothing.
            let text = match std::fs::read_to_string(&f.path) {
                Ok(text) => text,
                Err(e) => {
                    println!("{:<56} unreadable: {e}", f.relative.display());
                    continue;
                }
            };
            let parsed = locket_import::dotenv::parse(&text);
            let s = parsed
                .iter()
                .filter(|v| locket_import::dotenv::is_secret(&v.key, &v.value))
                .count();
            vars += parsed.len();
            secrets += s;
            println!(
                "{:<56} {:>3} vars, {:>3} secret",
                f.relative.display(),
                parsed.len(),
                s
            );
        }
        println!(
            "\n{} file(s), {vars} variable(s), {secrets} credential(s) under {}",
            files.len(),
            dir.display()
        );
        return Ok(());
    }

    let path = match args.vault {
        Some(p) => p,
        None => Vault::default_path()?,
    };
    let unlock = match args.unlock_with {
        UnlockWith::Passphrase => Unlock::Passphrase(Zeroizing::new(match &args.passphrase_env {
            Some(var) => std::env::var(var)
                .map_err(|_| format!("environment variable `{var}` is not set"))?,
            None => rpassword::prompt_password(format!("Passphrase for {}: ", path.display()))?,
        })),
        hardware => {
            if matches!(args.command, Command::Init) {
                return Err(
                    "a new vault starts with a passphrase; add hardware factors to it \
                            afterwards"
                        .into(),
                );
            }
            hardware_key(hardware, &path, args.pin_env.as_deref())?
        }
    };

    match args.command {
        Command::Generate { .. } | Command::Launcher(_) | Command::Sync(_) => {
            unreachable!("handled above")
        }

        Command::Init => {
            if path.exists() {
                return Err(format!("{} already exists", path.display()).into());
            }
            let vault = Vault::create(&path, unlock.passphrase("init")?, KdfParams::default())?;
            println!("created {}", vault.path().display());
        }

        Command::List { query, json } => {
            let vault = unlock.open(&path)?;
            let needle = query.unwrap_or_default();
            let mut found = 0;
            for (collection, item) in vault.data().all_items() {
                if !item.matches(&needle) {
                    continue;
                }
                found += 1;
                if json {
                    println!(
                        "{}",
                        serde_json::json!({
                            "id": item.id,
                            "collection": collection.label,
                            "label": item.label,
                            "kind": item.kind,
                            "subtitle": item.subtitle(),
                            "favorite": item.favorite,
                            "attributes": item.attributes,
                            "expires": item.expires.map(locket_core::model::format_date),
                        })
                    );
                } else {
                    println!(
                        "{}  {:<28} {:<16} {}",
                        if item.favorite { "*" } else { " " },
                        item.label,
                        item.kind.label(),
                        item.subtitle()
                    );
                }
            }
            if found == 0 {
                eprintln!("no matching items");
                std::process::exit(1);
            }
        }

        Command::Get { query, field } => {
            let vault = unlock.open(&path)?;
            // Resolved like every other command: a query that fits more than
            // one item is refused, not settled by whichever comes first — a
            // script would otherwise be handed another item's secret.
            let id = find_item(&vault, &query)?;
            let item = vault.item(id).ok_or("item vanished")?;

            match field {
                Some(name) => {
                    let value = item
                        .field_value(&name)
                        .ok_or_else(|| format!("item `{}` has no field `{name}`", item.label))?;
                    println!("{value}");
                }
                None => println!("{}", item.secret.expose()),
            }
        }

        Command::Edit {
            query,
            label,
            secret,
            generate,
            length,
            set,
            unset,
            favorite,
            expires,
        } => {
            let mut vault = unlock.open(&path)?;
            let id = find_item(&vault, &query)?;

            // Read the new secret before taking the mutable borrow, so a
            // mistyped prompt cannot leave a half-applied edit behind.
            let new_secret = if secret {
                if generate {
                    let recipe = PasswordRecipe {
                        length,
                        ..Default::default()
                    };
                    let pw = generator::password(&recipe)?;
                    eprintln!("generated a {length}-character secret");
                    Some(pw.expose().to_owned())
                } else {
                    Some(rpassword::prompt_password("New secret: ")?)
                }
            } else {
                None
            };

            let mut fields = Vec::new();
            for pair in &set {
                let (name, value) = pair
                    .split_once('=')
                    .ok_or_else(|| format!("--set wants NAME=VALUE, got `{pair}`"))?;
                if name.is_empty() {
                    return Err("--set needs a field name".into());
                }
                // Anything that looks like a credential is stored masked, the
                // same way the importers classify what they read.
                let kind = if locket_import::dotenv::is_secret(name, value) {
                    locket_core::model::FieldKind::Secret
                } else {
                    locket_core::model::FieldKind::Text
                };
                fields.push(Field::new(name, kind, value));
            }

            // Parse before editing, so a bad date cannot leave a half edit.
            let new_expires = match expires.as_deref() {
                None => None,
                Some("never") => Some(None),
                Some(date) => Some(Some(locket_core::model::parse_date(date).ok_or_else(
                    || format!("--expires wants YYYY-MM-DD or `never`, got `{date}`"),
                )?)),
            };

            // Through `edit_item`, so the state being replaced lands in the
            // item's history first.
            let label = vault.edit_item(id, |item| {
                if let Some(label) = &label {
                    item.label = label.clone();
                }
                if let Some(value) = new_secret {
                    item.secret = locket_core::secret::SecretString::new(value);
                }
                for field in fields {
                    item.set_field(field);
                }
                for name in &unset {
                    item.fields.retain(|f| &f.name != name);
                }
                if let Some(favorite) = favorite {
                    item.favorite = favorite;
                }
                if let Some(expires) = new_expires {
                    item.expires = expires;
                }
                item.label.clone()
            })?;

            save(&mut vault)?;
            println!("updated {label}");
        }

        Command::Rm {
            query,
            yes,
            permanent,
        } => {
            let mut vault = unlock.open(&path)?;
            let id = find_item(&vault, &query)?;
            let label = vault
                .item(id)
                .map(|i| i.label.clone())
                .unwrap_or_else(|| query.clone());

            if !yes {
                if permanent {
                    eprint!("Permanently delete `{label}`? This cannot be undone. [y/N] ");
                } else {
                    eprint!(
                        "Move `{label}` to the trash? Applications reading it over the \
                         Secret Service will no longer see it. [y/N] "
                    );
                }
                if !confirm()? {
                    eprintln!("left alone");
                    return Ok(());
                }
            }

            if permanent {
                vault.remove_item(id).ok_or("could not remove the item")?;
                save(&mut vault)?;
                println!("permanently deleted {label}");
            } else {
                vault.trash_item(id).ok_or("could not trash the item")?;
                save(&mut vault)?;
                println!("moved {label} to the trash; `trash restore` brings it back");
            }
        }

        Command::Trash(cmd) => {
            let mut vault = unlock.open(&path)?;
            match cmd {
                TrashCommand::List => {
                    if vault.data().trash.is_empty() {
                        println!("the trash is empty");
                    }
                    for t in &vault.data().trash {
                        println!(
                            "{}  {:<28} {:<16} deleted {}",
                            t.item.id,
                            t.item.label,
                            t.item.kind.label(),
                            locket_core::model::format_date(t.deleted)
                        );
                    }
                    if let Some(days) = vault.data().settings.trash_retention_days {
                        eprintln!("\nitems are purged {days} days after deletion");
                    }
                    // Opening may itself have purged; keep that.
                    if vault.is_dirty() {
                        save(&mut vault)?;
                    }
                }
                TrashCommand::Restore { query } => {
                    let id = find_trashed(&vault, &query)?;
                    let label = vault
                        .data()
                        .trashed(id)
                        .map(|t| t.item.label.clone())
                        .unwrap_or_default();
                    vault.restore_item(id).ok_or("could not restore the item")?;
                    save(&mut vault)?;
                    println!("restored {label}");
                }
                TrashCommand::Purge { query, yes } => {
                    let id = find_trashed(&vault, &query)?;
                    let label = vault
                        .data()
                        .trashed(id)
                        .map(|t| t.item.label.clone())
                        .unwrap_or_default();
                    if !yes {
                        eprint!("Permanently delete `{label}`? This cannot be undone. [y/N] ");
                        if !confirm()? {
                            eprintln!("left alone");
                            return Ok(());
                        }
                    }
                    vault.purge_item(id).ok_or("could not purge the item")?;
                    save(&mut vault)?;
                    println!("permanently deleted {label}");
                }
                TrashCommand::Retain { days } => {
                    let retention =
                        match days.as_str() {
                            "never" => None,
                            n => Some(n.parse::<u32>().map_err(|_| {
                                format!("`{n}` is not a number of days (or `never`)")
                            })?),
                        };
                    vault.data_mut().settings.trash_retention_days = retention;
                    save(&mut vault)?;
                    match retention {
                        Some(days) => println!("trashed items are purged after {days} day(s)"),
                        None => println!("trashed items are kept until emptied by hand"),
                    }
                }
                TrashCommand::Empty { yes } => {
                    let count = vault.data().trash.len();
                    if count == 0 {
                        println!("the trash is already empty");
                        return Ok(());
                    }
                    if !yes {
                        eprint!(
                            "Permanently delete {count} trashed item(s)? This cannot be \
                             undone. [y/N] "
                        );
                        if !confirm()? {
                            eprintln!("left alone");
                            return Ok(());
                        }
                    }
                    vault.data_mut().trash.clear();
                    save(&mut vault)?;
                    println!("emptied the trash ({count} item(s))");
                }
            }
        }

        Command::History {
            query,
            restore,
            forget,
        } => {
            let mut vault = unlock.open(&path)?;
            let id = find_item(&vault, &query)?;

            if forget {
                let item = vault.item_mut(id).ok_or("item vanished")?;
                let dropped = item.forget_history();
                let label = item.label.clone();
                save(&mut vault)?;
                println!("dropped {dropped} revision(s) of {label}");
                return Ok(());
            }

            match restore {
                None => {
                    let item = vault.item(id).ok_or("item vanished")?;
                    if item.history.is_empty() {
                        println!("{} has no recorded history", item.label);
                        return Ok(());
                    }
                    for (n, rev) in item.history.iter().enumerate().rev() {
                        println!(
                            "{n:>3}  {}  {:<28} {}",
                            locket_core::model::format_date(rev.saved),
                            rev.item.label,
                            rev.item.subtitle()
                        );
                    }
                    eprintln!("\nrestore one with `history {query} --restore N`");
                }
                Some(n) => {
                    // Not through `edit_item`: restoring files the replaced
                    // state itself, and filing it first as well would, with
                    // the history full, push revision 0 out and shift every
                    // number down before revision `n` is read.
                    let item = vault.item_mut(id).ok_or("item vanished")?;
                    item.restore_revision(n)?;
                    let label = item.label.clone();
                    save(&mut vault)?;
                    println!("restored revision {n} of {label}");
                }
            }
        }

        Command::Attach(cmd) => {
            let mut vault = unlock.open(&path)?;
            match cmd {
                AttachCommand::Add { query, file } => {
                    let id = find_item(&vault, &query)?;
                    let data = std::fs::read(&file)?;
                    let name = file
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .ok_or("the path has no file name")?;
                    let mime = mime_for(&name);
                    let size = data.len();
                    let item = vault.item_mut(id).ok_or("item vanished")?;
                    item.add_attachment(&name, mime, data)?;
                    let label = item.label.clone();
                    save(&mut vault)?;
                    println!("attached {name} ({size} bytes) to {label}");
                    eprintln!(
                        "\n{} is untouched; the vault holds an encrypted copy.",
                        file.display()
                    );
                }
                AttachCommand::List { query } => {
                    let id = find_item(&vault, &query)?;
                    let item = vault.item(id).ok_or("item vanished")?;
                    if item.attachments.is_empty() {
                        println!("{} has no attachments", item.label);
                    }
                    for a in &item.attachments {
                        println!("{}  {:<28} {:>9} bytes  {}", a.id, a.name, a.size(), a.mime);
                    }
                }
                AttachCommand::Save { query, name, out } => {
                    let id = find_item(&vault, &query)?;
                    let item = vault.item(id).ok_or("item vanished")?;
                    let attachment = item
                        .attachments
                        .iter()
                        .find(|a| a.name == name || a.id.to_string() == name)
                        .ok_or_else(|| format!("no attachment `{name}` on {}", item.label))?;
                    let out = out.unwrap_or_else(|| PathBuf::from(&attachment.name));
                    locket_import::export::write_bytes(
                        &out,
                        locket_import::export::Existing::Refuse,
                        attachment.data.expose(),
                    )?;
                    println!("wrote {} ({} bytes)", out.display(), attachment.size());
                }
                AttachCommand::Rm { query, name } => {
                    let id = find_item(&vault, &query)?;
                    let item = vault.item_mut(id).ok_or("item vanished")?;
                    let attachment_id = item
                        .attachments
                        .iter()
                        .find(|a| a.name == name || a.id.to_string() == name)
                        .map(|a| a.id)
                        .ok_or_else(|| format!("no attachment `{name}` on {}", item.label))?;
                    item.remove_attachment(attachment_id);
                    let label = item.label.clone();
                    save(&mut vault)?;
                    println!("removed {name} from {label}");
                }
            }
        }

        Command::Health {
            check_breaches,
            json,
        } => {
            let vault = unlock.open(&path)?;
            let report = locket_core::health::report(vault.data(), locket_core::model::now());

            // The breach check runs over every scoreable text secret, not
            // only the flagged ones: a strong unique password can still be in
            // a breach, and that is precisely the case worth finding.
            let mut breached = Breaches::default();
            if check_breaches {
                let client = locket_hibp::client()?;
                let runtime = tokio::runtime::Runtime::new()?;
                runtime.block_on(async {
                    for (_, item) in vault.data().all_items() {
                        if item.secret.is_empty() || item.secret_is_binary() {
                            continue;
                        }
                        match locket_hibp::pwned_count(&client, item.secret.expose()).await {
                            Ok(0) => {}
                            Ok(count) => breached.0.push((item.id, item.label.clone(), count)),
                            Err(e) => {
                                eprintln!("breach check failed on {}: {e}", item.label);
                            }
                        }
                    }
                });
            }

            if json {
                for e in &report.entries {
                    println!(
                        "{}",
                        serde_json::json!({
                            "id": e.id,
                            "label": e.label,
                            "strength": e.strength.map(|s| format!("{s:?}")),
                            "reused_with": e.reused_with,
                            "age_days": e.age_days,
                            "old": e.old,
                            "expired": e.expired,
                            "expiring": e.expiring,
                            "breached": breached.count_for(e.id),
                        })
                    );
                }
            } else {
                println!(
                    "{} item(s) scanned: {} weak, {} reused, {} old, {} expiring, {} expired",
                    report.scanned,
                    report.weak,
                    report.reused,
                    report.old,
                    report.expiring,
                    report.expired
                );
                for e in &report.entries {
                    let mut findings = Vec::new();
                    if let Some(s) = e.strength.filter(|s| s.is_flagged()) {
                        findings.push(format!("{s:?}").to_lowercase());
                    }
                    if e.reused_with > 0 {
                        findings.push(format!("reused by {} other(s)", e.reused_with));
                    }
                    if e.old {
                        findings.push(format!("unchanged for {} days", e.age_days));
                    }
                    if e.expired {
                        findings.push("expired".into());
                    } else if e.expiring {
                        findings.push("expiring".into());
                    }
                    println!("  {:<28} {}", e.label, findings.join(", "));
                }
                if report.is_clean() {
                    println!("nothing to report");
                }
            }

            if check_breaches {
                if breached.0.is_empty() {
                    println!("\nno secret appears in known breaches");
                } else {
                    println!("\nin known breaches:");
                    for (_, label, count) in &breached.0 {
                        println!("  {label:<28} seen {count} time(s)");
                    }
                }
            }
            if !report.is_clean() || !breached.0.is_empty() {
                std::process::exit(1);
            }
        }

        Command::Merge {
            other,
            other_passphrase_env,
            dry_run,
        } => {
            let mut vault = unlock.open(&path)?;

            // Two forks of one vault usually share a passphrase, so try the
            // one we already have before asking again.
            let other_vault = match &other_passphrase_env {
                Some(var) => {
                    let pw = std::env::var(var)
                        .map_err(|_| format!("environment variable `{var}` is not set"))?;
                    Vault::open(&other, &pw)?
                }
                None => unlock.open(&other).or_else(|_| {
                    let pw = rpassword::prompt_password(format!(
                        "Passphrase for {}: ",
                        other.display()
                    ))?;
                    Vault::open(&other, &pw)
                })?,
            };

            let report = vault.merge_from(other_vault.data().clone());
            if !report.changed() {
                println!("nothing to merge; the copies are identical");
                return Ok(());
            }
            if report.attachments_dropped > 0 {
                eprintln!(
                    "{} conflicted edit(s) lost attachments held only by the losing \
                     side; check the affected items' history",
                    report.attachments_dropped
                );
            }
            if dry_run {
                println!("would merge: {report}");
                println!("(dry run; nothing written)");
            } else {
                save(&mut vault)?;
                println!("merged: {report}");
                eprintln!(
                    "\n{} was only read. Delete it once you have confirmed the merge.",
                    other.display()
                );
            }
        }

        Command::Slots { command: None } => {
            let vault = unlock.open(&path)?;
            for slot in vault.slots() {
                let detail = match &slot.factor {
                    locket_core::slots::SlotFactor::Passphrase { params, .. } => {
                        format!(
                            "argon2id m={}KiB t={} p={}",
                            params.m_cost, params.t_cost, params.p_cost
                        )
                    }
                    locket_core::slots::SlotFactor::Tpm2 { with_pin, pcrs, .. } => format!(
                        "TPM 2.0{}{}",
                        if *with_pin { " + PIN" } else { "" },
                        if pcrs.is_empty() {
                            String::new()
                        } else {
                            format!(" PCRs {pcrs:?}")
                        }
                    ),
                    locket_core::slots::SlotFactor::Fido2 {
                        rp_id,
                        user_verification,
                        ..
                    } => {
                        format!(
                            "FIDO2 rp={rp_id}{}",
                            if *user_verification { " + UV" } else { "" }
                        )
                    }
                };
                println!("{}  {:<16} {}", slot.id, slot.label, detail);
            }
        }

        Command::Slots {
            command: Some(SlotsCommand::AddTpm { new_pin_env }),
        } => {
            let mut vault = unlock.open(&path)?;
            let pin = Zeroizing::new(match &new_pin_env {
                Some(var) => std::env::var(var)
                    .map_err(|_| format!("environment variable `{var}` is not set"))?,
                None => {
                    let first =
                        Zeroizing::new(rpassword::prompt_password("PIN for the TPM factor: ")?);
                    let again = Zeroizing::new(rpassword::prompt_password("Again: ")?);
                    if *first != *again {
                        return Err("the two PINs do not match".into());
                    }
                    first.to_string()
                }
            });
            let id = add_tpm_factor(&mut vault, &pin)?;
            notify_daemon(vault.path());
            println!("added TPM factor {id}; the passphrase still opens the vault");
            eprintln!(
                "A wrong PIN counts toward this TPM's lockout, which everything else \
                 using the chip shares. `tpm2_getcap properties-variable` shows its limits."
            );
        }

        Command::Slots {
            command: Some(SlotsCommand::Rm { id }),
        } => {
            let mut vault = unlock.open(&path)?;
            let label = vault
                .slots()
                .iter()
                .find(|slot| slot.id == id)
                .map(|slot| slot.label.clone())
                .ok_or_else(|| format!("no factor {id}; `slots` lists them"))?;
            vault.remove_slot(id).map_err(|e| e.to_string())?;
            notify_daemon(vault.path());
            println!("removed factor {id} ({label})");
        }

        Command::Import {
            from,
            into,
            dry_run,
            replace,
        } => {
            let mut vault = unlock.open(&path)?;
            let before = vault.data().item_count();

            let summary = tokio::runtime::Runtime::new()?.block_on(
                locket_secret::import::import_from(&mut vault, &from, into.as_deref(), replace),
            )?;

            if dry_run {
                println!("would import {summary}");
                println!("(dry run; nothing written)");
            } else {
                save(&mut vault)?;
                println!("imported {summary}");
                println!(
                    "vault now holds {} item(s), up from {before}",
                    vault.data().item_count()
                );
            }
        }

        Command::ImportPass { store, gpg, into } => {
            let mut vault = unlock.open(&path)?;
            let store = match store {
                Some(s) => s,
                None => locket_import::pass::default_store_dir()
                    .ok_or("could not determine the password-store directory")?,
            };
            let summary =
                locket_import::pass::import_store(&mut vault, &store, &gpg, into.as_deref())?;
            save(&mut vault)?;
            report(&summary, &store);
        }

        Command::ImportKeepass {
            database,
            db_passphrase_env,
            keyfile,
            into,
        } => {
            let mut vault = unlock.open(&path)?;
            let db_pw = match &db_passphrase_env {
                Some(var) => std::env::var(var)
                    .map_err(|_| format!("environment variable `{var}` is not set"))?,
                None => {
                    rpassword::prompt_password(format!("Password for {}: ", database.display()))?
                }
            };
            let summary = locket_import::keepass::import_kdbx(
                &mut vault,
                &database,
                &db_pw,
                keyfile.as_deref(),
                into.as_deref(),
            )?;
            save(&mut vault)?;
            report(&summary, &database);
        }

        Command::ImportBitwarden { file, into } => {
            let mut vault = unlock.open(&path)?;
            let summary =
                locket_import::bitwarden::import_file(&mut vault, &file, into.as_deref())?;
            save(&mut vault)?;
            report(&summary, &file);
            eprintln!(
                "\nNow delete {} — it is a plaintext copy of every secret it held.",
                file.display()
            );
        }

        Command::ImportOnepassword { file, into } => {
            let mut vault = unlock.open(&path)?;
            let summary =
                locket_import::onepassword::import_file(&mut vault, &file, into.as_deref())?;
            save(&mut vault)?;
            report(&summary, &file);
            eprintln!(
                "\nNow delete {} — it is a plaintext copy of every secret it held.",
                file.display()
            );
        }

        Command::ImportProtonpass { file, into } => {
            let mut vault = unlock.open(&path)?;
            let summary =
                locket_import::protonpass::import_file(&mut vault, &file, into.as_deref())?;
            save(&mut vault)?;
            report(&summary, &file);
            eprintln!(
                "\nNow delete {} — it is a plaintext copy of every secret it held.",
                file.display()
            );
        }

        Command::ImportCsv { file, into } => {
            let mut vault = unlock.open(&path)?;
            let summary = locket_import::csv::import_file(&mut vault, &file, into.as_deref())?;
            save(&mut vault)?;
            report(&summary, &file);
            // The export is every credential you own, in the clear.
            eprintln!(
                "\nNow delete {} — it is a plaintext copy of every password it held.",
                file.display()
            );
        }

        Command::ImportEnv {
            dir,
            group_by,
            into,
            ..
        } => {
            let grouping = group_by.into();
            let mut vault = unlock.open(&path)?;
            let summary =
                locket_import::dotenv::import_dir(&mut vault, &dir, grouping, into.as_deref())?;
            save(&mut vault)?;
            report(&summary, &dir);
            eprintln!(
                "\nThe .env files are untouched. Delete them only once the projects read \
                 their configuration from locket."
            );
        }

        Command::ImportSsh { dir, into } => {
            let dir = match dir.or_else(locket_import::ssh::default_dir) {
                Some(d) => d,
                None => return Err("no ~/.ssh; pass --dir".into()),
            };
            let mut vault = unlock.open(&path)?;
            let summary = locket_import::ssh::import_dir(&mut vault, &dir, into.as_deref())?;
            save(&mut vault)?;
            report(&summary, &dir);
            eprintln!(
                "\nYour key files are untouched. Point SSH_AUTH_SOCK at locket's agent \
                 and confirm `ssh-add -l` lists them before removing anything."
            );
        }

        Command::ImportCloud {
            home, sqlite, into, ..
        } => {
            let home = match home.or_else(locket_import::cloud::home) {
                Some(h) => h,
                None => return Err("cannot find your home directory".into()),
            };
            let mut vault = unlock.open(&path)?;
            let summary =
                locket_import::cloud::import_home(&mut vault, &home, &sqlite, into.as_deref())?;
            save(&mut vault)?;
            report(&summary, &home);
            eprintln!(
                "\nThe source files still hold the same credentials in the clear. \
                 Rotate them, or remove them once the tools are reading from locket."
            );
        }

        Command::ImportTotp { file, into } => {
            let mut vault = unlock.open(&path)?;
            let summary = locket_import::totp::import_file(&mut vault, &file, into.as_deref())?;
            save(&mut vault)?;
            report(&summary, &file);
            eprintln!(
                "\nNow delete {} — it is a plaintext copy of every seed it held.",
                file.display()
            );
        }

        Command::Passwd {
            new_passphrase_env,
            memory_mib,
            passes,
            parallelism,
            rederive_only,
        } => {
            let mut vault = unlock.open(&path)?;
            let defaults = KdfParams::default();
            let m_cost = match memory_mib {
                // Checked: an overflow used to wrap to a small, valid cost in
                // a release build and weaken the vault without a word.
                Some(mib) => mib.checked_mul(1024).ok_or("--memory-mib is too large")?,
                None => defaults.m_cost,
            };
            let params = KdfParams {
                m_cost,
                t_cost: passes.unwrap_or(defaults.t_cost),
                p_cost: parallelism.unwrap_or(defaults.p_cost),
            };

            let new = if rederive_only {
                unlock.passphrase("passwd --rederive-only")?.to_owned()
            } else {
                match &new_passphrase_env {
                    Some(var) => std::env::var(var)
                        .map_err(|_| format!("environment variable `{var}` is not set"))?,
                    None => {
                        let first = rpassword::prompt_password("New passphrase: ")?;
                        let again = rpassword::prompt_password("Again: ")?;
                        if first != again {
                            return Err("the two passphrases do not match".into());
                        }
                        first
                    }
                }
            };
            if new.is_empty() {
                return Err("an empty passphrase is not a passphrase".into());
            }
            vault.change_passphrase(&new, params)?;
            save(&mut vault)?;
            if rederive_only {
                println!(
                    "re-derived at argon2id m={}KiB t={} p={} for {}",
                    params.m_cost,
                    params.t_cost,
                    params.p_cost,
                    path.display()
                );
            } else {
                println!("passphrase changed for {}", path.display());
            }
            let others = vault.slots().len().saturating_sub(1);
            if others > 0 {
                eprintln!("{others} other unlock factor(s) still open this vault.");
            }
        }

        Command::Export {
            file,
            format,
            i_understand_this_is_plaintext,
            kdbx_passphrase_env,
        } => {
            use locket_import::export;
            let format = export::Format::from(format);
            if format.is_plaintext() && !i_understand_this_is_plaintext {
                return Err("refusing to write plaintext secrets without \
                     --i-understand-this-is-plaintext (or use --format kdbx, \
                     which is encrypted)"
                    .into());
            }
            let vault = unlock.open(&path)?;
            match format {
                export::Format::Json => {
                    let count = export::to_json(&vault, &file, export::Existing::Refuse)?;
                    println!("exported {count} item(s) to {}", file.display());
                }
                export::Format::Csv => {
                    let (count, lossy) = export::to_csv(&vault, &file, export::Existing::Refuse)?;
                    println!("exported {count} item(s) to {}", file.display());
                    if lossy > 0 {
                        eprintln!(
                            "{lossy} item(s) had custom fields or attachments CSV cannot \
                             carry; use --format json to keep them"
                        );
                    }
                }
                export::Format::Kdbx => {
                    let kdbx_pw = match &kdbx_passphrase_env {
                        Some(var) => std::env::var(var)
                            .map_err(|_| format!("environment variable `{var}` is not set"))?,
                        None => {
                            let first =
                                rpassword::prompt_password("Passphrase for the new database: ")?;
                            let again = rpassword::prompt_password("Again: ")?;
                            if first != again {
                                return Err("the two passphrases do not match".into());
                            }
                            first
                        }
                    };
                    let count = export::to_kdbx(&vault, &file, &kdbx_pw, export::Existing::Refuse)?;
                    println!(
                        "exported {count} item(s) to {} (KDBX 4, encrypted)",
                        file.display()
                    );
                }
            }
            if format.is_plaintext() {
                eprintln!(
                    "\n{} now holds every secret in the vault in the clear. Delete it \
                     once you have moved them.",
                    file.display()
                );
            }
        }

        Command::Add {
            label,
            username,
            url,
            generate,
            length,
        } => {
            let mut vault = unlock.open(&path)?;
            let recipe = PasswordRecipe {
                length,
                ..Default::default()
            };
            let secret = if generate {
                let pw = generator::password(&recipe)?;
                eprintln!("generated a {length}-character password");
                pw.expose().to_owned()
            } else {
                rpassword::prompt_password("Secret: ")?
            };

            let mut item = Item::new(ItemKind::Login, &label).with_secret(secret);
            if let Some(u) = username {
                item = item
                    .with_field(Field::text(field_names::USERNAME, &u))
                    .with_attribute("username", u);
            }
            if let Some(u) = url {
                item = item.with_field(Field::text(field_names::URL, u));
            }

            let id = vault.add_item_default(item);
            save(&mut vault)?;
            println!("{id}");
        }
    }

    Ok(())
}

/// Items found in known breaches: id, label, and how often each was seen.
#[derive(Default)]
struct Breaches(Vec<(uuid::Uuid, String, u64)>);

impl Breaches {
    /// How often the item `id` was seen in breaches, if at all.
    ///
    /// By id: two items can share a label, and matching on it gave both the
    /// first one's count.
    fn count_for(&self, id: uuid::Uuid) -> Option<u64> {
        self.0.iter().find(|(i, _, _)| *i == id).map(|(_, _, n)| *n)
    }
}

/// Say what an import brought in, and what it left out and why.
///
/// The notes are where an importer names what it could not bring across —
/// an authenticator entry of a kind locket cannot generate, a store that did
/// not parse, a key the agent cannot serve — so every import prints them.
fn report(summary: &locket_import::ImportSummary, source: &std::path::Path) {
    println!("imported {summary} from {}", source.display());
    for note in &summary.notes {
        eprintln!("\n{note}");
    }
}

/// How the vault is being opened for this run.
enum Unlock {
    Passphrase(Zeroizing<String>),
    /// A slot key a TPM or a security key released.
    Key {
        kind: SlotKind,
        key: SymKey,
    },
}

impl Unlock {
    fn open(&self, path: &std::path::Path) -> locket_core::Result<Vault> {
        match self {
            Unlock::Passphrase(passphrase) => Vault::open(path, passphrase),
            Unlock::Key { kind, key } => Vault::open_with(
                path,
                &RawKeyOpener {
                    kind: *kind,
                    key: key.clone(),
                },
            ),
        }
    }

    /// The passphrase itself, for the few things that need the words rather
    /// than an open vault.
    fn passphrase(&self, what: &str) -> Result<&str, String> {
        match self {
            Unlock::Passphrase(passphrase) => Ok(passphrase),
            Unlock::Key { .. } => Err(format!(
                "`{what}` needs the passphrase; run it without --unlock-with"
            )),
        }
    }
}

/// Have a TPM or a security key release the key of the vault's slot for it.
fn hardware_key(
    with: UnlockWith,
    path: &std::path::Path,
    pin_env: Option<&str>,
) -> Result<Unlock, Box<dyn std::error::Error>> {
    let (kind, name) = match with {
        UnlockWith::Passphrase => unreachable!("the passphrase is not hardware"),
        UnlockWith::Tpm => (SlotKind::Tpm2, "TPM"),
        UnlockWith::SecurityKey => (SlotKind::Fido2, "security-key"),
    };
    // Before asking for a PIN that there would be nothing to try on.
    let slots = Vault::read_slots(path)?;
    if !slots.iter().any(|slot| slot.factor.kind() == kind) {
        return Err(format!("{} has no {name} factor", path.display()).into());
    }

    let pin = Zeroizing::new(match pin_env {
        Some(var) => {
            std::env::var(var).map_err(|_| format!("environment variable `{var}` is not set"))?
        }
        None => rpassword::prompt_password(match with {
            UnlockWith::SecurityKey => "Security key PIN (empty if it has none): ",
            _ => "TPM PIN: ",
        })?,
    });
    let key = match with {
        UnlockWith::Tpm => tpm_key(&slots, &pin)?,
        _ => {
            eprintln!("touch your security key…");
            security_key_key(&slots, Some(pin.as_str()).filter(|pin| !pin.is_empty()))?
        }
    };
    Ok(Unlock::Key { kind, key })
}

#[cfg(feature = "tpm")]
fn tpm_key(slots: &[Slot], pin: &str) -> Result<SymKey, Box<dyn std::error::Error>> {
    if pin.is_empty() {
        // Refused here rather than by the chip, where it would cost a strike.
        return Err("a TPM factor is released by its PIN".into());
    }
    // As text: an error leaving `main` is printed in its debug form, which
    // for these is a variant name.
    locket_tpm::Tpm::system()
        .and_then(|tpm| tpm.unlock_key(slots, Some(pin)))
        .map_err(|e| e.to_string().into())
}

#[cfg(not(feature = "tpm"))]
fn tpm_key(_slots: &[Slot], _pin: &str) -> Result<SymKey, Box<dyn std::error::Error>> {
    Err("this build has no TPM support".into())
}

#[cfg(feature = "tpm")]
fn add_tpm_factor(vault: &mut Vault, pin: &str) -> Result<uuid::Uuid, Box<dyn std::error::Error>> {
    locket_tpm::Tpm::system()
        .and_then(|tpm| tpm.enroll_into(vault, pin))
        .map_err(|e| e.to_string().into())
}

#[cfg(not(feature = "tpm"))]
fn add_tpm_factor(
    _vault: &mut Vault,
    _pin: &str,
) -> Result<uuid::Uuid, Box<dyn std::error::Error>> {
    Err("this build has no TPM support".into())
}

#[cfg(feature = "fido")]
fn security_key_key(
    slots: &[Slot],
    pin: Option<&str>,
) -> Result<SymKey, Box<dyn std::error::Error>> {
    locket_fido::unlock_key(slots, pin).map_err(|e| e.to_string().into())
}

#[cfg(not(feature = "fido"))]
fn security_key_key(
    _slots: &[Slot],
    _pin: Option<&str>,
) -> Result<SymKey, Box<dyn std::error::Error>> {
    Err("this build has no security-key support".into())
}

/// Write the vault, then tell a running daemon that it changed.
fn save(vault: &mut Vault) -> Result<(), Box<dyn std::error::Error>> {
    vault.save()?;
    notify_daemon(vault.path());
    Ok(())
}

/// How long a running daemon gets to answer before this tool carries on.
const DAEMON_PATIENCE: std::time::Duration = std::time::Duration::from_secs(5);

/// Tell a running daemon to re-read the vault file just written.
///
/// Best effort, and silent unless a daemon was there and could not be told:
/// the write has already succeeded either way, and a daemon that missed this
/// catches up at its own next write or unlock.
fn notify_daemon(vault: &std::path::Path) {
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return;
    };
    let told = runtime.block_on(async {
        tokio::time::timeout(
            DAEMON_PATIENCE,
            locket_secret::client::reload_running(vault),
        )
        .await
    });
    match told {
        Ok(None | Some(Ok(_))) => {}
        Ok(Some(Err(e))) => eprintln!(
            "saved, but the running daemon could not be told to re-read the vault ({e}); \
             applications see this change after the daemon's next write or unlock"
        ),
        Err(_) => eprintln!(
            "saved, but the running daemon did not answer; applications see this change \
             after the daemon's next write or unlock"
        ),
    }
}

/// Read one y/N answer from stdin. The prompt is already printed.
fn confirm() -> Result<bool, Box<dyn std::error::Error>> {
    use std::io::Write as _;
    std::io::stderr().flush()?;
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    Ok(matches!(answer.trim(), "y" | "Y" | "yes"))
}

/// Resolve a label or id to exactly one *trashed* item.
fn find_trashed(vault: &Vault, query: &str) -> Result<uuid::Uuid, Box<dyn std::error::Error>> {
    let needle = query.to_lowercase();
    let matches: Vec<_> = vault
        .data()
        .trash
        .iter()
        .filter(|t| t.item.label.to_lowercase() == needle || t.item.id.to_string() == needle)
        .collect();
    match matches.len() {
        0 => Err(format!("nothing in the trash matches `{query}`").into()),
        1 => Ok(matches[0].item.id),
        n => Err(format!("`{query}` matches {n} trashed items; use the id").into()),
    }
}

/// A best-effort MIME type from the file extension; the fallback is honest.
fn mime_for(name: &str) -> &'static str {
    match name.rsplit('.').next().map(str::to_lowercase).as_deref() {
        Some("pdf") => "application/pdf",
        Some("txt") => "text/plain",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("json") => "application/json",
        _ => "application/octet-stream",
    }
}

/// Resolve a label or id to exactly one item.
///
/// Exact matches first, so an item called `github` is reachable even when
/// three others merely mention it. An ambiguous substring is an error rather
/// than a guess: the commands using this delete and overwrite things, or
/// print a secret for a script to use.
fn find_item(vault: &Vault, query: &str) -> Result<uuid::Uuid, Box<dyn std::error::Error>> {
    let needle = query.to_lowercase();

    let exact: Vec<_> = vault
        .data()
        .all_items()
        .map(|(_, i)| i)
        .filter(|i| i.label.to_lowercase() == needle || i.id.to_string() == needle)
        .collect();
    if exact.len() == 1 {
        return Ok(exact[0].id);
    }
    if exact.len() > 1 {
        return Err(format!(
            "`{query}` matches {} items exactly; use the id instead",
            exact.len()
        )
        .into());
    }

    let loose: Vec<_> = vault
        .data()
        .all_items()
        .map(|(_, i)| i)
        .filter(|i| i.matches(query))
        .collect();
    match loose.len() {
        0 => Err(format!("no item matching `{query}`").into()),
        1 => Ok(loose[0].id),
        _ => {
            // Printed rather than folded into the error, because `main` shows
            // errors through `Debug` and a multi-line one comes out with
            // literal `\n` in it.
            eprintln!("`{query}` matches {} items:", loose.len());
            for item in loose.iter().take(10) {
                eprintln!("  {}  {}", item.id, item.label);
            }
            if loose.len() > 10 {
                eprintln!("  … and {} more", loose.len() - 10);
            }
            Err("be more specific, or use one of those ids".into())
        }
    }
}

/// Which factor opens the vault.
#[derive(Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum UnlockWith {
    Passphrase,
    Tpm,
    SecurityKey,
}

/// CLI spelling of [`locket_import::export::Format`].
#[derive(Debug, Clone, Copy, clap::ValueEnum)]
enum ExportFormat {
    /// Every field, tag, expiry and attachment; not the edit history.
    /// Plaintext.
    Json,
    /// The flat file every manager imports. Loses custom structure. Plaintext.
    Csv,
    /// An encrypted KeePass database, opened directly by KeePassXC.
    Kdbx,
}

impl From<ExportFormat> for locket_import::export::Format {
    fn from(f: ExportFormat) -> Self {
        match f {
            ExportFormat::Json => Self::Json,
            ExportFormat::Csv => Self::Csv,
            ExportFormat::Kdbx => Self::Kdbx,
        }
    }
}

/// CLI spelling of [`locket_import::dotenv::Grouping`].
///
/// A separate type so the importer's API does not have to depend on clap.
#[derive(Debug, Clone, Copy, clap::ValueEnum)]
enum EnvGrouping {
    /// One item per .env file, every variable a field.
    File,
    /// One item per vendor within a file, inferred from the key prefix.
    Service,
    /// One item per variable.
    Variable,
}

impl From<EnvGrouping> for locket_import::dotenv::Grouping {
    fn from(g: EnvGrouping) -> Self {
        match g {
            EnvGrouping::File => Self::PerFile,
            EnvGrouping::Service => Self::PerService,
            EnvGrouping::Variable => Self::PerVariable,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two items can share a label. The JSON report matched breach counts
    /// by label, so each was given the first one's count.
    #[test]
    fn a_breach_count_belongs_to_its_own_item() {
        let (first, second) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
        let breaches = Breaches(vec![
            (first, "GitHub".into(), 3),
            (second, "GitHub".into(), 70),
        ]);
        assert_eq!(breaches.count_for(first), Some(3));
        assert_eq!(breaches.count_for(second), Some(70));
        assert_eq!(breaches.count_for(uuid::Uuid::new_v4()), None);
    }
}
