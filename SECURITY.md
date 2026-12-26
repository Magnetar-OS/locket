# Security policy

locket holds the credentials of whoever runs it, so the honest starting point
is this: **it has been written and reviewed by one person, and audited by
nobody.** Treat it accordingly. Nothing below is a claim that it is safe; it is
a description of what has been checked and how to tell me when it is not.

## Reporting a vulnerability

Report privately first, via GitHub's [private vulnerability
reporting](https://github.com/Magnetar-OS/locket/security/advisories/new) on
this repository. If that is unavailable to you, open an issue saying only that
you have a security report and how to reach you — no details in the issue.

Please include what you need to include and nothing you would rather not: a
description, the version or commit, and ideally the steps that reproduce it.

You will get an acknowledgement. If the report is valid you will be credited in
the advisory unless you ask not to be. There is no bounty; this is one person's
project.

## The threat model

[docs/threat-model.md](docs/threat-model.md) sets out what each component
trusts, what reaches it, and what an attacker with the vault file, with a
process on your session, with a hostile browser extension or with a
sandboxed application can and cannot do — including the exposures that are
deliberate and the two things vault format 4 changed about deletion.

## What is in scope

Anything that lets code or a person reach secrets they should not:

* recovering vault contents without a factor that opens it — the passphrase, an
  enrolled TPM, an enrolled security key;
* a `libsecret` client, Flatpak application or browser extension obtaining a
  secret belonging to another origin, application or item;
* the SSH agent signing with a key the caller should not be able to use, or
  after the vault has been locked;
* the PAM module affecting the authentication decision, or leaking a token;
* a local process escalating through the unlock socket, the agent socket or
  `org.locket.Manager1`;
* a sync server, or one of its accounts, reading or changing what is in a vault,
  or reaching another account's file.

## What is out of scope

* An attacker who is already running code as your user *while the vault is
  unlocked*. The unlocked daemon holds the key in memory and serves any client
  on your session bus; that is what a session secret store is. Locking is the
  defence, which is why the vault locks on idle, on session lock and on
  suspend.
* Physical attacks on an unlocked machine.
* Weak passphrases. Argon2id makes guessing expensive, not impossible; the
  strength meter on vault creation is the mitigation, and it is advice.
* Data the vault retains on purpose. A deleted item waits in the trash until
  its retention window expires, and a replaced password stays in the item's
  history — both inside the encrypted body. See
  [the threat model](docs/threat-model.md#what-trash-and-history-changed) for
  what that means after rotating a compromised credential.
* The 1024-bit Diffie-Hellman group in the Secret Service transport. It is
  fixed by the wire format `libsecret` implements, it protects secrets in
  transit on your own session bus only, and the alternative that clients
  actually negotiate otherwise is plaintext.

## What has and has not been verified

Verified against the real software that consumes it — `libsecret`, a sandboxed
Flatpak through `xdg-desktop-portal`, OpenSSH, `pamtester`, a real TPM for
enrolment and `swtpm` for unlocking — and covered by the test suite. See the Verified section of the README, which says
in each case what was actually run.

Sync was run between a Linux machine and a Mac, through the server under
`wrangler dev`: a passkey and a password made on either were used in Chrome on
the other. The Mac app's dialogs were pressed by its tests, and Chrome and
Firefox were driven against it.

**Not verified on the Mac:** locking on sleep and with the screen, opening at
login, and the menu itself, Set Up Sync and Set Up Browsers included. The code
is there and nobody has watched it work. **Not verified for sync:** the server
on Cloudflare itself.

**Not verified:** anything involving a FIDO2 token on hardware. The code paths
exist and are unit-tested against a software stand-in; no physical token has
ever been attached, which is why a security-key factor cannot be added from
the application. Unlocking with a TPM factor has been run against `swtpm`
only; the window's and the unlock dialog's own controls for it have not been
driven at all. There has been no external review and no reproducible-build
story. Fuzzing exists but is bounded rather than a campaign: five targets over
the vault parser, the SSH agent wire protocol, the Secret Service session
transport and two importers, run for a minute each on every CI pass — no
overnight soak.

## Supported versions

The latest release, and the tip of `main`. Fixes are not backported to
older releases.
