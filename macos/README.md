# Locket for macOS

A menu bar app that unlocks a Locket vault and answers the browser extension:
filling, saving, and passkeys. Editing the vault, the SSH agent and the system
keyring are on Linux only.

## Build

Needs macOS 14, Xcode's command line tools and Rust.

```sh
macos/build-app.sh
cp -R macos/build/Locket.app /Applications/
```

The app is signed for the machine that built it. To give it to somebody else,
set `SIGN_IDENTITY` to a Developer ID and have Apple notarize it; the script
does not do the second.

## Set up

1. Open Locket. It looks for `~/Library/Application Support/locket/default.vault`.
   Without one it offers to make one; to use a vault you have, choose **Set Up
   Sync…** or share that folder with Syncthing first.
2. Load the extension from [extension/](../extension/README.md) in your browser.
3. Choose **Set Up Browsers…** in Locket's menu.

Safari is not supported: it takes extensions only from inside an app of their
own.

## Behaviour

Every password, saved login and passkey is asked about in a dialog of Locket's
own, one at a time, and no answer is a no. The vault locks after 15 minutes
without use, when the Mac sleeps, and with the screen. The last two have not been
tested; [SECURITY.md](../SECURITY.md#what-has-and-has-not-been-verified) lists
what has.

The app syncs every minute, on unlocking, and with **Sync Now**. It merges the
`.sync-conflict` files Syncthing leaves beside the vault.

## Inside

`crates/locket-mac` holds the vault, the socket and the sync, as a static
library; `Sources/` is the menu and dialogs. The browser starts
`locket-mac-host`, which passes messages to the app and holds nothing.

Tests: `cargo test -p locket-mac`, then `swift test` here, with
`LOCKET_RUST_LIB` set to the folder `liblocket_mac.a` is in.
