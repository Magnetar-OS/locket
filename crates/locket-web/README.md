# locket-web

The rules for what a web page, through locket's browser extension, may have
from a vault: which saved login belongs to which site, when a password may be
released or replaced, and how passkeys are made and used. The Linux daemon and
the macOS helper both answer the extension with this crate.

It asks nobody anything itself. Each operation that needs a person's yes hands
back a `Question` for the caller to put to them.
