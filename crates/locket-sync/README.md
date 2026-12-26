# locket-sync

Keeps a locket vault in step with other machines through a sync server: the
Worker in `sync-server/`, which stores one file per account.

What leaves the machine is the vault file as it is on disk, sealed. This crate
never sees the vault's key; whoever holds it does the merging. Nothing here
runs until somebody signs in to a server they name.
