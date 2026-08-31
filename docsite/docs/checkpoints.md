# Checkpoints and Archive

Config files and secrets change over time — and a bad change to either can take a service down. Cicada keeps history on both.

## Checkpoints

A **checkpoint** is a stored version of a file's or secret's data, encrypted at rest like the live data.

With checkpointing **enabled** (the default), every data change automatically records a checkpoint first, so edit history accumulates without anyone thinking about it. The mode is set per [filesystem](./filesystems.md) with per-file override, and individual API writes can force or skip a checkpoint regardless of mode. Checkpoints can also be given a **name and description** at write time — "known good before cutover" beats scanning timestamps during an incident.

Checkpoints are listed per file or secret, and any checkpoint's contents can be read back and re-applied to roll back a bad change. Rolling back is itself a data change, so with checkpointing enabled it records a checkpoint too — you can roll forward again.

Managing checkpoints (renaming, deleting, changing their encryption key) is admin-only. When a file or secret is rotated to a new [encryption key](./encryption.md), its checkpoints are rotated along with it.

For high-churn files where history is noise, set the file's (or filesystem's) checkpointing mode to `Disabled`.

## Archive

Deleting an **active** file, folder, secret, filesystem, environment, secret provider, filesystem provider, key provider, or encryption key doesn't destroy it — it moves it to the archive. Archived resources disappear from normal listings and from device mounts, but remain encrypted in the database and can be **restored** at any time (folders restore with their whole subtree; name collisions get a ` (restored)` suffix).

Deleting an **archived** resource is permanent.

This two-step delete means a fat-fingered delete of a production config file is a restore away from recovery — while still giving you a real way to purge data for good when you mean it.
