# frzr

frzr is a deployment and automatic update mechanism for operating systems. It deploys pre-built systems via read-only btrfs subvolumes, thus ensuring safe and atomic updates that never interrupt the user.

Updated system images are downloaded at boot time and deployed to an entirely separate subvolume so as not to interfere with the currently running system. Upon next boot, the newly installed system is started and the old one is deleted, completely seamlessly and invisibly.

Persistence is handled by making `/home` and `/var` separate subvolumes mounted into the read-only root.
`/etc` is made read-write via overlayfs.

## Unlock audit log

`frzr-unlock` records each privileged invocation in `/var/log/frzr/unlock.log` on the persistent `/var` subvolume. The records identify the caller, systemd unit or session when available, boot ID, EFI write stage and exit status. An invocation ID groups the records for one run.

The script syncs its checkpoints before the EFI writes. A checkpoint without a later completion record shows where an interrupted invocation was last recorded. If the script cannot persist a required checkpoint, it stops before the corresponding write.

The next event after the active log reaches 256 KiB or crosses into a new UTC day compresses the old log. The script keeps up to 14 archives and numbers the newest `unlock.log.1.zst`. Use `sudo cat /var/log/frzr/unlock.log` to read the active log and `sudo zstd -dc /var/log/frzr/unlock.log.1.zst` to read the newest archive.
