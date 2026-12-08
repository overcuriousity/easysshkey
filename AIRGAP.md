# Airgapped install

`sshkeymanager` needs bash and OpenSSH, nothing from the network.

## What to carry across

From the release page: `sshkeymanager.sh` and `SHA256SUMS`. Check them with `sha256sum -c SHA256SUMS --ignore-missing`.

## Install

```sh
install -m 0755 sshkeymanager.sh ~/.local/bin/sshkeymanager
```

## Update and rollback

Replace the file; keep the previous one to roll back.
