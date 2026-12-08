# AGENTS.md

easysshkey (`sshkeymanager`) is an interactive bash script that generates and imports SSH keys, configures hosts and checks local SSH security, for people who manage their own keys.

## Rules

This app follows the overcuriousity dev manifest **v2026.11.3**:
https://github.com/overcuriousity/overcuriousity-dev-manifest/tree/v2026.11.3/manifest

- Language: shell (bash). Kind: cli.
- Read `manifest/52-shell.md` and the general pages before changing behaviour or ops.

## Deviations

| Rule | Deviation | Why | Status |
|---|---|---|---|
| SH-01 | `set -uo pipefail` without `-e`. | An interactive menu must not end the session when one command fails; failures are handled at each call site (see the comment above the `set` line). | accepted |
| SH-04 | `install.sh` downloads from GitHub; offline use means copying the release files by hand (`AIRGAP.md`). | Not built yet. | planned |

## Commands

- `shellcheck -S style sshkeymanager.sh install.sh`
- `bash sshkeymanager.sh --dry-run`
- Release: set `VERSION` in `sshkeymanager.sh`, add its `## [YYYY.M.N] - date` section to `CHANGELOG.md`, then push the tag `vYYYY.M.N`.
