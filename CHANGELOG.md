# Changelog

All notable changes are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions are CalVer `YYYY.M.N`.

## [Unreleased]

## [2026.12.2] - 2026-12-08

### Fixed
- Remote sshd configuration leaves terminal input available for interactive sudo authentication.

## [2026.12.1] - 2026-12-08

### Fixed
- Public-key deployment can retry with an existing private key when normal authentication fails.

## [2026.12.0] - 2026-12-08

### Fixed
- Ed25519 and hardware key generation no longer abort on an unset key size.

## [2026.11.0] - 2026-11-29

### Added
- Releases from a `vYYYY.M.N` tag carry `sshkeymanager.sh`, `install.sh`, `SHA256SUMS` and build provenance.
- `VERSION` in the script, shown by `--help`; `AGENTS.md`, `SECURITY.md`, `AIRGAP.md`.

### Changed
- CI actions pinned to commit SHAs with read-only permissions; Dependabot keeps them current.
