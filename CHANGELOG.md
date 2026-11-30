# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/).

## [0.4.1] - 2026-11-30

### Changed
- History lines show the directory's change number (`#42`), the one time travel uses, instead of numbering the
  entry's own changes 1, 2, 3, which never matched the amber page's "change #N" (by Carl). Ships with Talaan 0.5.0.
- talaan-core and talaan-store-redb come from crates.io by version (core 0.4.3), like the server.

## [0.4.0] - 2026-11-30

### Added
- Web UI under /ui: log in, browse, search, entry history with changed attributes, time travel
  (as of a change number or time), edit as text, add, delete, set password, unlock.
- Signed session cookies, CSRF tokens, strict CSP with no scripts, per-request account check.

### Known limits
- Search shows the first 500 matches (no paging).
- Without `session_secret`, logins end when the server restarts and do not carry across members.
