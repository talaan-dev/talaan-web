# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/).

## [0.4.2] - Unreleased

### Security
- **Changing your own password needs your current one.** `/ui/password` set a new password without it, so anyone
  holding a user's open session could change it and lock the user out (found by Franco and Louie). Now:
  - on your own entry the form asks for the current password; it is checked like a login, so a wrong one counts
    towards the account lockout;
  - setting someone else's password (a reset by an admin or a delegated user, as the access rules allow) needs no
    current password, and the entry's history keeps who did it (`modifiersName`).
- **A password change ends the user's other logins** (Patrick's MEDIUM-3). The signed login cookie now carries a
  keyed stamp of the user's stored password, checked on every request. Any change, from the web UI, LDAP, SCIM or an
  admin reset, logs out every older session of that user. Whoever changed their own password stays logged in with a
  new cookie. Admin logins carry the admin password's epoch (talaan-core 0.4.4 `Directory::admin_epoch`), so changing
  the configured admin password ends them too. The check is stateless, so it works on every cluster member.
- **The login form has a CSRF token** (Patrick's LOW-7). The login page sets a short-lived `talaan_login` cookie
  (`SameSite=Strict`, `Path=/ui/login`, 15 minutes), and the form must carry its token, so another site can't log
  a browser in to an account of its choosing.

### Changed
- A user's web logins also end once when a hash migrated from another directory is upgraded to Argon2id at their
  next LDAP login (the stored password changes).
- Cookies from 0.4.1 and earlier are no longer accepted (the format gained the stamp), so everyone logs in once
  after the upgrade.
- Needs talaan-core 0.4.4.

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
