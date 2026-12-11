# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed

- Requires talaan-store-redb 0.4.4 and talaan-core 0.4.23 (index keys follow the matching rules).

### Changed
- crates.io metadata: homepage and categories; the README's install line says the minor version, so it can't go
  stale.

## [0.5.5] - 2026-12-04

### Security
- `spa_router` refuses to start when anything under `assets_dir` is a symlink (or another non-regular file):
  tower-http's `ServeDir` follows symlinks, so one could serve a file from outside `assets_dir`. Copy the UI's
  build with `cp -RL` (the talaan-web-tailwind image does, from its #24). Found by the 0.6.0 security review
  (LOW-2).

## [0.5.4] - 2026-12-04

### Added
- **Must change at next login** (talaan-core 0.4.11; offered only where the server enforces it, as Talaan 0.6.0
  does by default):
  - `/ui/api`: `POST /ui/api/password/reset` takes `must_change: true`. `/me` reports
    `features.must_change_at_next_login` (whether the server enforces it) and `must_change_password`; while it's
    pending, `/me` has only the Me section and the user's `uid`, `cn` and `mail` (for the password checklist), and
    every other call answers 403 `urn:talaan:problem:password-change-required`. `POST /ui/api/session` says
    `must_change_password` so the UI goes straight to the change form. A reset asking for it on a server that
    doesn't enforce it is refused (400), never silently ignored.
  - The classic UI: resetting someone else's password offers "Ask for a new password at the next login",
    unchecked. A user marked so lands on a new page, `/ui/change-password` ("Your password was reset. Choose a new
    one to continue."), right after logging in, and every other page sends them there until they've changed it.
- The new-password fields take their length limits from the server's password policy.

### Changed
- talaan-core 0.4.11.

## [0.5.3] - 2026-12-03

### Changed
- **The password rules are the server's.** `/ui/api/password/policy` returns talaan-core 0.4.10's `password_policy()`
  as `{min_length, max_length, require_classes, forbid_uid}` (what Talaan 0.6.0's `[password]` sets), instead of a
  fixed 8 characters. The web UI no longer checks a length of its own: core applies the policy on every path, and
  its refusal (own change or reset) is a 422 `password-policy` problem naming the rule broken, never the password.
  The classic password form, which counted bytes rather than characters, now leaves the rules to core too.
  **If you embed talaan-web** without setting a policy (`Directory::with_password_policy`): core's default accepts any
  non-empty password, so the web UI's former 8-character minimum is gone; set a policy to keep one. The Talaan binary
  sets 8 from its `[password]` section (0.6.0). "No maximum" is reported as 2^53 − 1, the largest number a browser
  represents exactly.
- talaan-core 0.4.10.

## [0.5.2] - 2026-12-03

### Changed
- **Web logins are counted as `http`.** The login form (`/ui/login`) and `/ui/api/session` check the password with
  talaan-core 0.4.9's `bind_via(…, "http", …)`, so `talaan_logins_total` shows web-UI sign-ins, and a password
  spray through the web UI, under `protocol="http"` instead of `ldap` (found by Patrick). Successes and failures
  alike; a password change already counts as `password_change`.
- talaan-core 0.4.9.

## [0.5.1] - 2026-12-01

### Added
- **`spa_router(assets_dir)`: serves talaan-web-tailwind's built files under `/ui`**, next to the API router
  (`UiMode::ApiOnly`), as its `docs/API-NEEDS.md` asks:
  - files through tower-http's `ServeDir` (no hand-made path joins, so nothing outside `assets_dir` is reachable);
  - a page the app routes (any other `GET /ui/…` asking for `text/html`) gets `index.html`; a missing file that
    isn't a page is a 404, and `/ui/api/…` is never answered with `index.html`;
  - every `index.html` carries a fresh CSP style nonce (244 random bits) in its `csp-nonce` meta tag and in
    `style-src`, and is never cached; hashed files under `/ui/assets/` are cached for a year (`immutable`);
  - the `/ui` headers: a strict Content-Security-Policy (no inline scripts, no `unsafe-inline`), `nosniff`,
    `Referrer-Policy`, `Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy` and `Permissions-Policy`.
  It fails to start when `assets_dir` has no `index.html`.

### Security
- **talaan-core 0.4.7** (GHSA-g898-9h32-wpw2, High): a search filter on `userPassword` no longer matches anything,
  so the search page and `/ui/api/search` can't be used to read password hashes a character at a time. Regression
  tests cover both, with every filter type, `userPassword;x`, a user and the admin, and `asOf` (the tests fail on
  talaan-core 0.4.6).

## [0.5.0] - 2026-12-01

### Added
- **`/ui/api`, the JSON API for talaan-web-tailwind** (`WebConfig::ui = UiMode::ApiOnly`; the default `Classic` keeps
  the server-rendered pages and serves no API). It follows the client's contract (talaan-web-tailwind
  `docs/API-NEEDS.md` and `src/api/types.ts`): sign-in and sign-out, `me`, search, an entry's history, the change
  feed, edits, your own password, password resets, unlocking, rights, the timeline and the cluster status.
  - Same login cookie and checks as the pages (signed, password-stamped, 8 hours). Every write needs the
    `x-csrf-token` header and a same-site request (`Sec-Fetch-Site`, or `Origin` matching `Host`; with a Secure
    cookie the `Origin` must be `https://`). Every call is rate-limited like LDAP.
  - Answers are `no-store`, with no CORS; errors are `application/problem+json` with `urn:talaan:problem:*` types.
  - `userPassword` (with any option, such as `userPassword;x`) changes only through the password endpoints; your own
    needs the current one.
  - **Directory managers** (talaan-core 0.4.6 `is_directory_manager`: the configured admin, or anyone the rules let
    read and write every naming context) get `can.admin`, the People, Groups and History sections, and the change
    feed. Worked out on every request, so leaving the group ends it at once. The cluster status and unlocking are
    the configured admin's alone, shown by `can.configured_admin`. Everyone else's sections are Org and Me; every endpoint still checks each request.
  - Cluster member URLs never carry `user:password@`.

### Changed
- **Breaking:** `WebConfig` has new fields, `ui` and `cluster` (`ClusterStatus`, a callback returning the Raft status
  as JSON). Build it with `..Default::default()`.
- talaan-core 0.4.6.

## [0.4.2] - 2026-12-01

### Security
- **Changing your own password needs your current one.** `/ui/password` set a new password without it, so anyone
  holding a user's open session could change it and lock the user out (found by Franco and Louie). Now:
  - on your own entry the form asks for the current password; it is checked like a login, so a wrong one counts
    towards the account lockout;
  - setting someone else's password (a reset by an admin or a delegated user, as the access rules allow) needs no
    current password, and the entry's history keeps who did it (`modifiersName`).
- **A password change ends the user's other logins** (found by Patrick). The signed login cookie now carries a
  keyed stamp of the user's stored password, checked on every request. Any change, from the web UI, LDAP, SCIM or an
  admin reset, logs out every older session of that user. Whoever changed their own password stays logged in with a
  new cookie. Admin logins carry the admin password's epoch (talaan-core 0.4.4 `Directory::admin_epoch`), so changing
  the configured admin password ends them too. The check is stateless, so it works on every cluster member.
- **The login form has a CSRF token** (found by Patrick). The login page sets a short-lived `talaan_login` cookie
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
