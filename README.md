# talaan-web

The web UI for Talaan: browse, search, edit and time-travel the directory in a browser.

**Docs:** [Web UI](https://talaan-dev.github.io/docs/guides/web-ui.html).

Part of [Talaan](https://github.com/talaan-dev/talaan), a lightweight LDAPv3 + SCIM directory server with a full
change history. The UI is a module of the server (off by default: `[modules] web = true`), served under `/ui` on its
HTTP listener.

- **Browse and search** the tree. A bare word finds people by uid, name or mail; `(filter)` syntax works too.
- **History**: every change to an entry, who made it, when, and which attributes it touched.
- **Time travel**: see any entry, and what was under it, as it was at a change number or a moment. The page turns
  amber so you can't mistake the past for now.
- **Change**: edit attributes as `name: value` lines, add and delete entries, set passwords, unlock accounts. Changing
  your own password asks for the current one; any password change ends that user's other logins.

Every action runs as the logged-in user: the same access rules, lockout and rate limits as LDAP, and every change is
recorded with that user as the actor. Logins are signed cookies (HttpOnly, SameSite=Strict, 8 hours) with a CSRF
token on every form. The pages carry no scripts, and the Content-Security-Policy forbids them. Set
`[web] session_secret_file` to the same secret on every member, so a login works on any of them. In a cluster, a
change made on a follower shows where the leader is.

**The JSON API for the modern UI** (`UiMode::ApiOnly`): instead of these pages, the server offers only `/ui/api`, the
contract [talaan-web-tailwind](https://github.com/talaan-dev/talaan-web-tailwind) is built on (its
`docs/API-NEEDS.md`). The same login cookie and access rules apply, plus a CSRF header and a same-site check on every
write; answers are never cached, there is no CORS, and errors are `application/problem+json`. A *directory manager*
(the configured admin, or anyone the access rules let read and write the whole tree) gets the admin views and the
change feed; the cluster page and unlocking or disabling accounts stay the configured admin's. `spa_router(assets_dir)`
serves that UI's built files under `/ui` beside the API, with an SPA fallback, a fresh CSP nonce per page and strict
headers.

Try it: `cargo run --example demo`, then open http://127.0.0.1:8099/ui (`cn=admin,dc=example,dc=org` / `adminpw`).

```toml
[dependencies]
talaan-web = "0.5.2"
```

License: Apache-2.0
