use super::*;
use axum::body::{Body, to_bytes};
use axum::http::Request;
use talaan_core::Principal;
use tower::ServiceExt;

const SUFFIX: &str = "dc=example,dc=org";
const ALICE: &str = "uid=alice,ou=people,dc=example,dc=org";

struct World {
    app: Router,
    dir: Arc<Directory>,
    _tmp: tempfile::TempDir,
}

fn world() -> World {
    world_with("adminpw")
}

/// A server with its own store and this admin password, sharing the session secret.
fn world_with(admin_pw: &str) -> World {
    world_observed(admin_pw, None)
}

fn world_observed(admin_pw: &str, observer: Option<Arc<dyn talaan_core::Observer>>) -> World {
    world_full(admin_pw, observer, false)
}

/// With must-change-at-next-login enforced (`enforce`) or not.
fn world_full(
    admin_pw: &str,
    observer: Option<Arc<dyn talaan_core::Observer>>,
    enforce: bool,
) -> World {
    let tmp = tempfile::tempdir().unwrap();
    let store = talaan_store_redb::RedbStore::open(&tmp.path().join("t.redb")).unwrap();
    let mut d = Directory::new(
        Arc::new(store),
        vec![],
        SUFFIX,
        "cn=admin,dc=example,dc=org",
        admin_pw,
    )
    .unwrap();
    if let Some(o) = observer {
        d = d.with_observer(o);
    }
    let dir = Arc::new(d.with_enforce_must_change(enforce));
    dir.bootstrap(&[SUFFIX.to_string()]).unwrap();
    dir.add(
        &Principal::Admin("cn=test".into()),
        Entry::new(ALICE)
            .with("objectClass", &["top", "inetOrgPerson"])
            .with("uid", &["alice"])
            .with("cn", &["Alice"])
            .with("sn", &["Before"])
            .with("userPassword", &["secret123"]),
    )
    .unwrap();
    let app = router(
        dir.clone(),
        WebConfig {
            session_secret: Some(b"test-secret".to_vec()),
            secure_cookie: false,
            ..Default::default()
        },
    );
    World {
        app,
        dir,
        _tmp: tmp,
    }
}

struct Res {
    status: StatusCode,
    headers: HeaderMap,
    body: String,
}

async fn send(w: &World, req: Request<Body>) -> Res {
    let r = w.app.clone().oneshot(req).await.unwrap();
    let status = r.status();
    let headers = r.headers().clone();
    let body = String::from_utf8(to_bytes(r.into_body(), 1 << 20).await.unwrap().to_vec()).unwrap();
    Res {
        status,
        headers,
        body,
    }
}

async fn get(w: &World, uri: &str, cookie: Option<&str>) -> Res {
    let mut b = Request::get(uri);
    if let Some(c) = cookie {
        b = b.header(header::COOKIE, c);
    }
    send(w, b.body(Body::empty()).unwrap()).await
}

async fn post(w: &World, uri: &str, cookie: Option<&str>, form: &[(&str, &str)]) -> Res {
    let body: Vec<String> = form
        .iter()
        .map(|(k, v)| format!("{}={}", q(k), q(v)))
        .collect();
    let mut b =
        Request::post(uri).header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    if let Some(c) = cookie {
        b = b.header(header::COOKIE, c);
    }
    send(w, b.body(Body::from(body.join("&"))).unwrap()).await
}

/// POST the login form as a browser does: from the login page, with its cookie and token.
async fn login_post(w: &World, form: &[(&str, &str)]) -> Res {
    let page = get(w, "/ui/login", None).await;
    let set = page.headers[header::SET_COOKIE].to_str().unwrap();
    assert!(
        set.contains("HttpOnly")
            && set.contains("SameSite=Strict")
            && set.contains("Path=/ui/login")
    );
    let cookie = set.split(';').next().unwrap().to_string();
    let token = csrf_in(&page.body);
    let mut f = form.to_vec();
    f.push(("csrf", &token));
    post(w, "/ui/login", Some(&cookie), &f).await
}

async fn login(w: &World, user: &str, pw: &str) -> String {
    let r = login_post(
        w,
        &[("user", user), ("password", pw), ("next", "/ui/entry")],
    )
    .await;
    assert_eq!(
        r.status,
        StatusCode::SEE_OTHER,
        "login of {user}: {}",
        r.body
    );
    let set = r.headers[header::SET_COOKIE].to_str().unwrap();
    assert!(set.contains("HttpOnly") && set.contains("SameSite=Strict"));
    set.split(';').next().unwrap().to_string()
}

fn csrf_in(body: &str) -> String {
    let at = body
        .find(r#"name="csrf" value=""#)
        .expect("a form with a csrf token")
        + 19;
    body[at..].split('"').next().unwrap().to_string()
}

#[tokio::test]
async fn login_gate_headers_and_redirects() {
    let w = world();
    let r = get(&w, "/ui/entry", None).await;
    assert_eq!(
        r.status,
        StatusCode::SEE_OTHER,
        "not logged in: sent to log in"
    );
    let r = get(&w, "/ui/login", None).await;
    let csp = r.headers["content-security-policy"].to_str().unwrap();
    assert!(csp.contains("default-src 'none'") && csp.contains("frame-ancestors 'none'"));
    assert!(!r.body.contains("<script"));

    let r = login_post(&w, &[("user", "alice"), ("password", "wrong")]).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert!(r.body.contains("don&#39;t match"));

    // Only paths inside the UI are followed after login.
    for evil in [
        "https://evil.example/",
        "//evil.example",
        "/ui//evil.example",
        "/ui/\\evil",
    ] {
        let r = login_post(
            &w,
            &[("user", "alice"), ("password", "secret123"), ("next", evil)],
        )
        .await;
        assert_eq!(r.headers[header::LOCATION], "/ui/entry", "next={evil}");
    }
    // A forged cookie is ignored.
    let r = get(&w, "/ui/entry", Some("talaan_session=e30.AAAA")).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn browse_edit_time_travel_and_csrf() {
    let w = world();
    let admin = login(&w, "cn=admin,dc=example,dc=org", "adminpw").await;
    let page = get(&w, &format!("/ui/entry?dn={}", q(ALICE)), Some(&admin)).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("Before"));
    assert!(!page.body.contains("secret123"), "never show a password");
    let token = csrf_in(&page.body);

    // Without the right token, nothing changes.
    let r = post(
        &w,
        "/ui/edit",
        Some(&admin),
        &[("dn", ALICE), ("text", "sn: Hacked"), ("csrf", "nope")],
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);

    let head_before = w.dir.store().head().unwrap();
    let text = "objectClass: top\nobjectClass: inetOrgPerson\nuid: alice\ncn: Alice\nsn: After\nmail: alice@example.org\n";
    let r = post(
        &w,
        "/ui/edit",
        Some(&admin),
        &[("dn", ALICE), ("text", text), ("csrf", &token)],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let now = get(
        &w,
        &format!("/ui/entry?dn={}&done=Saved.", q(ALICE)),
        Some(&admin),
    )
    .await;
    assert!(now.body.contains("After") && now.body.contains("alice@example.org"));
    assert!(now.body.contains("Saved."));
    // A crafted notice isn't shown.
    let spoof = get(
        &w,
        &format!("/ui/entry?dn={}&done=Call+us+now", q(ALICE)),
        Some(&admin),
    )
    .await;
    assert!(!spoof.body.contains("Call us now"));

    // Time travel: as it was before the edit, in the archive look.
    let then = get(
        &w,
        &format!("/ui/entry?dn={}&as_of={head_before}", q(ALICE)),
        Some(&admin),
    )
    .await;
    assert!(then.body.contains(r#"class="past""#));
    assert!(then.body.contains("Before") && !then.body.contains("alice@example.org"));
    assert!(
        !then.body.contains("Edit attributes"),
        "the past is read-only"
    );

    let hist = get(&w, &format!("/ui/history?dn={}", q(ALICE)), Some(&admin)).await;
    assert!(hist.body.contains("Created") && hist.body.contains("Changed"));
    // Each line shows the directory's change number, the same one its "See it then" link uses
    // (the amber page says "change #N"), and the list itself is not numbered 1, 2, 3.
    assert!(!hist.body.contains("<ol"), "no per-entry numbering");
    let seqs: Vec<&str> = hist
        .body
        .split(r#"<span class="seq">#"#)
        .skip(1)
        .map(|r| r.split('<').next().unwrap())
        .collect();
    let links: Vec<&str> = hist
        .body
        .split("&as_of=")
        .skip(1)
        .map(|r| r.split('"').next().unwrap())
        .collect();
    assert!(!seqs.is_empty() && seqs == links, "{seqs:?} vs {links:?}");
    assert!(
        hist.body.contains("mail, sn"),
        "names what changed: {}",
        hist.body
    );
    assert!(
        then.body
            .contains(&format!(r#"href="/ui/entry?dn={}">Back to now"#, q(ALICE))),
        "back to the same entry, now"
    );

    // Editing a server-kept attribute is refused with a reason.
    let r = post(
        &w,
        "/ui/edit",
        Some(&admin),
        &[("dn", ALICE), ("text", "entryUUID: x"), ("csrf", &token)],
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.body.contains("kept by the server"));

    // Add, then delete (needs the tick).
    let r = post(
        &w,
        "/ui/new",
        Some(&admin),
        &[
            ("parent", "ou=people,dc=example,dc=org"),
            ("rdn", "uid=bob"),
            (
                "text",
                "objectClass: top\nobjectClass: inetOrgPerson\ncn: Bob\nsn: B\n",
            ),
            ("csrf", &token),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let bob = "uid=bob,ou=people,dc=example,dc=org";
    assert!(
        w.dir
            .store()
            .get(bob)
            .unwrap()
            .is_some_and(|e| e.has_value("uid", "bob"))
    );
    let r = post(
        &w,
        "/ui/delete",
        Some(&admin),
        &[("dn", bob), ("csrf", &token)],
    )
    .await;
    assert_ne!(r.status, StatusCode::SEE_OTHER, "no tick, no delete");
    let r = post(
        &w,
        "/ui/delete",
        Some(&admin),
        &[("dn", bob), ("csrf", &token), ("sure", "yes")],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert!(w.dir.store().get(bob).unwrap().is_none());

    // Search by a bare word.
    let s = get(&w, "/ui/search?filter=ali", Some(&admin)).await;
    assert!(s.body.contains(&esc(ALICE)));
}

#[tokio::test]
async fn users_are_bound_by_access_rules_and_lockout() {
    let w = world();
    let alice = login(&w, "alice", "secret123").await;
    let me_page = get(&w, &format!("/ui/entry?dn={}", q(ALICE)), Some(&alice)).await;
    assert_eq!(me_page.status, StatusCode::OK);
    let token = csrf_in(&me_page.body);
    // Default rules: a user can't edit the people branch.
    let r = post(
        &w,
        "/ui/edit",
        Some(&alice),
        &[
            ("dn", "ou=people,dc=example,dc=org"),
            (
                "text",
                "objectClass: top\nobjectClass: organizationalUnit\nou: people\ndescription: x\n",
            ),
            ("csrf", &token),
        ],
    )
    .await;
    assert!(
        r.status == StatusCode::FORBIDDEN || r.status == StatusCode::NOT_FOUND,
        "{}",
        r.status
    );

    // Once the account is locked, its open session stops working.
    w.dir
        .modify(
            &Principal::Admin("cn=test".into()),
            ALICE,
            &[Modification::Replace(
                LOCKED_UNTIL.into(),
                vec!["29991231235959Z".into()],
            )],
        )
        .unwrap();
    let r = get(&w, "/ui/entry", Some(&alice)).await;
    assert_eq!(
        r.status,
        StatusCode::SEE_OTHER,
        "locked: back to the login page"
    );
}

fn binds(w: &World, pw: &str) -> bool {
    w.dir.bind(&Client::default(), ALICE, pw).is_ok()
}

async fn own_password(w: &World, cookie: &str, current: Option<&str>, new: &str) -> Res {
    let page = get(w, &format!("/ui/entry?dn={}", q(ALICE)), Some(cookie)).await;
    let token = csrf_in(&page.body);
    let mut form = vec![("dn", ALICE), ("csrf", token.as_str()), ("new", new)];
    if let Some(c) = current {
        form.push(("current", c));
    }
    post(w, "/ui/password", Some(cookie), &form).await
}

#[tokio::test]
async fn changing_your_own_password_needs_the_current_one() {
    let w = world();
    let alice = login(&w, "alice", "secret123").await;
    let page = get(&w, &format!("/ui/entry?dn={}", q(ALICE)), Some(&alice)).await;
    assert!(
        page.body.contains(r#"name="current""#),
        "own entry asks for it"
    );

    // No current password, or a wrong one: nothing changes.
    let r = own_password(&w, &alice, None, "brand-new-pass").await;
    assert_ne!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert!(r.body.contains("current password"), "{}", r.body);
    let r = own_password(&w, &alice, Some("wrong-one"), "brand-new-pass").await;
    assert_ne!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert!(binds(&w, "secret123") && !binds(&w, "brand-new-pass"));

    // The right one: changed; this browser stays logged in with a new cookie, every other
    // login of alice stops working.
    let other = login(&w, "alice", "secret123").await;
    let r = own_password(&w, &alice, Some("secret123"), "brand-new-pass").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert!(binds(&w, "brand-new-pass") && !binds(&w, "secret123"));
    let fresh = r.headers[header::SET_COOKIE].to_str().unwrap();
    let fresh = fresh.split(';').next().unwrap();
    assert_eq!(
        get(&w, "/ui/entry", Some(fresh)).await.status,
        StatusCode::OK
    );
    for old in [&alice, &other] {
        assert_eq!(
            get(&w, "/ui/entry", Some(old)).await.status,
            StatusCode::SEE_OTHER,
            "an older login is logged out"
        );
    }
}

#[tokio::test]
async fn a_wrong_current_password_counts_towards_lockout() {
    let w = world();
    let alice = login(&w, "alice", "secret123").await;
    for _ in 0..5 {
        own_password(&w, &alice, Some("wrong-one"), "brand-new-pass").await;
    }
    let e = w.dir.store().get(ALICE).unwrap().unwrap();
    assert!(
        e.first(LOCKED_UNTIL)
            .is_some_and(|u| u > generalized_now().as_str()),
        "5 wrong current passwords lock the account, as 5 failed logins do"
    );
    assert!(!binds(&w, "brand-new-pass"));
}

#[tokio::test]
async fn an_admin_reset_needs_no_current_password_and_logs_the_user_out() {
    let w = world();
    let alice = login(&w, "alice", "secret123").await;
    let admin = login(&w, "cn=admin,dc=example,dc=org", "adminpw").await;
    let page = get(&w, &format!("/ui/entry?dn={}", q(ALICE)), Some(&admin)).await;
    assert!(
        !page.body.contains(r#"name="current""#),
        "a reset doesn't ask"
    );
    let token = csrf_in(&page.body);
    let r = post(
        &w,
        "/ui/password",
        Some(&admin),
        &[("dn", ALICE), ("csrf", &token), ("new", "reset-by-admin")],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert!(
        r.headers.get(header::SET_COOKIE).is_none(),
        "the admin's own cookie is kept"
    );
    assert!(binds(&w, "reset-by-admin"));
    assert_eq!(
        get(&w, "/ui/entry", Some(&alice)).await.status,
        StatusCode::SEE_OTHER,
        "alice's open login stops working"
    );
    assert_eq!(
        get(&w, "/ui/entry", Some(&admin)).await.status,
        StatusCode::OK
    );
    // Kept in the entry's history, with who did it.
    let e = w.dir.store().get(ALICE).unwrap().unwrap();
    assert_eq!(e.first("modifiersName"), Some("cn=admin,dc=example,dc=org"));
}

#[tokio::test]
async fn login_needs_the_token_of_our_own_login_page() {
    let w = world();
    let creds = [("user", "alice"), ("password", "secret123")];
    // No cookie, no token: another site's form.
    let r = post(&w, "/ui/login", None, &creds).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
    assert!(
        r.headers
            .get(header::SET_COOKIE)
            .is_some_and(|c| !c.to_str().unwrap().starts_with("talaan_session"))
    );
    // A token from one login page with another page's cookie.
    let a = get(&w, "/ui/login", None).await;
    let b = get(&w, "/ui/login", None).await;
    let b_cookie = b.headers[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let mut f = creds.to_vec();
    let a_token = csrf_in(&a.body);
    f.push(("csrf", &a_token));
    let r = post(&w, "/ui/login", Some(&b_cookie), &f).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    // Its own page's token: logged in, and the spent nonce cookie is cleared.
    let r = login_post(&w, &creds).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let set: Vec<_> = r
        .headers
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap())
        .collect();
    assert!(set.iter().any(|c| c.starts_with("talaan_session=")));
    assert!(
        set.iter()
            .any(|c| c.starts_with("talaan_login=;") && c.contains("Max-Age=0"))
    );
}

#[tokio::test]
async fn an_admin_password_change_ends_admin_logins() {
    let w = world();
    let admin = login(&w, "cn=admin,dc=example,dc=org", "adminpw").await;
    assert_eq!(
        get(&w, "/ui/entry", Some(&admin)).await.status,
        StatusCode::OK
    );
    // Another member, or a restart, with the same admin password: still logged in.
    let same = world_with("adminpw");
    assert_eq!(
        get(&same, "/ui/entry", Some(&admin)).await.status,
        StatusCode::OK
    );
    // After the admin password changed: the old admin login no longer works.
    let changed = world_with("another-adminpw");
    assert_eq!(
        get(&changed, "/ui/entry", Some(&admin)).await.status,
        StatusCode::SEE_OTHER
    );
}

/// HIGH-34 (GHSA-g898-9h32-wpw2): a filter on userPassword matches nothing through the web UI's
/// search, for a user and for the admin, so no hash can be read out a character at a time.
#[tokio::test]
async fn search_filters_never_match_passwords() {
    let w = world();
    let alice = login(&w, "alice", "secret123").await;
    let admin = login(&w, "cn=admin,dc=example,dc=org", "adminpw").await;
    for who in [&alice, &admin] {
        for f in [
            "(userPassword=*)",
            "(userPassword={*)",
            "(userPassword=secret123)",
            "(userPassword>={)",
            "(userPassword<={ZZZ)",
            "(&(uid=alice)(userPassword=*))",
            "(userPassword;x=*)",
        ] {
            let s = get(&w, &format!("/ui/search?filter={}", q(f)), Some(who)).await;
            assert_eq!(s.status, StatusCode::OK, "{f}");
            // Printed only for an empty result (the header names the signed-in user's DN).
            assert!(s.body.contains("No entries match"), "{f}");
        }
    }
    // Ordinary filters still find her.
    let s = get(
        &w,
        &format!("/ui/search?filter={}", q("(uid=alice)")),
        Some(&alice),
    )
    .await;
    assert!(s.body.contains(&esc(ALICE)));
}

/// The classic login form counts as an http login (talaan-core 0.4.9), success and failure.
#[tokio::test]
async fn the_login_form_counts_as_an_http_login() {
    let seen = Arc::new(crate::api_tests::Logins::default());
    let w = world_observed("adminpw", Some(seen.clone()));
    seen.0.lock().unwrap().clear();
    login(&w, "alice", "secret123").await;
    let r = login_post(
        &w,
        &[
            ("user", "alice"),
            ("password", "wrong"),
            ("next", "/ui/entry"),
        ],
    )
    .await;
    assert_ne!(
        r.status,
        StatusCode::SEE_OTHER,
        "wrong password: no session"
    );
    assert_eq!(
        *seen.0.lock().unwrap(),
        ["http success", "http invalid_credentials"]
    );
}

/// Must change at next login in the classic UI: the reset form's checkbox (only on a server that
/// enforces it, and only for someone else), the login that lands on the change form, every page
/// sending a pending user there, and the change that ends it.
#[tokio::test]
async fn a_classic_reset_can_require_a_new_password_at_the_next_login() {
    let w = world_full("adminpw", None, true);
    let admin = login(&w, "cn=admin,dc=example,dc=org", "adminpw").await;
    let page = get(&w, &format!("/ui/entry?dn={}", q(ALICE)), Some(&admin)).await;
    assert!(
        page.body
            .contains("Ask for a new password at the next login")
    );
    assert!(
        !page
            .body
            .contains(r#"name="must_change" value="yes" checked"#),
        "unchecked by default"
    );
    let token = csrf_in(&page.body);
    let r = post(
        &w,
        "/ui/password",
        Some(&admin),
        &[
            ("dn", ALICE),
            ("csrf", &token),
            ("new", "Alice-reset-pw-1"),
            ("must_change", "yes"),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert!(w.dir.must_change_password(ALICE));

    // Alice logs in: straight to the change form, and every other page sends her back there.
    let r = login_post(
        &w,
        &[
            ("user", "alice"),
            ("password", "Alice-reset-pw-1"),
            ("next", "/ui/entry"),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.headers[header::LOCATION], "/ui/change-password");
    let alice = r.headers[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    for p in [
        format!("/ui/entry?dn={}", q(ALICE)),
        "/ui/search?filter=ali".into(),
    ] {
        let r = get(&w, &p, Some(&alice)).await;
        assert_eq!(r.headers[header::LOCATION], "/ui/change-password", "{p}");
    }
    let form = get(&w, "/ui/change-password", Some(&alice)).await;
    assert_eq!(form.status, StatusCode::OK);
    assert!(
        form.body
            .contains("Your password was reset. Choose a new one to continue.")
    );
    let token = csrf_in(&form.body);
    let r = post(
        &w,
        "/ui/password",
        Some(&alice),
        &[
            ("dn", ALICE),
            ("csrf", &token),
            ("current", "Alice-reset-pw-1"),
            ("new", "Alices-own-pw-2"),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert!(!w.dir.must_change_password(ALICE));
    let alice = r.headers[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    assert_eq!(
        get(&w, &format!("/ui/entry?dn={}", q(ALICE)), Some(&alice))
            .await
            .status,
        StatusCode::OK
    );

    // Your own password never shows the checkbox; a server that doesn't enforce it shows none.
    let own = get(&w, &format!("/ui/entry?dn={}", q(ALICE)), Some(&alice)).await;
    assert!(!own.body.contains("Ask for a new password"));
    let off = world_full("adminpw", None, false);
    let admin = login(&off, "cn=admin,dc=example,dc=org", "adminpw").await;
    let page = get(&off, &format!("/ui/entry?dn={}", q(ALICE)), Some(&admin)).await;
    assert!(!page.body.contains("Ask for a new password"));
}
