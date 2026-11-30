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
    let tmp = tempfile::tempdir().unwrap();
    let store = talaan_store_redb::RedbStore::open(&tmp.path().join("t.redb")).unwrap();
    let dir = Arc::new(
        Directory::new(
            Arc::new(store),
            vec![],
            SUFFIX,
            "cn=admin,dc=example,dc=org",
            "adminpw",
        )
        .unwrap(),
    );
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

async fn login(w: &World, user: &str, pw: &str) -> String {
    let r = post(
        w,
        "/ui/login",
        None,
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

    let r = post(
        &w,
        "/ui/login",
        None,
        &[("user", "alice"), ("password", "wrong")],
    )
    .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert!(r.body.contains("don&#39;t match"));

    // Only paths inside the UI are followed after login.
    for evil in [
        "https://evil.example/",
        "//evil.example",
        "/ui//evil.example",
        "/ui/\\evil",
    ] {
        let r = post(
            &w,
            "/ui/login",
            None,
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
