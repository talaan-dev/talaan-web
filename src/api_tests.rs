//! /ui/api against talaan-web-tailwind's contract (its docs/API-NEEDS.md and src/api/types.ts).

use super::*;
use axum::body::{Body, to_bytes};
use axum::http::Request;
use serde_json::{Value, json};
use talaan_core::Principal;
use tower::ServiceExt;

const SUFFIX: &str = "dc=example,dc=org";
const ALICE: &str = "uid=alice,ou=people,dc=example,dc=org";
const BOB: &str = "uid=bob,ou=people,dc=example,dc=org";
const ADMIN: &str = "cn=admin,dc=example,dc=org";
const HOST: &str = "ui.example";

/// Every problem type the client knows (talaan-web-tailwind src/api/types.ts PROBLEM).
const CONTRACT: &[&str] = &[
    "no-session",
    "invalid-credentials",
    "csrf",
    "wrong-current-password",
    "forbidden",
    "password-policy",
    "throttled",
    "not-clustered",
    "password-change-required",
];

struct W {
    app: Router,
    dir: Arc<Directory>,
    _tmp: tempfile::TempDir,
}

fn world(cluster: Option<ClusterStatus>) -> W {
    world_with(cluster, vec![])
}

/// With extra access rules on top of the defaults.
fn world_with(cluster: Option<ClusterStatus>, acl: Vec<talaan_core::AclRule>) -> W {
    world_full(cluster, acl, None)
}

/// With an observer too (login counting).
fn world_full(
    cluster: Option<ClusterStatus>,
    acl: Vec<talaan_core::AclRule>,
    observer: Option<Arc<dyn talaan_core::Observer>>,
) -> W {
    let tmp = tempfile::tempdir().unwrap();
    let store = talaan_store_redb::RedbStore::open(&tmp.path().join("t.redb")).unwrap();
    // The policy the 0.6.0 binary sets by default ([password]: 8 to 1024 characters).
    let mut d = Directory::new(Arc::new(store), vec![], SUFFIX, ADMIN, "adminpw")
        .unwrap()
        .with_acl(acl, true)
        .with_password_policy(talaan_core::PasswordPolicy {
            min_length: 8,
            max_length: 1024,
            require_classes: 0,
            forbid_uid: false,
        })
        .unwrap();
    if let Some(o) = observer {
        d = d.with_observer(o);
    }
    let dir = Arc::new(d);
    dir.bootstrap(&[SUFFIX.to_string()]).unwrap();
    let root = Principal::Admin("cn=test".into());
    for (dn, uid) in [(ALICE, "alice"), (BOB, "bob")] {
        dir.add(
            &root,
            Entry::new(dn)
                .with("objectClass", &["top", "inetOrgPerson"])
                .with("uid", &[uid])
                .with("cn", &[uid])
                .with("sn", &[uid])
                .with("userPassword", &[&format!("{uid}-secret-1")]),
        )
        .unwrap();
    }
    let app = router(
        dir.clone(),
        WebConfig {
            session_secret: Some(b"test-secret".to_vec()),
            secure_cookie: false,
            ui: UiMode::ApiOnly,
            cluster,
        },
    );
    W {
        app,
        dir,
        _tmp: tmp,
    }
}

struct Res {
    status: StatusCode,
    headers: HeaderMap,
    json: Value,
}

impl Res {
    fn problem(&self) -> &str {
        self.json["type"]
            .as_str()
            .and_then(|t| t.strip_prefix("urn:talaan:problem:"))
            .unwrap_or("")
    }
    fn cookie(&self) -> String {
        self.headers[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string()
    }
}

/// A request as a same-origin browser page sends it, with `extra` headers on top.
async fn call(
    w: &W,
    method: &str,
    uri: &str,
    cookie: Option<&str>,
    body: Option<Value>,
    extra: &[(&str, &str)],
) -> Res {
    let mut b = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::HOST, HOST);
    // A same-origin page, unless the test says otherwise.
    if !extra
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("sec-fetch-site"))
    {
        b = b.header("sec-fetch-site", "same-origin");
    }
    if let Some(c) = cookie {
        b = b.header(header::COOKIE, c);
    }
    for (k, v) in extra {
        b = b.header(*k, *v);
    }
    let req = match body {
        Some(v) => b
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(v.to_string())),
        None => b.body(Body::empty()),
    }
    .unwrap();
    let r = w.app.clone().oneshot(req).await.unwrap();
    let status = r.status();
    let headers = r.headers().clone();
    let bytes = to_bytes(r.into_body(), 1 << 20).await.unwrap();
    let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    Res {
        status,
        headers,
        json,
    }
}

/// Signs in; returns the cookie and the CSRF token.
async fn sign_in(w: &W, user: &str, pw: &str) -> (String, String) {
    let r = call(
        w,
        "POST",
        "/ui/api/session",
        None,
        Some(json!({"username": user, "password": pw})),
        &[],
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    (r.cookie(), r.json["csrf"].as_str().unwrap().to_string())
}

fn sn(w: &W, dn: &str) -> String {
    w.dir
        .store()
        .get(dn)
        .unwrap()
        .unwrap()
        .first("sn")
        .unwrap()
        .to_string()
}

#[tokio::test]
async fn sign_in_me_and_sign_out() {
    let w = world(None);
    let bad = call(
        &w,
        "POST",
        "/ui/api/session",
        None,
        Some(json!({"username": "alice", "password": "nope"})),
        &[],
    )
    .await;
    assert_eq!(
        (bad.status, bad.problem()),
        (StatusCode::UNAUTHORIZED, "invalid-credentials")
    );
    assert_eq!(
        bad.headers[header::CONTENT_TYPE],
        "application/problem+json"
    );

    let (cookie, csrf) = sign_in(&w, "alice", "alice-secret-1").await;
    let me = call(&w, "GET", "/ui/api/me", Some(&cookie), None, &[]).await;
    assert_eq!(me.status, StatusCode::OK);
    assert_eq!(me.json["dn"], ALICE);
    assert_eq!(me.json["csrf"], csrf.as_str());
    assert_eq!(me.json["attributes"]["uid"], json!(["alice"]));
    assert_eq!(me.json["can"]["admin"], false);
    assert!(
        me.json["attributes"].get("userPassword").is_none(),
        "never sent"
    );

    let none = call(&w, "GET", "/ui/api/me", None, None, &[]).await;
    assert_eq!(
        (none.status, none.problem()),
        (StatusCode::UNAUTHORIZED, "no-session")
    );

    let out = call(
        &w,
        "DELETE",
        "/ui/api/session",
        Some(&cookie),
        None,
        &[("x-csrf-token", &csrf)],
    )
    .await;
    assert_eq!(out.status, StatusCode::NO_CONTENT);
    assert!(
        out.headers[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .contains("Max-Age=0")
    );
}

#[tokio::test]
async fn a_write_refused_for_csrf_was_not_applied() {
    let w = world(None);
    let (cookie, csrf) = sign_in(&w, ADMIN, "adminpw").await;
    let patch = || Some(json!([{"op": "replace", "attr": "sn", "values": ["Changed"]}]));
    let uri = format!("/ui/api/entry?dn={}", view::q(ALICE));
    // No token; a wrong token; the right token from another site; no Origin information at all.
    for extra in [
        vec![],
        vec![("x-csrf-token", "forged")],
        vec![
            ("x-csrf-token", csrf.as_str()),
            ("sec-fetch-site", "cross-site"),
        ],
    ] {
        let mut b = Request::builder()
            .method("PATCH")
            .uri(&uri)
            .header(header::HOST, HOST)
            .header(header::COOKIE, &cookie)
            .header(header::CONTENT_TYPE, "application/json");
        if !extra.iter().any(|(k, _)| *k == "sec-fetch-site") {
            b = b.header("sec-fetch-site", "same-origin");
        }
        for (k, v) in &extra {
            b = b.header(*k, *v);
        }
        let r = w
            .app
            .clone()
            .oneshot(b.body(Body::from(patch().unwrap().to_string())).unwrap())
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::FORBIDDEN, "{extra:?}");
        assert_eq!(sn(&w, ALICE), "alice", "{extra:?}: nothing applied");
    }
    let r = w
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(&uri)
                .header(header::HOST, HOST)
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(patch().unwrap().to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        r.status(),
        StatusCode::FORBIDDEN,
        "no Sec-Fetch-Site and no Origin"
    );
    assert_eq!(sn(&w, ALICE), "alice");
    // Same origin by `Origin` alone (a browser without Sec-Fetch-Site), with the token: applied.
    let r = w
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(&uri)
                .header(header::HOST, HOST)
                .header(header::ORIGIN, format!("https://{HOST}"))
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(patch().unwrap().to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
    assert_eq!(sn(&w, ALICE), "Changed");
}

#[tokio::test]
async fn sign_in_from_another_site_is_refused() {
    let w = world(None);
    let r = call(
        &w,
        "POST",
        "/ui/api/session",
        None,
        Some(json!({"username": "alice", "password": "alice-secret-1"})),
        &[("sec-fetch-site", "cross-site")],
    )
    .await;
    assert_eq!((r.status, r.problem()), (StatusCode::FORBIDDEN, "csrf"));
    assert!(r.headers.get(header::SET_COOKIE).is_none());
}

#[tokio::test]
async fn every_answer_is_uncached_without_cors_and_unknown_paths_are_problems() {
    let w = world(None);
    let (cookie, _) = sign_in(&w, "alice", "alice-secret-1").await;
    for uri in ["/ui/api/me", "/ui/api/nope", "/ui/api/a/b"] {
        let r = call(
            &w,
            "GET",
            uri,
            Some(&cookie),
            None,
            &[(header::ORIGIN.as_str(), "https://evil.example")],
        )
        .await;
        assert_eq!(r.headers[header::CACHE_CONTROL], "no-store", "{uri}");
        assert!(
            r.headers.get(header::ACCESS_CONTROL_ALLOW_ORIGIN).is_none(),
            "{uri}"
        );
        if uri != "/ui/api/me" {
            assert_eq!(
                (r.status, r.problem()),
                (StatusCode::NOT_FOUND, "not-found")
            );
        }
    }
}

#[tokio::test]
async fn changing_your_own_password() {
    let w = world(None);
    let (cookie, csrf) = sign_in(&w, "alice", "alice-secret-1").await;
    let post = |body: Value| {
        let (c, t) = (cookie.clone(), csrf.clone());
        let w = &w;
        async move {
            call(
                w,
                "POST",
                "/ui/api/password",
                Some(&c),
                Some(body),
                &[("x-csrf-token", &t)],
            )
            .await
        }
    };
    let short = post(json!({"current": "alice-secret-1", "new": "short"})).await;
    assert_eq!(
        (short.status, short.problem()),
        (StatusCode::UNPROCESSABLE_ENTITY, "password-policy")
    );
    let wrong = post(json!({"current": "wrong-one", "new": "brand-new-pass"})).await;
    assert_eq!(
        (wrong.status, wrong.problem()),
        (StatusCode::FORBIDDEN, "wrong-current-password")
    );
    let ok = post(json!({"current": "alice-secret-1", "new": "brand-new-pass"})).await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.json);
    let (fresh, token) = (ok.cookie(), ok.json["csrf"].as_str().unwrap().to_string());
    assert_ne!(token, csrf, "the token rotates with the cookie");
    let old = call(&w, "GET", "/ui/api/me", Some(&cookie), None, &[]).await;
    assert_eq!(old.problem(), "no-session", "the old login ended");
    let me = call(&w, "GET", "/ui/api/me", Some(&fresh), None, &[]).await;
    assert_eq!(me.json["csrf"], token.as_str());
}

#[tokio::test]
async fn passwords_only_through_their_endpoints_and_resets_follow_the_rules() {
    let w = world(None);
    let (alice, a_csrf) = sign_in(&w, "alice", "alice-secret-1").await;
    // Not through PATCH, whoever asks, nor as an option of it (Patrick).
    for attr in ["UserPassword", "userPassword;x", " userpassword ;binary"] {
        let r = call(
            &w,
            "PATCH",
            &format!("/ui/api/entry?dn={}", view::q(ALICE)),
            Some(&alice),
            Some(json!([{"op": "replace", "attr": attr, "values": ["x-password-1"]}])),
            &[("x-csrf-token", &a_csrf)],
        )
        .await;
        assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{attr}");
    }
    // A user may not reset someone else's (default rules).
    let r = call(
        &w,
        "POST",
        "/ui/api/password/reset",
        Some(&alice),
        Some(json!({"dn": BOB, "new": "reset-by-alice"})),
        &[("x-csrf-token", &a_csrf)],
    )
    .await;
    assert_eq!(
        (r.status, r.problem()),
        (StatusCode::FORBIDDEN, "forbidden")
    );
    // The admin may; it ends that person's sessions.
    let (admin, csrf) = sign_in(&w, ADMIN, "adminpw").await;
    let r = call(
        &w,
        "POST",
        "/ui/api/password/reset",
        Some(&admin),
        Some(json!({"dn": ALICE, "new": "reset-by-admin"})),
        &[("x-csrf-token", &csrf)],
    )
    .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.json);
    assert_eq!(
        call(&w, "GET", "/ui/api/me", Some(&alice), None, &[])
            .await
            .problem(),
        "no-session"
    );
    assert!(
        w.dir
            .bind(&Client::default(), ALICE, "reset-by-admin")
            .is_ok()
    );
    // must_change on a server that does not enforce it: refused (see world_must_change for on).
    let r = call(
        &w,
        "POST",
        "/ui/api/password/reset",
        Some(&admin),
        Some(json!({"dn": BOB, "new": "reset-by-admin", "must_change": true})),
        &[("x-csrf-token", &csrf)],
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn cluster_status_is_for_admins_without_userinfo() {
    let status = ClusterStatus(Arc::new(|| {
        Some(json!({
            "id": 1, "state": "Leader", "leader": 1, "term": 2, "last_applied": 9, "voters": [1],
            "members": {"1": {
                "raft_url": "https://raft:s3cret@t-0.example:7946",
                "ldap_url": "ldap://t-0.example:3389",
                "api_url": "https://t-0.example:8080"
            }}
        }))
    }));
    let w = world(Some(status));
    let (alice, _) = sign_in(&w, "alice", "alice-secret-1").await;
    let r = call(&w, "GET", "/ui/api/cluster", Some(&alice), None, &[]).await;
    assert_eq!(
        (r.status, r.problem()),
        (StatusCode::FORBIDDEN, "forbidden")
    );
    let (admin, _) = sign_in(&w, ADMIN, "adminpw").await;
    let r = call(&w, "GET", "/ui/api/cluster", Some(&admin), None, &[]).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(
        r.json["members"]["1"]["raft_url"],
        "https://t-0.example:7946"
    );
    let me = call(&w, "GET", "/ui/api/me", Some(&admin), None, &[]).await;
    assert!(
        me.json["can"]["sections"]
            .as_array()
            .unwrap()
            .contains(&json!("cluster"))
    );

    let single = world(None);
    let (admin, _) = sign_in(&single, ADMIN, "adminpw").await;
    let r = call(&single, "GET", "/ui/api/cluster", Some(&admin), None, &[]).await;
    assert_eq!(
        (r.status, r.problem()),
        (StatusCode::NOT_FOUND, "not-clustered")
    );
}

#[tokio::test]
async fn search_history_and_events_use_the_contracts_shapes() {
    let w = world(None);
    let (admin, _) = sign_in(&w, ADMIN, "adminpw").await;
    let r = call(
        &w,
        "GET",
        &format!(
            "/ui/api/search?filter={}&attrs=cn,uid",
            view::q("(uid=alice)")
        ),
        Some(&admin),
        None,
        &[],
    )
    .await;
    assert_eq!(
        r.json,
        json!([{"dn": ALICE, "attributes": {"cn": ["alice"], "uid": ["alice"]}}])
    );
    let r = call(
        &w,
        "GET",
        &format!("/ui/api/history?dn={}", view::q(ALICE)),
        Some(&admin),
        None,
        &[],
    )
    .await;
    let ev = &r.json[0];
    assert_eq!(ev["kind"], "added");
    assert_eq!(ev["dn"], ALICE);
    assert!(ev["seq"].is_u64() && ev["at_ms"].is_u64() && ev["actor"].is_string());
    assert_eq!(ev["entry"]["dn"], ALICE);
    let r = call(
        &w,
        "GET",
        "/ui/api/events?after=0&limit=5000",
        Some(&admin),
        None,
        &[],
    )
    .await;
    assert!(r.json.as_array().unwrap().len() <= api::MAX_EVENTS);
}

#[tokio::test]
async fn every_contract_problem_type_is_produced() {
    let w = world(None);
    let mut seen = std::collections::BTreeSet::new();
    // invalid-credentials, then throttled after repeated failures.
    for _ in 0..8 {
        let r = call(
            &w,
            "POST",
            "/ui/api/session",
            None,
            Some(json!({"username": "bob", "password": "nope"})),
            &[],
        )
        .await;
        seen.insert(r.problem().to_string());
        if r.problem() == "throttled" {
            assert!(r.headers.get(header::RETRY_AFTER).is_some());
        }
    }
    seen.insert(
        call(&w, "GET", "/ui/api/me", None, None, &[])
            .await
            .problem()
            .to_string(),
    );
    let (alice, csrf) = sign_in(&w, "alice", "alice-secret-1").await;
    seen.insert(
        call(
            &w,
            "POST",
            "/ui/api/unlock",
            Some(&alice),
            Some(json!({"dn": BOB})),
            &[],
        )
        .await
        .problem()
        .to_string(),
    );
    let pw = |body: Value| {
        let (c, t) = (alice.clone(), csrf.clone());
        let w = &w;
        async move {
            call(
                w,
                "POST",
                "/ui/api/password",
                Some(&c),
                Some(body),
                &[("x-csrf-token", &t)],
            )
            .await
            .problem()
            .to_string()
        }
    };
    seen.insert(pw(json!({"current": "wrong", "new": "brand-new-pass"})).await);
    seen.insert(pw(json!({"current": "alice-secret-1", "new": "short"})).await);
    seen.insert(
        call(&w, "GET", "/ui/api/cluster", Some(&alice), None, &[])
            .await
            .problem()
            .to_string(),
    );
    let (admin, _) = sign_in(&w, ADMIN, "adminpw").await;
    seen.insert(
        call(&w, "GET", "/ui/api/cluster", Some(&admin), None, &[])
            .await
            .problem()
            .to_string(),
    );
    // password-change-required: a user marked "must change at next login" asks for anything else.
    let m = world_must_change(true);
    let (madmin, mcsrf) = sign_in(&m, ADMIN, "adminpw").await;
    let r = reset(&m, &madmin, &mcsrf, BOB, "Bob-reset-pw-1", Some(true)).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.json);
    let (bob, _) = sign_in(&m, "bob", "Bob-reset-pw-1").await;
    seen.insert(
        call(
            &m,
            "GET",
            "/ui/api/search?filter=(uid=*)",
            Some(&bob),
            None,
            &[],
        )
        .await
        .problem()
        .to_string(),
    );
    for t in CONTRACT {
        assert!(seen.contains(*t), "never produced: {t} (seen {seen:?})");
    }
}

#[tokio::test]
async fn each_mode_serves_only_its_own_routes() {
    let w = world(None);
    let r = w
        .app
        .clone()
        .oneshot(Request::get("/ui/entry").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND, "api-only: no HTML pages");

    let tmp = tempfile::tempdir().unwrap();
    let store = talaan_store_redb::RedbStore::open(&tmp.path().join("t.redb")).unwrap();
    let dir = Arc::new(Directory::new(Arc::new(store), vec![], SUFFIX, ADMIN, "adminpw").unwrap());
    let classic = router(dir, WebConfig::default());
    let r = classic
        .oneshot(Request::get("/ui/api/me").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND, "classic: no /ui/api");
}

#[tokio::test]
async fn rights_and_timeline_follow_core() {
    let w = world(None);
    let (alice, _) = sign_in(&w, "alice", "alice-secret-1").await;
    let get = |uri: String, c: String| {
        let w = &w;
        async move { call(w, "GET", &uri, Some(&c), None, &[]).await.json }
    };
    // Your own entry (built-in rules): your password, by Password Modify only; no edits.
    let own = get(
        format!("/ui/api/rights?dn={}", view::q(ALICE)),
        alice.clone(),
    )
    .await;
    assert_eq!(own["change_own_password"], true);
    assert_eq!(own["reset_password"], false);
    assert_eq!(own["write"], "nothing");
    // Someone else's: no reset for a plain user.
    let other = get(format!("/ui/api/rights?dn={}", view::q(BOB)), alice.clone()).await;
    assert_eq!(other["reset_password"], false);
    // A DN that doesn't exist answers like one that does (no probing).
    let ghost = get(
        format!(
            "/ui/api/rights?dn={}",
            view::q("uid=ghost,ou=people,dc=example,dc=org")
        ),
        alice.clone(),
    )
    .await;
    assert_eq!(ghost, other);
    // me.can.write is your own entry's.
    let me = get("/ui/api/me".into(), alice.clone()).await;
    assert_eq!(me["can"]["write"], own["write"]);
    // The admin: resets anyone's; writes all but server-kept attributes.
    let (admin, _) = sign_in(&w, ADMIN, "adminpw").await;
    let r = get(
        format!("/ui/api/rights?dn={}", view::q(ALICE)),
        admin.clone(),
    )
    .await;
    assert_eq!(r["reset_password"], true);
    assert!(
        r["write"]["all_except"]
            .as_array()
            .unwrap()
            .contains(&json!("entryuuid"))
    );
    // The scrubber's bounds.
    let t = get("/ui/api/timeline".into(), alice.clone()).await;
    let (first, head) = (
        t["first"]["seq"].as_u64().unwrap(),
        t["head"]["seq"].as_u64().unwrap(),
    );
    assert!(first >= 1 && head >= first, "{t}");
    assert!(t["head"]["at_ms"].as_u64().unwrap() > 0);
}

#[tokio::test]
async fn a_directory_manager_is_an_admin_only_while_the_rules_say_so() {
    const MANAGERS: &str = "cn=managers,dc=example,dc=org";
    let rule =
        talaan_core::AclRule::new("", &format!("group:{MANAGERS}"), &["read", "write"], None)
            .unwrap();
    let w = world_with(None, vec![rule]);
    let root = Principal::Admin("cn=test".into());
    let members = |dn: &str| {
        vec![talaan_core::Modification::Replace(
            "member".into(),
            vec![dn.to_string()],
        )]
    };
    w.dir
        .add(
            &root,
            Entry::new(MANAGERS)
                .with("objectClass", &["groupOfNames"])
                .with("member", &[BOB]),
        )
        .unwrap();
    let (bob, bob_csrf) = sign_in(&w, "bob", "bob-secret-1").await;
    let (alice, _) = sign_in(&w, "alice", "alice-secret-1").await;
    let can =
        async |c: &str| call(&w, "GET", "/ui/api/me", Some(c), None, &[]).await.json["can"].clone();
    let get = async |c: &str, p: &str| {
        let r = call(&w, "GET", p, Some(c), None, &[]).await;
        (r.status, r.problem().to_string())
    };
    let manager = json!(["people", "groups", "org", "history", "me"]);
    let user = json!(["me", "org"]);

    // A manager: the admin views and the change feed, but not the configured admin's Cluster page.
    assert_eq!(can(&bob).await["admin"], true);
    // Admin-only actions go by `configured_admin`, which a manager never has.
    assert_eq!(can(&bob).await["configured_admin"], false);
    assert_eq!(can(&bob).await["sections"], manager);
    assert_eq!(get(&bob, "/ui/api/events").await.0, StatusCode::OK);
    assert_eq!(
        get(&bob, "/ui/api/cluster").await,
        (StatusCode::FORBIDDEN, "forbidden".into())
    );
    // Unlocking accounts stays the configured admin's too.
    let r = call(
        &w,
        "POST",
        "/ui/api/unlock",
        Some(&bob),
        Some(json!({"dn": ALICE})),
        &[("x-csrf-token", &bob_csrf)],
    )
    .await;
    assert_eq!(
        (r.status, r.problem()),
        (StatusCode::FORBIDDEN, "forbidden")
    );
    let (admin, _) = sign_in(&w, ADMIN, "adminpw").await;
    assert_eq!(can(&admin).await["configured_admin"], true);
    assert_eq!(
        can(&admin).await["sections"],
        json!(["people", "groups", "org", "history", "cluster", "me"])
    );
    // Reading everything (the default rules) without writing everything is not enough.
    assert_eq!(can(&alice).await["admin"], false);
    assert_eq!(can(&alice).await["sections"], user);
    for p in ["/ui/api/events", "/ui/api/cluster"] {
        assert_eq!(
            get(&alice, p).await,
            (StatusCode::FORBIDDEN, "forbidden".into()),
            "{p}"
        );
    }

    // Moving the membership moves the status on the very next request, with the same cookies.
    w.dir.modify(&root, MANAGERS, &members(ALICE)).unwrap();
    assert_eq!(can(&bob).await["admin"], false);
    assert_eq!(can(&bob).await["sections"], user);
    assert_eq!(
        get(&bob, "/ui/api/events").await,
        (StatusCode::FORBIDDEN, "forbidden".into())
    );
    assert_eq!(can(&alice).await["sections"], manager);
    assert_eq!(get(&alice, "/ui/api/events").await.0, StatusCode::OK);
}

/// Without Sec-Fetch-Site, `Origin` must match the host, and, when the cookie is Secure (an HTTPS
/// site), its scheme must be https (Patrick).
#[tokio::test]
async fn an_http_origin_is_another_site_when_the_site_is_https() {
    let sign_in_from = async |w: &W, origin: &str| {
        let req = Request::builder()
            .method("POST")
            .uri("/ui/api/session")
            .header(header::HOST, HOST)
            .header(header::ORIGIN, origin)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({"username": "alice", "password": "alice-secret-1"}).to_string(),
            ))
            .unwrap();
        w.app.clone().oneshot(req).await.unwrap().status()
    };
    let mut w = world(None);
    let http = format!("http://{HOST}");
    let https = format!("https://{HOST}");
    // A plain-HTTP site (cookie not Secure): either scheme on the same host.
    assert_eq!(sign_in_from(&w, &http).await, StatusCode::OK);
    w.app = router(
        w.dir.clone(),
        WebConfig {
            session_secret: Some(b"test-secret".to_vec()),
            secure_cookie: true,
            ui: UiMode::ApiOnly,
            cluster: None,
        },
    );
    assert_eq!(sign_in_from(&w, &http).await, StatusCode::FORBIDDEN);
    assert_eq!(sign_in_from(&w, &https).await, StatusCode::OK);
    assert_eq!(
        sign_in_from(&w, "https://evil.example").await,
        StatusCode::FORBIDDEN
    );
}

/// HIGH-34 (GHSA-g898-9h32-wpw2): a filter on userPassword (any option) matches nothing through
/// /ui/api/search, for a user and for the admin, now and as of a past time.
#[tokio::test]
async fn search_filters_never_match_passwords_now_or_in_the_past() {
    let w = world(None);
    let then = w.dir.store().head().unwrap().to_string();
    let (alice, _) = sign_in(&w, "alice", "alice-secret-1").await;
    let (admin, _) = sign_in(&w, ADMIN, "adminpw").await;
    for who in [&alice, &admin] {
        for f in [
            "(userPassword=*)",
            "(userPassword=alice-secret-1)",
            "(userPassword={*)",
            "(userPassword>={)",
            "(userPassword<={ZZZ)",
            "(&(uid=bob)(userPassword=*))",
            "(userPassword;x=*)",
        ] {
            for as_of in [None, Some(then.as_str())] {
                let mut uri = format!("/ui/api/search?filter={}", view::q(f));
                if let Some(a) = as_of {
                    uri.push_str(&format!("&asOf={a}"));
                }
                let r = call(&w, "GET", &uri, Some(who), None, &[]).await;
                assert_eq!(
                    (r.status, &r.json),
                    (StatusCode::OK, &json!([])),
                    "{f} {as_of:?}"
                );
            }
        }
    }
    let r = call(
        &w,
        "GET",
        &format!("/ui/api/search?filter={}", view::q("(uid=bob)")),
        Some(&alice),
        None,
        &[],
    )
    .await;
    assert_eq!(r.json.as_array().map(Vec::len), Some(1));
}

/// Records `Observer::login` calls as "protocol result".
#[derive(Default)]
pub(crate) struct Logins(pub(crate) std::sync::Mutex<Vec<String>>);
impl talaan_core::Observer for Logins {
    fn login(&self, protocol: &str, result: &str) {
        self.0.lock().unwrap().push(format!("{protocol} {result}"));
    }
}

/// Signing in through /ui/api/session counts as an http login (talaan-core 0.4.9's
/// talaan_logins_total), a success and a failure alike, so a password spray on the web UI shows.
#[tokio::test]
async fn api_sign_in_counts_as_an_http_login() {
    let seen = Arc::new(Logins::default());
    let w = world_full(None, vec![], Some(seen.clone()));
    seen.0.lock().unwrap().clear();
    sign_in(&w, "alice", "alice-secret-1").await;
    let r = call(
        &w,
        "POST",
        "/ui/api/session",
        None,
        Some(json!({"username": "alice", "password": "wrong"})),
        &[],
    )
    .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        *seen.0.lock().unwrap(),
        ["http success", "http invalid_credentials"]
    );
}

/// /ui/api/password/policy reports core's policy as is, and core's refusals of a new password
/// (own change and reset alike) are 422 password-policy naming the rule.
#[tokio::test]
async fn the_password_policy_is_cores_reported_and_enforced() {
    let w = world(None);
    let (alice, csrf) = sign_in(&w, "alice", "alice-secret-1").await;
    let r = call(
        &w,
        "GET",
        "/ui/api/password/policy",
        Some(&alice),
        None,
        &[],
    )
    .await;
    assert_eq!(
        r.json,
        json!({"min_length": 8, "max_length": 1024, "require_classes": 0, "forbid_uid": false})
    );

    // A stricter policy on another server: reported as is, and enforced by core.
    let tmp = tempfile::tempdir().unwrap();
    let store = talaan_store_redb::RedbStore::open(&tmp.path().join("t.redb")).unwrap();
    let strict = talaan_core::PasswordPolicy {
        min_length: 12,
        max_length: 64,
        require_classes: 3,
        forbid_uid: true,
    };
    let dir = Arc::new(
        Directory::new(Arc::new(store), vec![], SUFFIX, ADMIN, "adminpw")
            .unwrap()
            .with_password_policy(strict)
            .unwrap(),
    );
    dir.bootstrap(&[SUFFIX.to_string()]).unwrap();
    dir.add(
        &Principal::Admin("cn=test".into()),
        Entry::new(ALICE)
            .with("objectClass", &["top", "inetOrgPerson"])
            .with("uid", &["alice"])
            .with("cn", &["alice"])
            .with("sn", &["alice"])
            .with("userPassword", &["Seed-Passw0rd-12"]),
    )
    .unwrap();
    let s = W {
        app: router(
            dir.clone(),
            WebConfig {
                session_secret: Some(b"test-secret".to_vec()),
                ui: UiMode::ApiOnly,
                ..Default::default()
            },
        ),
        dir,
        _tmp: tmp,
    };
    let (a, a_csrf) = sign_in(&s, "alice", "Seed-Passw0rd-12").await;
    let r = call(&s, "GET", "/ui/api/password/policy", Some(&a), None, &[]).await;
    assert_eq!(
        r.json,
        json!({"min_length": 12, "max_length": 64, "require_classes": 3, "forbid_uid": true})
    );
    let change = async |new: &str| {
        call(
            &s,
            "POST",
            "/ui/api/password",
            Some(&a),
            Some(json!({"current": "Seed-Passw0rd-12", "new": new})),
            &[("x-csrf-token", &a_csrf)],
        )
        .await
    };
    for (new, rule) in [
        ("Short-1a", "at least 12"),
        ("alllowercase-long", "at least 3 of"),
        ("Xx-ALICE-99-long", "may not contain"),
    ] {
        let r = change(new).await;
        assert_eq!(
            (r.status, r.problem()),
            (StatusCode::UNPROCESSABLE_ENTITY, "password-policy"),
            "{new}"
        );
        assert!(
            r.json["detail"].as_str().unwrap().contains(rule),
            "{new}: {}",
            r.json
        );
        assert!(
            !r.json.to_string().contains(new),
            "the password is never echoed"
        );
    }
    assert_eq!(change("Good-Passw0rd-x").await.status, StatusCode::OK);

    // core's default (an embedder without a policy): "no maximum" is sent as JS's largest exact
    // integer, not usize::MAX, which a browser can't represent.
    let tmp2 = tempfile::tempdir().unwrap();
    let store2 = talaan_store_redb::RedbStore::open(&tmp2.path().join("t.redb")).unwrap();
    let dir2 =
        Arc::new(Directory::new(Arc::new(store2), vec![], SUFFIX, ADMIN, "adminpw").unwrap());
    dir2.bootstrap(&[SUFFIX.to_string()]).unwrap();
    let d = W {
        app: router(
            dir2.clone(),
            WebConfig {
                session_secret: Some(b"test-secret".to_vec()),
                ui: UiMode::ApiOnly,
                ..Default::default()
            },
        ),
        dir: dir2,
        _tmp: tmp2,
    };
    let (admin, _) = sign_in(&d, ADMIN, "adminpw").await;
    let r = call(
        &d,
        "GET",
        "/ui/api/password/policy",
        Some(&admin),
        None,
        &[],
    )
    .await;
    assert_eq!(r.json["max_length"], json!(9007199254740991u64));
    assert_eq!(r.json["min_length"], json!(1));
    let _ = csrf;
}

/// A server with must-change-at-next-login enforced (`on`), or not: alice, bob and the admin.
fn world_must_change(on: bool) -> W {
    let tmp = tempfile::tempdir().unwrap();
    let store = talaan_store_redb::RedbStore::open(&tmp.path().join("t.redb")).unwrap();
    let dir = Arc::new(
        Directory::new(Arc::new(store), vec![], SUFFIX, ADMIN, "adminpw")
            .unwrap()
            .with_enforce_must_change(on),
    );
    dir.bootstrap(&[SUFFIX.to_string()]).unwrap();
    let root = Principal::Admin("cn=test".into());
    for (dn, uid) in [(ALICE, "alice"), (BOB, "bob")] {
        dir.add(
            &root,
            Entry::new(dn)
                .with("objectClass", &["top", "inetOrgPerson"])
                .with("uid", &[uid])
                .with("cn", &[uid])
                .with("sn", &[uid])
                .with("mail", &[&format!("{uid}@example.org")])
                .with("userPassword", &[&format!("{uid}-secret-1")]),
        )
        .unwrap();
    }
    W {
        app: router(
            dir.clone(),
            WebConfig {
                session_secret: Some(b"test-secret".to_vec()),
                ui: UiMode::ApiOnly,
                ..Default::default()
            },
        ),
        dir,
        _tmp: tmp,
    }
}

async fn reset(
    w: &W,
    cookie: &str,
    csrf: &str,
    dn: &str,
    new: &str,
    must_change: Option<bool>,
) -> Res {
    let mut body = json!({"dn": dn, "new": new});
    if let Some(m) = must_change {
        body["must_change"] = json!(m);
    }
    call(
        w,
        "POST",
        "/ui/api/password/reset",
        Some(cookie),
        Some(body),
        &[("x-csrf-token", csrf)],
    )
    .await
}

/// Must change at next login, the whole cycle through /ui/api (talaan-core 0.4.11, enforced).
#[tokio::test]
async fn a_reset_can_require_a_new_password_at_the_next_login() {
    let w = world_must_change(true);
    let (admin, a_csrf) = sign_in(&w, ADMIN, "adminpw").await;
    let me = call(&w, "GET", "/ui/api/me", Some(&admin), None, &[]).await;
    assert_eq!(me.json["features"]["must_change_at_next_login"], true);
    assert_eq!(me.json["must_change_password"], false);
    let r = reset(&w, &admin, &a_csrf, ALICE, "Alice-reset-pw-1", Some(true)).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.json);

    // Signing in says so; /me shows only what the change form needs.
    let r = call(
        &w,
        "POST",
        "/ui/api/session",
        None,
        Some(json!({"username": "alice", "password": "Alice-reset-pw-1"})),
        &[],
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.json["must_change_password"], true);
    let (alice, csrf) = (r.cookie(), r.json["csrf"].as_str().unwrap().to_string());
    let me = call(&w, "GET", "/ui/api/me", Some(&alice), None, &[]).await;
    assert_eq!(me.json["must_change_password"], true);
    assert_eq!(me.json["can"]["sections"], json!(["me"]));
    assert_eq!(me.json["can"]["write"], "nothing");
    assert_eq!(me.json["can"]["admin"], false);
    assert_eq!(
        me.json["attributes"],
        json!({"uid": ["alice"], "cn": ["alice"], "mail": ["alice@example.org"]}),
        "only the names the policy checks"
    );
    // Everything else: 403 password-change-required.
    for path in [
        "/ui/api/search?filter=(uid=*)",
        &format!("/ui/api/history?dn={}", view::q(ALICE)),
        &format!("/ui/api/rights?dn={}", view::q(ALICE)),
        "/ui/api/timeline",
    ] {
        let r = call(&w, "GET", path, Some(&alice), None, &[]).await;
        assert_eq!(
            (r.status, r.problem()),
            (StatusCode::FORBIDDEN, "password-change-required"),
            "{path}"
        );
    }
    // Her own change works, and clears it.
    let r = call(
        &w,
        "POST",
        "/ui/api/password",
        Some(&alice),
        Some(json!({"current": "Alice-reset-pw-1", "new": "Alices-own-pw-2"})),
        &[("x-csrf-token", &csrf)],
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    let alice = r.cookie();
    let me = call(&w, "GET", "/ui/api/me", Some(&alice), None, &[]).await;
    assert_eq!(me.json["must_change_password"], false);
    assert!(me.json["can"]["sections"].as_array().unwrap().len() > 1);
    let r = call(
        &w,
        "GET",
        "/ui/api/search?filter=(uid=alice)",
        Some(&alice),
        None,
        &[],
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);

    // A plain reset (no must_change) marks nothing.
    let r = reset(&w, &admin, &a_csrf, BOB, "Bob-reset-pw-1", None).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    assert!(!w.dir.must_change_password(BOB));
}

/// Without enforcement: /me says so, and a reset asking for it is refused (400), not ignored.
#[tokio::test]
async fn without_enforcement_must_change_is_offered_nowhere() {
    let w = world_must_change(false);
    let (admin, csrf) = sign_in(&w, ADMIN, "adminpw").await;
    let me = call(&w, "GET", "/ui/api/me", Some(&admin), None, &[]).await;
    assert_eq!(me.json["features"]["must_change_at_next_login"], false);
    let r = reset(&w, &admin, &csrf, ALICE, "Alice-reset-pw-1", Some(true)).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.json);
    assert!(
        r.json["detail"].as_str().unwrap().contains("off"),
        "{}",
        r.json
    );
    assert_eq!(
        reset(&w, &admin, &csrf, ALICE, "Alice-reset-pw-1", Some(false))
            .await
            .status,
        StatusCode::NO_CONTENT
    );
}
