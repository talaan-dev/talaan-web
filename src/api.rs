//! `/ui/api/*`: the JSON surface for talaan-web-tailwind (its docs/API-NEEDS.md is the contract).
//! The same login cookie, CSRF token and access rules as the HTML pages; every request runs as
//! the signed-in user. Errors are RFC 9457 problem+json with a `urn:talaan:problem:*` type; the
//! UI matches on the type, never on the status alone.
//!
//! Before any handler runs, [`guard`] refuses a write that comes from another site
//! (`Sec-Fetch-Site` / `Origin`) or lacks the session's `X-CSRF-Token`, so a write refused with
//! `csrf` was never applied. No response carries CORS headers, and none may be cached.

use crate::{Me, Web, client_of, me, session, session_cookie};
use axum::{
    Json, Router,
    extract::{Query, Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Arc;
use talaan_core::{
    AsOf, Client, DirError, DirectoryEvent, Entry, EventKind, LOCKED_UNTIL, Modification,
    Principal, Scope, SearchEnd, Visible, Writable, domain::dn, domain::filter,
};

/// The shortest new password this server accepts (the password-quality policy comes in 0.6.0).
/// The most events one `/events` call returns.
pub(crate) const MAX_EVENTS: usize = 1000;

pub(crate) fn routes(web: Arc<Web>) -> Router {
    Router::new()
        .route("/ui/api/session", post(login).delete(logout))
        .route("/ui/api/me", get(whoami))
        .route("/ui/api/search", get(search))
        .route("/ui/api/history", get(history))
        .route("/ui/api/events", get(events))
        .route("/ui/api/entry", axum::routing::patch(modify))
        .route("/ui/api/password", post(own_password))
        .route("/ui/api/password/policy", get(policy))
        .route("/ui/api/password/reset", post(reset))
        .route("/ui/api/unlock", post(unlock))
        .route("/ui/api/cluster", get(cluster))
        .route("/ui/api/rights", get(rights))
        .route("/ui/api/timeline", get(timeline))
        .route("/ui/api/{*rest}", axum::routing::any(not_found))
        .layer(middleware::from_fn_with_state(web.clone(), guard))
        .with_state(web)
}

// ---------- problems ----------

fn problem(status: StatusCode, kind: &str, detail: &str) -> Response {
    let mut r = (
        status,
        Json(json!({
            "type": format!("urn:talaan:problem:{kind}"),
            "title": status.canonical_reason().unwrap_or(""),
            "status": status.as_u16(),
            "detail": detail,
        })),
    )
        .into_response();
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/problem+json"),
    );
    r
}

/// A core error as a problem. `InvalidCredentials` is mapped by the callers that can meet it.
fn dir_problem(e: DirError) -> Response {
    match e {
        DirError::Throttled { retry_ms, .. } => {
            let mut r = problem(
                StatusCode::TOO_MANY_REQUESTS,
                "throttled",
                "Too many attempts. Wait, then try again.",
            );
            let secs = retry_ms.div_ceil(1000).max(1);
            if let Ok(v) = HeaderValue::from_str(&secs.to_string()) {
                r.headers_mut().insert(header::RETRY_AFTER, v);
            }
            r
        }
        DirError::InsufficientAccess => problem(
            StatusCode::FORBIDDEN,
            "forbidden",
            "You don't have permission to do that.",
        ),
        DirError::NoSuchObject => problem(StatusCode::NOT_FOUND, "not-found", "No such entry."),
        // Must change at next login (talaan-core 0.4.11): the UI goes to the change form on this.
        e if e.is_password_change_required() => problem(
            StatusCode::FORBIDDEN,
            "password-change-required",
            "Change your password first.",
        ),
        // talaan-core's password policy names the rule a new password breaks, never the password.
        DirError::AttributeError(m) if m.starts_with("password policy:") => {
            problem(StatusCode::UNPROCESSABLE_ENTITY, "password-policy", &m)
        }
        DirError::InvalidCredentials => problem(
            StatusCode::UNAUTHORIZED,
            "no-session",
            "Your session has ended. Sign in again.",
        ),
        DirError::Referral(_) | DirError::Unavailable(_) => problem(
            StatusCode::SERVICE_UNAVAILABLE,
            "unavailable",
            &e.to_string(),
        ),
        DirError::Internal(_) => problem(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "Something went wrong on the server.",
        ),
        other => problem(StatusCode::BAD_REQUEST, "bad-request", &other.to_string()),
    }
}

fn no_session() -> Response {
    problem(
        StatusCode::UNAUTHORIZED,
        "no-session",
        "Your session has ended. Sign in again.",
    )
}

fn csrf_refused(detail: &str) -> Response {
    problem(StatusCode::FORBIDDEN, "csrf", detail)
}

async fn not_found() -> Response {
    problem(StatusCode::NOT_FOUND, "not-found", "No such API endpoint.")
}

// ---------- the guard ----------

/// Runs before every handler: same-site and CSRF checks for writes, then the response headers.
async fn guard(State(w): State<Arc<Web>>, req: Request, next: Next) -> Response {
    let write = !matches!(*req.method(), Method::GET | Method::HEAD);
    if write {
        if let Err(r) = same_site(req.headers(), w.secure) {
            return harden(r);
        }
        // Signing in has no session yet: the same-site check above is its CSRF defence.
        let signing_in = req.method() == Method::POST && req.uri().path() == "/ui/api/session";
        if !signing_in {
            let cookie = crate::cookie_value(req.headers());
            let token = req
                .headers()
                .get("x-csrf-token")
                .and_then(|v| v.to_str().ok());
            match (cookie, token) {
                (Some(c), Some(t)) if session::csrf_ok(&w.secret, &c, t) => {}
                // No cookie at all: the session is gone, which the client must hear as such.
                (None, _) => return harden(no_session()),
                _ => {
                    return harden(csrf_refused(
                        "Missing or stale X-CSRF-Token: refresh it from /ui/api/me.",
                    ));
                }
            }
        }
    }
    harden(next.run(req).await)
}

/// A write from a browser must come from this origin. `Sec-Fetch-Site` is decisive when sent
/// (every value must be `same-origin`); otherwise `Origin` must name the request's own host.
/// Neither: refused (use /api/v1).
/// `https_only`: the server marks its cookie Secure, so its pages are HTTPS and an `http://` Origin on
/// the same host is another origin (Patrick).
fn same_site(h: &HeaderMap, https_only: bool) -> Result<(), Response> {
    let mut fetch_site = h.get_all("sec-fetch-site").iter().peekable();
    if fetch_site.peek().is_some() {
        return if fetch_site.all(|v| v.as_bytes() == b"same-origin") {
            Ok(())
        } else {
            Err(csrf_refused("Cross-site request refused."))
        };
    }
    let origin = h.get(header::ORIGIN).and_then(|v| v.to_str().ok());
    let host = h.get(header::HOST).and_then(|v| v.to_str().ok());
    match (origin, host) {
        (Some(o), Some(host))
            if o.split_once("://").is_some_and(|(scheme, rest)| {
                rest.eq_ignore_ascii_case(host)
                    && (scheme.eq_ignore_ascii_case("https")
                        || (!https_only && scheme.eq_ignore_ascii_case("http")))
            }) =>
        {
            Ok(())
        }
        _ => Err(csrf_refused("Cross-site request refused.")),
    }
}

fn harden(mut r: Response) -> Response {
    let h = r.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("same-origin"),
    );
    // Never CORS: the token comes from a GET (/me), so no other origin may read our answers.
    h.remove(header::ACCESS_CONTROL_ALLOW_ORIGIN);
    h.remove(header::ACCESS_CONTROL_ALLOW_CREDENTIALS);
    r
}

// ---------- helpers ----------

fn signed_in(w: &Web, h: &HeaderMap, client: Client) -> Result<Me, Response> {
    me(w, h, client).ok_or_else(no_session)
}

async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, DirError> + Send + 'static,
) -> Result<T, DirError> {
    crate::run(f).await
}

pub(crate) fn entry_json(e: &Entry) -> Value {
    let attrs: serde_json::Map<String, Value> = e
        .attrs
        .values()
        .map(|a| (a.name.clone(), json!(a.values)))
        .collect();
    json!({ "dn": e.dn, "attributes": attrs })
}

/// `/ui/api`'s own event shape: core's serde form never leaks out.
fn event_json(ev: &DirectoryEvent) -> Value {
    let kind = match ev.kind {
        EventKind::Added => "added",
        EventKind::Modified => "modified",
        EventKind::Deleted => "deleted",
        EventKind::Renamed => "renamed",
    };
    json!({
        "seq": ev.seq,
        "at_ms": ev.at_ms,
        "actor": ev.actor,
        "dn": ev.dn,
        "kind": kind,
        "entry": ev.entry.as_ref().map(entry_json),
    })
}

/// core's `Visible` as the contract's `Grant`: "all", "nothing" or {"only": [..]}.
fn grant_json(v: &Visible) -> Value {
    match v {
        Visible::All => json!("all"),
        Visible::Nothing => json!("nothing"),
        Visible::Only(list) => json!({ "only": list }),
    }
}

/// core's `Writable`: "nothing", {"only": [..]} or {"all_except": [..]}.
fn writable_json(w: &Writable) -> Value {
    match w {
        Writable::Nothing => json!("nothing"),
        Writable::Only(list) => json!({ "only": list }),
        Writable::All { except } => json!({ "all_except": except }),
    }
}

fn with_search_limit(mut r: Response, end: SearchEnd) -> Response {
    let v = match end {
        SearchEnd::Complete => return r,
        SearchEnd::SizeLimit => "size",
        SearchEnd::TimeLimit => "time",
    };
    r.headers_mut()
        .insert("x-talaan-search-limit", HeaderValue::from_static(v));
    r
}

/// A new session cookie for `me` (after its password changed) and the CSRF token that goes with it.
fn reissue(w: &Web, me: &Me) -> Option<(HeaderValue, String)> {
    let v = session_cookie(w, me.dn.clone(), matches!(me.who, Principal::Admin(_)))?;
    let cookie = v
        .to_str()
        .ok()?
        .split(';')
        .next()?
        .strip_prefix(&format!("{}=", crate::COOKIE))?
        .to_string();
    Some((v, session::csrf(&w.secret, &cookie)))
}

// ---------- session ----------

#[derive(Deserialize)]
struct LoginBody {
    username: String,
    password: String,
}

async fn login(
    State(w): State<Arc<Web>>,
    client: Option<axum::Extension<Client>>,
    body: Option<Json<LoginBody>>,
) -> Response {
    let Some(Json(b)) = body else {
        return problem(
            StatusCode::BAD_REQUEST,
            "bad-request",
            "Send {\"username\", \"password\"} as JSON.",
        );
    };
    let client = client_of(client);
    let d = w.dir.clone();
    let r = blocking(move || {
        d.throttle(&client)?;
        let target = d.login_dn(b.username.trim());
        let who = d.bind_via(&client, "http", &target, &b.password)?;
        let must_change = matches!(&who, Principal::User(dn) if d.must_change_password(dn));
        Ok((who, must_change))
    })
    .await;
    let (dn, admin, must_change) = match r {
        Ok((Principal::User(dn), m)) => (dn, false, m),
        Ok((Principal::Admin(dn), _)) => (dn, true, false),
        Ok((Principal::Anonymous, _)) | Err(DirError::InvalidCredentials) => {
            return problem(
                StatusCode::UNAUTHORIZED,
                "invalid-credentials",
                "That user name and password don't match.",
            );
        }
        Err(e) => return dir_problem(e),
    };
    let Some(v) = session_cookie(&w, dn, admin) else {
        return dir_problem(DirError::Unavailable("try again".into()));
    };
    let cookie = v
        .to_str()
        .ok()
        .and_then(|s| s.split(';').next())
        .and_then(|s| s.strip_prefix(&format!("{}=", crate::COOKIE)))
        .unwrap_or_default()
        .to_string();
    let mut r = Json(json!({
        "csrf": session::csrf(&w.secret, &cookie),
        // The UI goes straight to the change form: everything else is refused until then.
        "must_change_password": must_change,
    }))
    .into_response();
    r.headers_mut().insert(header::SET_COOKIE, v);
    r
}

async fn logout() -> Response {
    let mut r = StatusCode::NO_CONTENT.into_response();
    r.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_static("talaan_session=; Path=/ui; HttpOnly; SameSite=Strict; Max-Age=0"),
    );
    r
}

// ---------- reading ----------

async fn whoami(
    State(w): State<Arc<Web>>,
    h: HeaderMap,
    client: Option<axum::Extension<Client>>,
) -> Response {
    let me = match signed_in(&w, &h, client_of(client)) {
        Ok(m) => m,
        Err(r) => return r,
    };
    let admin = matches!(me.who, Principal::Admin(_));
    let csrf = me.csrf(&w);
    let enforced = w.dir.must_change_enforced();
    if !admin && w.dir.must_change_password(&me.dn) {
        // Must change at next login: core refuses the user's own reads until then, so the server
        // reads just the names the password policy's forbid_uid checks (for the form's checklist).
        let names = w.dir.store().get(&me.dn).ok().flatten().map(|e| {
            let mut a = serde_json::Map::new();
            for n in ["uid", "cn", "mail"] {
                if let Some(v) = e.get(n) {
                    a.insert(n.into(), json!(v));
                }
            }
            Value::Object(a)
        });
        return Json(json!({
            "dn": me.dn,
            "attributes": names.unwrap_or_else(|| json!({})),
            "csrf": csrf,
            "must_change_password": true,
            "can": { "admin": false, "configured_admin": false, "sections": ["me"], "write": "nothing" },
            "features": { "must_change_at_next_login": enforced },
        }))
        .into_response();
    }
    let d = w.dir.clone();
    let (who, target) = (me.who.clone(), me.dn.clone());
    let found = blocking(move || {
        let write = d.rights(&who, &target)?.write;
        let manager = d.is_directory_manager(&who);
        // The configured admin is not an entry.
        let entry = if admin {
            None
        } else {
            let all = talaan_core::Filter::Present("objectClass".into());
            d.search(&who, &target, Scope::Base, &all, &[], None)?
                .into_iter()
                .next()
        };
        Ok((write, manager, entry))
    })
    .await;
    let (write, manager, attrs) = match found {
        Ok((w, m, e)) => (
            writable_json(&w),
            m,
            e.map(|e| entry_json(&e)["attributes"].clone())
                .unwrap_or_else(|| json!({})),
        ),
        Err(e) => return dir_problem(e),
    };
    // Only shapes the UI: every endpoint checks again on each request. A directory manager gets the
    // admin views (core: read-equivalent only); Cluster is the configured admin's alone, and a
    // single server's Cluster page says so (404 not-clustered).
    let mut sections = if manager {
        vec!["people", "groups", "org", "history", "me"]
    } else {
        vec!["me", "org"]
    };
    if admin {
        sections.insert(4, "cluster");
    }
    Json(json!({
        "dn": me.dn,
        "attributes": attrs,
        "csrf": csrf,
        "can": {
            "admin": manager,
            // Admin-only actions (unlock, cluster) go by this, never by `admin` (Patrick).
            "configured_admin": admin,
            "sections": sections,
            // Your own entry, from core's rights(): never more than modify() accepts.
            "write": write,
        },
        "must_change_password": false,
        // Whether a reset may ask for a new password at the next login (the server enforces it).
        "features": { "must_change_at_next_login": enforced },
    }))
    .into_response()
}

async fn search(
    State(w): State<Arc<Web>>,
    h: HeaderMap,
    client: Option<axum::Extension<Client>>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let me = match signed_in(&w, &h, client_of(client)) {
        Ok(m) => m,
        Err(r) => return r,
    };
    let base = q
        .get("base")
        .cloned()
        .unwrap_or_else(|| w.dir.suffix().to_string());
    let scope = match q.get("scope").map(String::as_str).unwrap_or("sub") {
        "base" => Scope::Base,
        "one" => Scope::One,
        "sub" => Scope::Sub,
        "children" => Scope::Children,
        _ => {
            return problem(
                StatusCode::BAD_REQUEST,
                "bad-request",
                "scope must be base, one, sub or children",
            );
        }
    };
    let f = match q.get("filter") {
        Some(s) => match filter::parse(s) {
            Ok(f) => f,
            Err(m) => {
                return problem(
                    StatusCode::BAD_REQUEST,
                    "bad-request",
                    &format!("filter: {m}"),
                );
            }
        },
        None => talaan_core::Filter::Present("objectClass".into()),
    };
    let as_of = match q.get("asOf") {
        Some(v) => match AsOf::parse(v) {
            Some(a) => Some(a),
            None => {
                return problem(
                    StatusCode::BAD_REQUEST,
                    "bad-request",
                    "asOf must be a sequence number or an RFC 3339 time",
                );
            }
        },
        None => None,
    };
    let attrs: Vec<String> = q
        .get("attrs")
        .map(|a| a.split(',').map(str::to_string).collect())
        .unwrap_or_default();
    let d = w.dir.clone();
    let who = me.who.clone();
    match blocking(move || {
        d.throttle(&me.client)?;
        d.search_bounded(&who, &base, scope, &f, &attrs, as_of, false, false)
    })
    .await
    {
        Ok((found, _, end)) => with_search_limit(
            Json(Value::Array(found.iter().map(entry_json).collect())).into_response(),
            end,
        ),
        Err(e) => dir_problem(e),
    }
}

async fn history(
    State(w): State<Arc<Web>>,
    h: HeaderMap,
    client: Option<axum::Extension<Client>>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let me = match signed_in(&w, &h, client_of(client)) {
        Ok(m) => m,
        Err(r) => return r,
    };
    let Some(target) = q.get("dn").cloned() else {
        return problem(StatusCode::BAD_REQUEST, "bad-request", "dn is required");
    };
    let d = w.dir.clone();
    match blocking(move || {
        d.throttle(&me.client)?;
        d.history(&me.who, &target)
    })
    .await
    {
        Ok(evs) => Json(Value::Array(evs.iter().map(event_json).collect())).into_response(),
        Err(e) => dir_problem(e),
    }
}

async fn events(
    State(w): State<Arc<Web>>,
    h: HeaderMap,
    client: Option<axum::Extension<Client>>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let me = match signed_in(&w, &h, client_of(client)) {
        Ok(m) => m,
        Err(r) => return r,
    };
    let after = q.get("after").and_then(|v| v.parse().ok()).unwrap_or(0);
    let limit = q
        .get("limit")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(100)
        .min(MAX_EVENTS);
    let d = w.dir.clone();
    match blocking(move || {
        d.throttle(&me.client)?;
        d.events_after(&me.who, after, limit)
    })
    .await
    {
        Ok(evs) => Json(Value::Array(evs.iter().map(event_json).collect())).into_response(),
        Err(e) => dir_problem(e),
    }
}

async fn cluster(
    State(w): State<Arc<Web>>,
    h: HeaderMap,
    client: Option<axum::Extension<Client>>,
) -> Response {
    let me = match signed_in(&w, &h, client_of(client)) {
        Ok(m) => m,
        Err(r) => return r,
    };
    // The configured admin's alone, never a directory manager's (Patrick).
    if !matches!(me.who, Principal::Admin(_)) {
        return dir_problem(DirError::InsufficientAccess);
    }
    let Some(status) = w.cluster.as_ref().and_then(|f| (f.0)()) else {
        return problem(
            StatusCode::NOT_FOUND,
            "not-clustered",
            "This server is not part of a cluster.",
        );
    };
    Json(strip_userinfo(status)).into_response()
}

/// Member URLs as sent to a browser: never with `user:password@`.
fn strip_userinfo(mut v: Value) -> Value {
    if let Some(members) = v.get_mut("members").and_then(Value::as_object_mut) {
        for m in members.values_mut() {
            if let Some(m) = m.as_object_mut() {
                for u in m.values_mut() {
                    if let Some(s) = u.as_str()
                        && let Some((scheme, rest)) = s.split_once("://")
                        && let Some((userinfo, host)) = rest.split_once('@')
                        && !userinfo.contains('/')
                    {
                        *u = json!(format!("{scheme}://{host}"));
                    }
                }
            }
        }
    }
    v
}

// ---------- writing ----------

#[derive(Deserialize)]
struct DnQuery {
    dn: String,
}

#[derive(Deserialize)]
struct Change {
    op: String,
    attr: String,
    #[serde(default)]
    values: Vec<String>,
}

async fn modify(
    State(w): State<Arc<Web>>,
    h: HeaderMap,
    client: Option<axum::Extension<Client>>,
    Query(q): Query<HashMap<String, String>>,
    body: Option<Json<Vec<Change>>>,
) -> Response {
    let me = match signed_in(&w, &h, client_of(client)) {
        Ok(m) => m,
        Err(r) => return r,
    };
    let (Some(target), Some(Json(changes))) = (q.get("dn").cloned(), body) else {
        return problem(
            StatusCode::BAD_REQUEST,
            "bad-request",
            "PATCH /ui/api/entry?dn=… with [{op, attr, values}]",
        );
    };
    let mut mods = Vec::with_capacity(changes.len());
    for c in changes {
        // Passwords only through /ui/api/password(/reset), which check what they must; that
        // includes any option of it (`userPassword;x`, Patrick).
        let base = c.attr.split(';').next().unwrap_or_default().trim();
        if base.eq_ignore_ascii_case("userPassword") {
            return problem(
                StatusCode::UNPROCESSABLE_ENTITY,
                "bad-request",
                "userPassword can't be changed here: use /ui/api/password or /ui/api/password/reset",
            );
        }
        mods.push(match c.op.as_str() {
            "add" => Modification::Add(c.attr, c.values),
            "replace" => Modification::Replace(c.attr, c.values),
            "delete" => Modification::Delete(c.attr, c.values),
            _ => {
                return problem(
                    StatusCode::BAD_REQUEST,
                    "bad-request",
                    "op must be add, replace or delete",
                );
            }
        });
    }
    let d = w.dir.clone();
    match blocking(move || {
        d.throttle(&me.client)?;
        d.modify(&me.who, &target, &mods).map(|_| ())
    })
    .await
    {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => dir_problem(e),
    }
}

#[derive(Deserialize)]
struct OwnPassword {
    current: String,
    new: String,
}

async fn own_password(
    State(w): State<Arc<Web>>,
    h: HeaderMap,
    client: Option<axum::Extension<Client>>,
    body: Option<Json<OwnPassword>>,
) -> Response {
    let me = match signed_in(&w, &h, client_of(client)) {
        Ok(m) => m,
        Err(r) => return r,
    };
    let Some(Json(b)) = body else {
        return problem(
            StatusCode::BAD_REQUEST,
            "bad-request",
            "Send {\"current\", \"new\"} as JSON.",
        );
    };
    if !matches!(me.who, Principal::User(_)) {
        return problem(
            StatusCode::BAD_REQUEST,
            "bad-request",
            "The configured administrator's password is set in the server's configuration.",
        );
    }
    // The password policy is core's (every path enforces it): a refusal names the broken rule.
    let d = w.dir.clone();
    let (client, who, target) = (me.client, me.who.clone(), me.dn.clone());
    let r = blocking(move || {
        d.throttle(&client)?;
        // Core checks `current` like a bind: a wrong one counts towards lockout.
        d.password_modify(&client, &who, Some(&target), Some(&b.current), Some(&b.new))
            .map(|_| ())
    })
    .await;
    match r {
        Ok(()) => match reissue(&w, &me) {
            // The change ended every older login of this user, this one included: a new
            // cookie, and the CSRF token that goes with it.
            Some((cookie, csrf)) => {
                let mut r = Json(json!({ "csrf": csrf })).into_response();
                r.headers_mut().insert(header::SET_COOKIE, cookie);
                r
            }
            None => no_session(),
        },
        Err(DirError::InvalidCredentials) => problem(
            StatusCode::FORBIDDEN,
            "wrong-current-password",
            "That's not your current password.",
        ),
        Err(DirError::Unwilling(m)) => {
            problem(StatusCode::UNPROCESSABLE_ENTITY, "password-policy", &m)
        }
        Err(e) => dir_problem(e),
    }
}

async fn policy(
    State(w): State<Arc<Web>>,
    h: HeaderMap,
    client: Option<axum::Extension<Client>>,
) -> Response {
    if let Err(r) = signed_in(&w, &h, client_of(client)) {
        return r;
    }
    // The rules core enforces on every path (the binary's [password]), for the form's checklist.
    let p = w.dir.password_policy();
    // JSON numbers are doubles in the browser: core's "no maximum" (usize::MAX) is sent as the
    // largest exact one (2^53 - 1), which no password reaches anyway.
    const JS_MAX_SAFE: usize = (1 << 53) - 1;
    Json(json!({
        "min_length": p.min_length,
        "max_length": p.max_length.min(JS_MAX_SAFE),
        "require_classes": p.require_classes,
        "forbid_uid": p.forbid_uid,
    }))
    .into_response()
}

#[derive(Deserialize)]
struct Reset {
    dn: String,
    new: String,
    #[serde(default)]
    must_change: Option<bool>,
}

async fn reset(
    State(w): State<Arc<Web>>,
    h: HeaderMap,
    client: Option<axum::Extension<Client>>,
    body: Option<Json<Reset>>,
) -> Response {
    let me = match signed_in(&w, &h, client_of(client)) {
        Ok(m) => m,
        Err(r) => return r,
    };
    let Some(Json(b)) = body else {
        return problem(
            StatusCode::BAD_REQUEST,
            "bad-request",
            "Send {\"dn\", \"new\"} as JSON.",
        );
    };
    if dn::normalize(&b.dn).is_ok_and(|n| n == me.dn) {
        return problem(
            StatusCode::BAD_REQUEST,
            "bad-request",
            "To change your own password, use /ui/api/password with your current one.",
        );
    }
    let d = w.dir.clone();
    // Allowed by the access rules (admins, or a delegated helpdesk); kept in the entry's
    // history, and it ends that person's sessions (their password stamp changes).
    // must_change: the account must pick a new password at its next login (refused, 400, when the
    // server doesn't enforce it: /me's features.must_change_at_next_login says which).
    let must_change = b.must_change.unwrap_or(false);
    match blocking(move || {
        d.throttle(&me.client)?;
        d.reset_password(&me.who, &b.dn, Some(&b.new), must_change)
            .map(|_| ())
    })
    .await
    {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => dir_problem(e),
    }
}

async fn unlock(
    State(w): State<Arc<Web>>,
    h: HeaderMap,
    client: Option<axum::Extension<Client>>,
    body: Option<Json<DnQuery>>,
) -> Response {
    let me = match signed_in(&w, &h, client_of(client)) {
        Ok(m) => m,
        Err(r) => return r,
    };
    let Some(Json(b)) = body else {
        return problem(
            StatusCode::BAD_REQUEST,
            "bad-request",
            "Send {\"dn\"} as JSON.",
        );
    };
    // The configured admin's alone, never a directory manager's (Kyle, Patrick).
    if !matches!(me.who, Principal::Admin(_)) {
        return dir_problem(DirError::InsufficientAccess);
    }
    let d = w.dir.clone();
    match blocking(move || {
        d.throttle(&me.client)?;
        d.modify(
            &me.who,
            &b.dn,
            &[Modification::Delete(LOCKED_UNTIL.into(), vec![])],
        )
        .map(|_| ())
    })
    .await
    {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => dir_problem(e),
    }
}

async fn rights(
    State(w): State<Arc<Web>>,
    h: HeaderMap,
    client: Option<axum::Extension<Client>>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let me = match signed_in(&w, &h, client_of(client)) {
        Ok(m) => m,
        Err(r) => return r,
    };
    let Some(target) = q.get("dn").cloned() else {
        return problem(StatusCode::BAD_REQUEST, "bad-request", "dn is required");
    };
    let d = w.dir.clone();
    // As the signed-in user, from the rules only: the answer doesn't tell whether `dn` exists.
    match blocking(move || {
        d.throttle(&me.client)?;
        d.rights(&me.who, &target)
    })
    .await
    {
        Ok(r) => Json(json!({
            "read": grant_json(&r.read),
            "write": writable_json(&r.write),
            "add": r.add,
            "delete": r.delete,
            "change_own_password": r.change_own_password,
            "reset_password": r.reset_password,
        }))
        .into_response(),
        Err(e) => dir_problem(e),
    }
}

async fn timeline(
    State(w): State<Arc<Web>>,
    h: HeaderMap,
    client: Option<axum::Extension<Client>>,
) -> Response {
    let me = match signed_in(&w, &h, client_of(client)) {
        Ok(m) => m,
        Err(r) => return r,
    };
    let d = w.dir.clone();
    match blocking(move || {
        d.throttle(&me.client)?;
        d.timeline(&me.who)
    })
    .await
    {
        Ok(t) => Json(json!({
            "first": { "seq": t.first.seq, "at_ms": t.first.at_ms },
            "head": { "seq": t.head.seq, "at_ms": t.head.at_ms },
        }))
        .into_response(),
        Err(e) => dir_problem(e),
    }
}
