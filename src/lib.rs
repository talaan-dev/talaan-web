//! Talaan's web UI: browse, search, edit and time-travel the directory in a browser.
//!
//! A driving adapter on `Directory`, mounted under `/ui` on the server's HTTP listener. Every
//! action runs as the logged-in user, so access rules, lockout and rate limits are the same as
//! over LDAP, and every change lands in the history with that user as the actor. Pages are
//! rendered on the server with no scripts, so the Content-Security-Policy forbids them.
//!
//! In a cluster, reads come from this member. A change made on a follower shows where the
//! leader is (the referral) instead of failing silently.

// Handlers return the Response they would send anyway as the error.
#![allow(clippy::result_large_err)]

mod api;
mod spa;
pub use spa::spa_router;
mod session;
mod text;
mod view;

use axum::{
    Form, Router,
    extract::{Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
};
use serde::Deserialize;
use session::Session;
use std::fmt::Write;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use talaan_core::{
    AsOf, Client, DirError, Directory, Entry, Filter, LOCKED_UNTIL, Modification, Principal, Scope,
    domain::dn,
};
use view::{Chrome, esc, q};

const COOKIE: &str = "talaan_session";
/// Set by the login page: its form's token must match it, so another site can't log a browser
/// in to an account of its choosing (login CSRF).
const LOGIN_COOKIE: &str = "talaan_login";
const SESSION_HOURS: u64 = 8;

/// Which web UI the server offers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum UiMode {
    /// The server-rendered pages under /ui (this crate). No /ui/api.
    #[default]
    Classic,
    /// Only /ui/api (JSON, for talaan-web-tailwind); the server serves that UI's static files.
    ApiOnly,
}

/// The cluster's status as JSON (talaan-raft's `Status`), for the configured admin's GET /ui/api/cluster.
/// `None` from the function: this server isn't clustered.
#[derive(Clone)]
pub struct ClusterStatus(pub Arc<dyn Fn() -> Option<serde_json::Value> + Send + Sync>);

impl std::fmt::Debug for ClusterStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ClusterStatus(..)")
    }
}

#[derive(Debug, Clone, Default)]
pub struct WebConfig {
    /// Signs login cookies. Give every cluster member the same one (read it from a file, not
    /// the config). `None`: a random one per process, so logins end when it restarts.
    pub session_secret: Option<Vec<u8>>,
    /// Mark the cookie `Secure` (set when users reach the UI over HTTPS).
    pub secure_cookie: bool,
    /// The classic pages, or only the JSON API for the Tailwind UI.
    pub ui: UiMode,
    /// For GET /ui/api/cluster (the configured admin only). Unset: "not clustered".
    pub cluster: Option<ClusterStatus>,
}

struct Web {
    dir: Arc<Directory>,
    secret: Vec<u8>,
    secure: bool,
    cluster: Option<ClusterStatus>,
}

pub fn router(dir: Arc<Directory>, cfg: WebConfig) -> Router {
    let secret = cfg.session_secret.unwrap_or_else(|| {
        let mut k = uuid::Uuid::new_v4().as_bytes().to_vec();
        k.extend_from_slice(uuid::Uuid::new_v4().as_bytes());
        k
    });
    let web = Arc::new(Web {
        dir,
        secret,
        secure: cfg.secure_cookie,
        cluster: cfg.cluster,
    });
    if cfg.ui == UiMode::ApiOnly {
        return api::routes(web);
    }
    Router::new()
        .route("/ui", get(|| async { Redirect::to("/ui/entry") }))
        .route("/ui/", get(|| async { Redirect::to("/ui/entry") }))
        .route("/ui/style.css", get(style))
        .route("/ui/login", get(login_page).post(login))
        .route("/ui/logout", post(logout))
        .route("/ui/entry", get(entry))
        .route("/ui/search", get(search))
        .route("/ui/history", get(history))
        .route("/ui/edit", get(edit_page).post(edit))
        .route("/ui/new", get(new_page).post(create))
        .route("/ui/delete", post(delete))
        .route("/ui/password", post(password))
        .route("/ui/change-password", get(change_password_page))
        .route("/ui/unlock", post(unlock))
        .layer(axum::middleware::from_fn_with_state(
            web.clone(),
            must_change_first,
        ))
        .layer(axum::middleware::map_response(harden))
        .with_state(web)
}

/// Must change at next login (talaan-core 0.4.11): a signed-in user whose password was reset with
/// it is sent to the change form from every page; core refuses anything else they'd do anyway.
async fn must_change_first(
    State(w): State<Arc<Web>>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let path = req.uri().path();
    let open = matches!(
        path,
        "/ui/login" | "/ui/logout" | "/ui/style.css" | "/ui/password" | "/ui/change-password"
    );
    if !open
        && let Some(me) = me(&w, req.headers(), Client::default())
        && matches!(me.who, Principal::User(_))
        && w.dir.must_change_password(&me.dn)
    {
        return Redirect::to("/ui/change-password").into_response();
    }
    next.run(req).await
}

/// Your own password, alone on a page: where a must-change login lands.
async fn change_password_page(
    State(w): State<Arc<Web>>,
    h: HeaderMap,
    client: Option<axum::Extension<Client>>,
) -> Response {
    let Some(me) = me(&w, &h, client_of(client)) else {
        return to_login("/ui/change-password");
    };
    let csrf = me.csrf(&w);
    let c = chrome(&w, Some(&me), &csrf, None);
    let pending = w.dir.must_change_password(&me.dn);
    let body = format!(
        r#"<h1>Change your password</h1>{note}
<form method="post" action="/ui/password" class="stack">{h}{cs}<label for="cp">Current password</label>
<input id="cp" name="current" type="password" autocomplete="current-password" required>
<label for="np">New password</label>{np}<button>Change password</button></form>"#,
        note = if pending {
            "<p>Your password was reset. Choose a new one to continue.</p>"
        } else {
            ""
        },
        h = view::hidden("dn", &me.dn),
        cs = view::hidden("csrf", &csrf),
        np = new_password_input(&w),
    );
    html(
        StatusCode::OK,
        view::page("Change your password", &c, &body),
    )
}

/// The new-password field, with the server's password policy as its length limits.
fn new_password_input(w: &Web) -> String {
    let p = w.dir.password_policy();
    let max = if p.max_length < 100_000 {
        format!(r#" maxlength="{}""#, p.max_length)
    } else {
        String::new()
    };
    format!(
        r#"<input id="np" name="new" type="password" autocomplete="new-password" required minlength="{}"{max}>"#,
        p.min_length
    )
}

/// Security headers on every UI response.
async fn harden(mut r: Response) -> Response {
    let h = r.headers_mut();
    for (k, v) in [
        (
            "content-security-policy",
            "default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
        ),
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "same-origin"),
        ("cache-control", "no-store"),
    ] {
        h.insert(k, HeaderValue::from_static(v));
    }
    r
}

async fn style() -> Response {
    (
        [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
        include_str!("style.css"),
    )
        .into_response()
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

/// The same format core writes `talaanLockedUntil` in, so they compare as strings.
fn generalized_now() -> String {
    view::rfc3339(now_ms())
        .chars()
        .filter(|c| c.is_ascii_digit())
        .collect::<String>()
        + "Z"
}

// ---------- who is asking ----------

struct Me {
    who: Principal,
    dn: String,
    cookie: String,
    client: Client,
}

impl Me {
    fn csrf(&self, w: &Web) -> String {
        session::csrf(&w.secret, &self.cookie)
    }
}

fn cookie_value(h: &HeaderMap) -> Option<String> {
    cookie_named(h, COOKIE)
}

fn cookie_named(h: &HeaderMap, name: &str) -> Option<String> {
    h.get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|kv| {
            kv.trim()
                .strip_prefix(&format!("{name}="))
                .map(str::to_string)
        })
}

/// The logged-in user, if the cookie is valid and the account still exists and isn't locked.
fn me(w: &Web, h: &HeaderMap, client: Client) -> Option<Me> {
    let cookie = cookie_value(h)?;
    let s = Session::decode(&w.secret, &cookie, now_ms())?;
    let who = if s.admin {
        if admin_stamp(w) != s.pw {
            return None;
        }
        Principal::Admin(s.dn.clone())
    } else {
        let e = w.dir.store().get(&s.dn).ok()??;
        let now = generalized_now();
        let locked = e.first(LOCKED_UNTIL).is_some_and(|u| u > now.as_str())
            || e.get("pwdAccountLockedTime").is_some();
        if locked || pw_stamp(w, &e) != s.pw {
            return None;
        }
        Principal::User(s.dn.clone())
    };
    Some(Me {
        who,
        dn: s.dn,
        cookie,
        client,
    })
}

/// See [`Session::pw`].
fn pw_stamp(w: &Web, e: &Entry) -> String {
    session::pw_stamp(&w.secret, e.get("userPassword").unwrap_or(&[]))
}

/// The admin's stamp: changes when the configured admin password does (on every member alike).
fn admin_stamp(w: &Web) -> String {
    session::pw_stamp(&w.secret, &[w.dir.admin_epoch().to_string()])
}

/// A login cookie for `dn`, stamped with its stored password as it is now.
fn session_cookie(w: &Web, dn: String, admin: bool) -> Option<HeaderValue> {
    let pw = if admin {
        admin_stamp(w)
    } else {
        pw_stamp(w, &w.dir.store().get(&dn).ok()??)
    };
    let s = Session {
        dn,
        admin,
        expires_ms: now_ms() + SESSION_HOURS * 3_600_000,
        pw,
    };
    let mut cookie = format!(
        "{COOKIE}={}; Path=/ui; HttpOnly; SameSite=Strict; Max-Age={}",
        s.encode(&w.secret),
        SESSION_HOURS * 3600
    );
    if w.secure {
        cookie.push_str("; Secure");
    }
    HeaderValue::from_str(&cookie).ok()
}

fn client_of(ext: Option<axum::Extension<Client>>) -> Client {
    ext.map(|e| e.0).unwrap_or_default()
}

fn to_login(next: &str) -> Response {
    Redirect::to(&format!("/ui/login?next={}", q(next))).into_response()
}

/// Run directory work off the async threads (Argon2 and storage block).
async fn run<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, DirError> + Send + 'static,
) -> Result<T, DirError> {
    tokio::task::spawn_blocking(f)
        .await
        .unwrap_or_else(|e| Err(DirError::Internal(e.to_string())))
}

fn html(status: StatusCode, body: String) -> Response {
    (status, Html(body)).into_response()
}

fn chrome<'a>(
    w: &'a Web,
    me: Option<&'a Me>,
    csrf: &'a str,
    past: Option<(String, String)>,
) -> Chrome<'a> {
    Chrome {
        user: me.map(|m| m.dn.as_str()),
        csrf,
        suffix: w.dir.suffix(),
        past,
    }
}

fn status_of(e: &DirError) -> StatusCode {
    match e {
        DirError::NoSuchObject => StatusCode::NOT_FOUND,
        DirError::InsufficientAccess => StatusCode::FORBIDDEN,
        DirError::Throttled { .. } => StatusCode::TOO_MANY_REQUESTS,
        DirError::Referral(_) | DirError::Unavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
        DirError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        _ => StatusCode::BAD_REQUEST,
    }
}

// ---------- login ----------

#[derive(Deserialize)]
struct Next {
    next: Option<String>,
}

/// Only paths inside the UI, so a crafted link can't bounce a fresh login to another site.
fn safe_next(n: Option<&str>) -> String {
    n.filter(|n| n.starts_with("/ui/") && !n.starts_with("/ui//") && !n.contains('\\'))
        .unwrap_or("/ui/entry")
        .to_string()
}

/// The login form's token for the `talaan_login` cookie's nonce.
fn login_token(w: &Web, nonce: &str) -> String {
    session::csrf(&w.secret, &format!("login:{nonce}"))
}

fn login_form(w: &Web, next: &str, msg: &str, nonce: &str) -> String {
    let body = format!(
        r#"<section class="login"><h1>Log in to the directory</h1>{msg}
<form method="post" action="/ui/login">{t}
<label for="u">User name or DN</label><input id="u" name="user" autocomplete="username" required autofocus>
<label for="p">Password</label><input id="p" name="password" type="password" autocomplete="current-password" required>
{n}<button>Log in</button></form></section>"#,
        n = view::hidden("next", next),
        t = view::hidden("csrf", &login_token(w, nonce)),
    );
    view::page("Log in", &chrome(w, None, "", None), &body)
}

/// The login page, with a fresh `talaan_login` nonce cookie (15 minutes) for its form.
fn login_response(w: &Web, status: StatusCode, next: &str, msg: &str) -> Response {
    let nonce = uuid::Uuid::new_v4().simple().to_string();
    let mut r = html(status, login_form(w, next, msg, &nonce));
    let mut c =
        format!("{LOGIN_COOKIE}={nonce}; Path=/ui/login; HttpOnly; SameSite=Strict; Max-Age=900");
    if w.secure {
        c.push_str("; Secure");
    }
    if let Ok(v) = HeaderValue::from_str(&c) {
        r.headers_mut().insert(header::SET_COOKIE, v);
    }
    r
}

async fn login_page(State(w): State<Arc<Web>>, Query(n): Query<Next>) -> Response {
    login_response(&w, StatusCode::OK, &safe_next(n.next.as_deref()), "")
}

#[derive(Deserialize)]
struct LoginForm {
    user: String,
    password: String,
    next: Option<String>,
    #[serde(default)]
    csrf: String,
}

async fn login(
    State(w): State<Arc<Web>>,
    h: HeaderMap,
    client: Option<axum::Extension<Client>>,
    Form(f): Form<LoginForm>,
) -> Response {
    let client = client_of(client);
    let next = safe_next(f.next.as_deref());
    // Only the form our own login page served, in this browser, may log in.
    let fresh = cookie_named(&h, LOGIN_COOKIE)
        .is_some_and(|n| session::csrf_ok(&w.secret, &format!("login:{n}"), &f.csrf));
    if !fresh {
        let msg = view::error(&DirError::Unwilling(
            "This login form has expired. Please log in again.".into(),
        ));
        return login_response(&w, StatusCode::FORBIDDEN, &next, &msg);
    }
    let d = w.dir.clone();
    let user = f.user.trim().to_string();
    let r = run(move || {
        d.throttle(&client)?;
        let target = if user.contains('=') {
            user
        } else {
            d.login_dn(&user)
        };
        d.bind_via(&client, "http", &target, &f.password)
    })
    .await;
    let (dn, admin) = match r {
        Ok(Principal::User(dn)) => (dn, false),
        Ok(Principal::Admin(dn)) => (dn, true),
        Ok(Principal::Anonymous) | Err(DirError::InvalidCredentials) => {
            let msg = view::error(&DirError::Unwilling(
                "That user name and password don't match.".into(),
            ));
            return login_response(&w, StatusCode::UNAUTHORIZED, &next, &msg);
        }
        Err(e) => return login_response(&w, status_of(&e), &next, &view::error(&e)),
    };
    let dn_for_check = dn.clone();
    let Some(v) = session_cookie(&w, dn, admin) else {
        let msg = view::error(&DirError::Unavailable("try again".into()));
        return login_response(&w, StatusCode::SERVICE_UNAVAILABLE, &next, &msg);
    };
    // Must change at next login: straight to the change form (every other page would send them there).
    let to = if !admin && w.dir.must_change_password(&dn_for_check) {
        "/ui/change-password".to_string()
    } else {
        next
    };
    let mut r = Redirect::to(&to).into_response();
    r.headers_mut().insert(header::SET_COOKIE, v);
    // The login form's nonce is spent.
    r.headers_mut().append(
        header::SET_COOKIE,
        HeaderValue::from_static(
            "talaan_login=; Path=/ui/login; HttpOnly; SameSite=Strict; Max-Age=0",
        ),
    );
    r
}

#[derive(Deserialize)]
struct CsrfOnly {
    csrf: String,
}

async fn logout(State(w): State<Arc<Web>>, h: HeaderMap, Form(f): Form<CsrfOnly>) -> Response {
    // Only a form from our own page can log someone out.
    if let Some(c) = cookie_value(&h)
        && !session::csrf_ok(&w.secret, &c, &f.csrf)
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    let mut r = Redirect::to("/ui/login").into_response();
    r.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_static("talaan_session=; Path=/ui; HttpOnly; SameSite=Strict; Max-Age=0"),
    );
    r
}

// ---------- reading ----------

#[derive(Deserialize)]
struct EntryQ {
    dn: Option<String>,
    as_of: Option<String>,
    done: Option<String>,
}

/// Only our own confirmations, so a crafted link can't put words on the page.
const DONE: &[&str] = &[
    "Saved.",
    "No changes to save.",
    "Added.",
    "Deleted.",
    "Password set.",
    "Unlocked.",
];

fn past_label(as_of: &str) -> String {
    match as_of.trim().parse::<u64>() {
        Ok(seq) => format!("right after change #{seq}"),
        Err(_) => format!("at {as_of}"),
    }
}

async fn entry(
    State(w): State<Arc<Web>>,
    h: HeaderMap,
    client: Option<axum::Extension<Client>>,
    Query(qy): Query<EntryQ>,
) -> Response {
    let target = qy.dn.clone().unwrap_or_else(|| w.dir.suffix().to_string());
    let Some(me) = me(&w, &h, client_of(client)) else {
        return to_login(&format!("/ui/entry?dn={}", q(&target)));
    };
    let as_of_text = qy.as_of.filter(|s| !s.trim().is_empty());
    let as_of = match as_of_text.as_deref().map(AsOf::parse) {
        Some(None) => {
            let c = me.csrf(&w);
            let body = view::error(&DirError::Unwilling(
                "Give a change number (like 42) or a time (like 2026-11-30 14:00).".into(),
            ));
            return html(
                StatusCode::BAD_REQUEST,
                view::page("Entry", &chrome(&w, Some(&me), &c, None), &body),
            );
        }
        Some(a) => a,
        None => None,
    };
    let (d, who, t, client) = (w.dir.clone(), me.who.clone(), target.clone(), me.client);
    let r = run(move || {
        d.throttle(&client)?;
        let all = Filter::Present("objectclass".into());
        let e = d
            .search(
                &who,
                &t,
                Scope::Base,
                &all,
                &["*".into(), "+".into()],
                as_of,
            )?
            .into_iter()
            .next()
            .ok_or(DirError::NoSuchObject)?;
        let kids = d.search(&who, &t, Scope::One, &all, &["objectClass".into()], as_of)?;
        Ok((e, kids))
    })
    .await;
    let csrf = me.csrf(&w);
    let past = as_of_text
        .as_deref()
        .map(|a| (past_label(a), format!("/ui/entry?dn={}", q(&target))));
    let c = chrome(&w, Some(&me), &csrf, past);
    let (e, kids) = match r {
        Ok(v) => v,
        Err(e) => return html(status_of(&e), view::page("Entry", &c, &view::error(&e))),
    };
    let mut b = String::new();
    if let Some(d) = qy.done.as_deref().filter(|d| DONE.contains(d)) {
        b.push_str(&view::notice(d));
    }
    let _ = write!(
        b,
        r#"<nav class="crumbs" aria-label="Location">{}</nav>"#,
        crumbs(&e.dn, w.dir.suffixes())
    );
    let _ = write!(b, r#"<h1 class="dn">{}</h1>"#, esc(&e.dn));
    let lock = e
        .first(LOCKED_UNTIL)
        .is_some_and(|u| u > generalized_now().as_str());
    if lock {
        b.push_str(&view::error(&DirError::Unwilling(
            "This account is locked after too many failed logins.".into(),
        )));
    }
    let _ = write!(
        b,
        r#"<div class="split"><section class="main">{}</section><aside>"#,
        view::sheet(&e)
    );
    let ao = as_of_text.as_deref();
    let _ = write!(b, "<h2>Under this entry</h2>");
    if kids.is_empty() {
        b.push_str("<p>Nothing.</p>");
    } else {
        b.push_str(r#"<ul class="kids">"#);
        for k in &kids {
            let _ = write!(b, "<li>{}</li>", view::entry_link(&k.dn, ao));
        }
        b.push_str("</ul>");
    }
    let _ = write!(
        b,
        r#"<h2>Travel in time</h2><form method="get" action="/ui/entry">{}
<label for="t">As it was at</label><input id="t" name="as_of" value="{}" placeholder="42 or 2026-11-30 14:00">
<button class="quiet">Show</button></form>
<p><a href="/ui/history?dn={}">Every change to this entry</a></p>"#,
        view::hidden("dn", &e.dn),
        esc(ao.unwrap_or("")),
        q(&e.dn)
    );
    if ao.is_none() {
        let _ = write!(
            b,
            r#"<h2>Change</h2><p><a class="button" href="/ui/edit?dn={dq}">Edit attributes</a>
<a class="button quiet" href="/ui/new?parent={dq}">Add an entry under it</a></p>
<form method="post" action="/ui/password" class="stack">{h}{c}{cur}<label for="np">New password</label>
{np}{mc}<button class="quiet">Set password</button></form>"#,
            dq = q(&e.dn),
            h = view::hidden("dn", &e.dn),
            c = view::hidden("csrf", &csrf),
            cur = if is_own(&me, &e.dn) {
                r#"<label for="cp">Current password</label>
<input id="cp" name="current" type="password" autocomplete="current-password" required>"#
            } else {
                ""
            },
            np = new_password_input(&w),
            // Someone else's password, on a server that enforces it: off unless ticked (Kyle).
            mc = if !is_own(&me, &e.dn) && w.dir.must_change_enforced() {
                r#"<label><input type="checkbox" name="must_change" value="yes"> Ask for a new password at the next login</label>"#
            } else {
                ""
            },
        );
        if lock {
            let _ = write!(
                b,
                r#"<form method="post" action="/ui/unlock">{}{}<button>Unlock account</button></form>"#,
                view::hidden("dn", &e.dn),
                view::hidden("csrf", &csrf)
            );
        }
        let _ = write!(
            b,
            r#"<form method="post" action="/ui/delete" class="danger">{}{}
<label><input type="checkbox" name="sure" value="yes" required> I'm sure</label><button class="bad">Delete entry</button></form>"#,
            view::hidden("dn", &e.dn),
            view::hidden("csrf", &csrf)
        );
    }
    b.push_str("</aside></div>");
    html(StatusCode::OK, view::page(&view::rdn_value(&e.dn), &c, &b))
}

fn crumbs(dn_: &str, suffixes: &[String]) -> String {
    let norm = dn::normalize(dn_).unwrap_or_default();
    let mut parts = Vec::new();
    let mut cur = Some(norm.as_str());
    while let Some(d) = cur {
        parts.push(d.to_string());
        if suffixes.iter().any(|s| s == d) {
            break;
        }
        cur = dn::parent(d);
    }
    parts
        .iter()
        .rev()
        .map(|d| {
            format!(
                r#"<a href="/ui/entry?dn={}">{}</a>"#,
                q(d),
                esc(&view::rdn_value(d))
            )
        })
        .collect::<Vec<_>>()
        .join(" / ")
}

#[derive(Deserialize)]
struct SearchQ {
    filter: Option<String>,
    base: Option<String>,
}

async fn search(
    State(w): State<Arc<Web>>,
    h: HeaderMap,
    client: Option<axum::Extension<Client>>,
    Query(sq): Query<SearchQ>,
) -> Response {
    let Some(me) = me(&w, &h, client_of(client)) else {
        return to_login("/ui/search");
    };
    let raw = sq.filter.unwrap_or_default();
    let base = sq.base.unwrap_or_else(|| w.dir.suffix().to_string());
    // A bare word searches names, so people don't need LDAP filter syntax.
    let text = raw.trim();
    let filter_text = if text.starts_with('(') {
        text.to_string()
    } else {
        let v = text.replace(['(', ')', '*', '\\'], "");
        format!("(|(uid=*{v}*)(cn=*{v}*)(mail=*{v}*))")
    };
    let csrf = me.csrf(&w);
    let c = chrome(&w, Some(&me), &csrf, None);
    let filter = match talaan_core::domain::filter::parse(&filter_text) {
        Ok(f) => f,
        Err(e) => {
            let body = view::error(&DirError::Unwilling(format!(
                "That filter doesn't parse: {e}"
            )));
            return html(StatusCode::BAD_REQUEST, view::page("Search", &c, &body));
        }
    };
    let (d, who, client) = (w.dir.clone(), me.who.clone(), me.client);
    let r = run(move || {
        d.throttle(&client)?;
        d.search(&who, &base, Scope::Sub, &filter, &["cn".into()], None)
    })
    .await;
    let mut b = format!(r#"<h1>Results for {}</h1>"#, esc(text));
    match r {
        Ok(found) if found.is_empty() => b.push_str(
            "<p>No entries match. Try a shorter name, or a filter like (objectClass=person).</p>",
        ),
        Ok(found) => {
            b.push_str(r#"<ul class="kids">"#);
            // shortcut: no paging; fine for directories of a few thousand entries.
            for e in found.iter().take(500) {
                let _ = write!(b, "<li>{}</li>", view::entry_link(&e.dn, None));
            }
            b.push_str("</ul>");
        }
        Err(e) => b.push_str(&view::error(&e)),
    }
    html(StatusCode::OK, view::page("Search", &c, &b))
}

#[derive(Deserialize)]
struct DnQ {
    dn: String,
}

async fn history(
    State(w): State<Arc<Web>>,
    h: HeaderMap,
    client: Option<axum::Extension<Client>>,
    Query(dq): Query<DnQ>,
) -> Response {
    let Some(me) = me(&w, &h, client_of(client)) else {
        return to_login(&format!("/ui/history?dn={}", q(&dq.dn)));
    };
    let (d, who, t, client) = (w.dir.clone(), me.who.clone(), dq.dn.clone(), me.client);
    let r = run(move || {
        d.throttle(&client)?;
        d.history(&who, &t)
    })
    .await;
    let csrf = me.csrf(&w);
    let c = chrome(&w, Some(&me), &csrf, None);
    let mut b = format!(
        r#"<nav class="crumbs">{}</nav><h1>Changes to {}</h1>"#,
        crumbs(&dq.dn, w.dir.suffixes()),
        esc(&view::rdn_value(&dq.dn))
    );
    match r {
        Ok(evs) => b.push_str(&view::history(&dq.dn, &evs)),
        Err(e) => {
            return html(
                status_of(&e),
                view::page("History", &c, &(b + &view::error(&e))),
            );
        }
    }
    html(StatusCode::OK, view::page("History", &c, &b))
}

// ---------- changing ----------

fn editor(
    w: &Web,
    me: &Me,
    title: &str,
    action: &str,
    fields: &str,
    text: &str,
    msg: &str,
) -> String {
    let csrf = me.csrf(w);
    let body = format!(
        r#"<h1>{t}</h1>{msg}<form method="post" action="{action}" class="stack">{fields}{c}
<label for="x">Attributes, one per line as <code>name: value</code></label>
<textarea id="x" name="text" rows="18" spellcheck="false" required>{tx}</textarea>
<p class="hint">Repeat a name for more values. The server keeps its own attributes (timestamps, entryUUID, memberOf); set passwords on the entry page.</p>
<button>Save</button></form>"#,
        t = esc(title),
        c = view::hidden("csrf", &csrf),
        tx = esc(text),
    );
    view::page(title, &chrome(w, Some(me), &csrf, None), &body)
}

async fn edit_page(
    State(w): State<Arc<Web>>,
    h: HeaderMap,
    client: Option<axum::Extension<Client>>,
    Query(dq): Query<DnQ>,
) -> Response {
    let Some(me) = me(&w, &h, client_of(client)) else {
        return to_login(&format!("/ui/edit?dn={}", q(&dq.dn)));
    };
    match read_entry(&w, &me, &dq.dn).await {
        Ok(e) => html(
            StatusCode::OK,
            editor(
                &w,
                &me,
                &format!("Edit {}", view::rdn_value(&e.dn)),
                "/ui/edit",
                &view::hidden("dn", &e.dn),
                &text::to_text(&e),
                "",
            ),
        ),
        Err(e) => html(
            status_of(&e),
            editor(&w, &me, "Edit", "/ui/edit", "", "", &view::error(&e)),
        ),
    }
}

async fn read_entry(w: &Web, me: &Me, target: &str) -> Result<Entry, DirError> {
    let (d, who, t) = (w.dir.clone(), me.who.clone(), target.to_string());
    run(move || {
        d.search(
            &who,
            &t,
            Scope::Base,
            &Filter::Present("objectclass".into()),
            &["*".into()],
            None,
        )?
        .into_iter()
        .next()
        .ok_or(DirError::NoSuchObject)
    })
    .await
}

#[derive(Deserialize)]
struct EditForm {
    dn: String,
    text: String,
    csrf: String,
}

/// A logged-in user and a valid CSRF token, or the response to send instead.
fn guard(w: &Web, h: &HeaderMap, client: Client, csrf: &str) -> Result<Me, Response> {
    let me = me(w, h, client).ok_or_else(|| to_login("/ui/entry"))?;
    if !session::csrf_ok(&w.secret, &me.cookie, csrf) {
        return Err(StatusCode::FORBIDDEN.into_response());
    }
    Ok(me)
}

fn back_to(dn_: &str, note: &str) -> Response {
    Redirect::to(&format!("/ui/entry?dn={}&done={}", q(dn_), q(note))).into_response()
}

async fn edit(
    State(w): State<Arc<Web>>,
    h: HeaderMap,
    client: Option<axum::Extension<Client>>,
    Form(f): Form<EditForm>,
) -> Response {
    let me = match guard(&w, &h, client_of(client), &f.csrf) {
        Ok(m) => m,
        Err(r) => return r,
    };
    let title = format!("Edit {}", view::rdn_value(&f.dn));
    let fields = view::hidden("dn", &f.dn);
    let new = match text::parse(&f.text) {
        Ok(n) => n,
        Err(m) => {
            let msg = view::error(&DirError::Unwilling(m));
            return html(
                StatusCode::BAD_REQUEST,
                editor(&w, &me, &title, "/ui/edit", &fields, &f.text, &msg),
            );
        }
    };
    let old = match read_entry(&w, &me, &f.dn).await {
        Ok(e) => e,
        Err(e) => {
            return html(
                status_of(&e),
                editor(
                    &w,
                    &me,
                    &title,
                    "/ui/edit",
                    &fields,
                    &f.text,
                    &view::error(&e),
                ),
            );
        }
    };
    let mods = text::diff(&old, &new);
    if mods.is_empty() {
        return back_to(&f.dn, "No changes to save.");
    }
    let (d, who, t, client) = (w.dir.clone(), me.who.clone(), f.dn.clone(), me.client);
    match run(move || {
        d.throttle(&client)?;
        d.modify(&who, &t, &mods)
    })
    .await
    {
        Ok(_) => back_to(&f.dn, "Saved."),
        Err(e) => html(
            status_of(&e),
            editor(
                &w,
                &me,
                &title,
                "/ui/edit",
                &fields,
                &f.text,
                &view::error(&e),
            ),
        ),
    }
}

#[derive(Deserialize)]
struct ParentQ {
    parent: String,
}

fn new_fields(parent: &str, rdn: &str) -> String {
    format!(
        r#"{}<label for="r">Name (first part of the DN)</label><input id="r" name="rdn" value="{}" placeholder="uid=alice" required>
<p class="hint">It goes under {}</p>"#,
        view::hidden("parent", parent),
        esc(rdn),
        esc(parent)
    )
}

async fn new_page(
    State(w): State<Arc<Web>>,
    h: HeaderMap,
    client: Option<axum::Extension<Client>>,
    Query(pq): Query<ParentQ>,
) -> Response {
    let Some(me) = me(&w, &h, client_of(client)) else {
        return to_login(&format!("/ui/new?parent={}", q(&pq.parent)));
    };
    let starter = "objectClass: top\nobjectClass: inetOrgPerson\ncn: \nsn: \n";
    html(
        StatusCode::OK,
        editor(
            &w,
            &me,
            "Add an entry",
            "/ui/new",
            &new_fields(&pq.parent, ""),
            starter,
            "",
        ),
    )
}

#[derive(Deserialize)]
struct NewForm {
    parent: String,
    rdn: String,
    text: String,
    csrf: String,
}

async fn create(
    State(w): State<Arc<Web>>,
    h: HeaderMap,
    client: Option<axum::Extension<Client>>,
    Form(f): Form<NewForm>,
) -> Response {
    let me = match guard(&w, &h, client_of(client), &f.csrf) {
        Ok(m) => m,
        Err(r) => return r,
    };
    let fields = new_fields(&f.parent, &f.rdn);
    let fail = |status, msg: String| {
        html(
            status,
            editor(&w, &me, "Add an entry", "/ui/new", &fields, &f.text, &msg),
        )
    };
    let rdn = f.rdn.trim();
    let Some((attr, value)) = rdn
        .split_once('=')
        .filter(|(a, v)| !a.trim().is_empty() && !v.trim().is_empty())
    else {
        return fail(
            StatusCode::BAD_REQUEST,
            view::error(&DirError::Unwilling(
                "Write the name as attribute=value, like uid=alice.".into(),
            )),
        );
    };
    let attrs = match text::parse(&f.text) {
        Ok(a) => a,
        Err(m) => {
            return fail(
                StatusCode::BAD_REQUEST,
                view::error(&DirError::Unwilling(m)),
            );
        }
    };
    let new_dn = format!("{rdn},{}", f.parent);
    let mut e = Entry::new(new_dn.clone());
    for (name, values) in attrs.values() {
        let vs: Vec<&str> = values
            .iter()
            .map(String::as_str)
            .filter(|v| !v.trim().is_empty())
            .collect();
        if !vs.is_empty() {
            e = e.with(name, &vs);
        }
    }
    // The naming attribute must be on the entry itself.
    if !e.has_value(attr.trim(), value.trim()) {
        let mut vs: Vec<String> = e
            .get(attr.trim())
            .map(<[String]>::to_vec)
            .unwrap_or_default();
        vs.push(value.trim().to_string());
        e.set(attr.trim(), vs);
    }
    let (d, who, client) = (w.dir.clone(), me.who.clone(), me.client);
    match run(move || {
        d.throttle(&client)?;
        d.add(&who, e)
    })
    .await
    {
        Ok(_) => back_to(&new_dn, "Added."),
        Err(err) => fail(status_of(&err), view::error(&err)),
    }
}

#[derive(Deserialize)]
struct DnForm {
    dn: String,
    csrf: String,
    sure: Option<String>,
    new: Option<String>,
    /// Your current password, required to change your own.
    current: Option<String>,
    /// A reset that asks for a new password at the next login (the checkbox).
    must_change: Option<String>,
}

async fn one_change(
    w: Arc<Web>,
    h: HeaderMap,
    client: Client,
    f: DnForm,
    done: &'static str,
    back: impl FnOnce(&str) -> String,
    op: impl FnOnce(&Directory, &Me, &DnForm) -> Result<(), DirError> + Send + 'static,
) -> Response {
    let me = match guard(&w, &h, client, &f.csrf) {
        Ok(m) => m,
        Err(r) => return r,
    };
    let d = w.dir.clone();
    let target = f.dn.clone();
    let csrf = me.csrf(&w);
    let user = me.dn.clone();
    let r = tokio::task::spawn_blocking(move || {
        d.throttle(&me.client)?;
        op(&d, &me, &f)
    })
    .await
    .unwrap_or_else(|e| Err(DirError::Internal(e.to_string())));
    match r {
        Ok(()) => Redirect::to(&format!("{}&done={}", back(&target), q(done))).into_response(),
        Err(e) => {
            let c = Chrome {
                user: Some(&user),
                csrf: &csrf,
                suffix: w.dir.suffix(),
                past: None,
            };
            html(
                status_of(&e),
                view::page(
                    "Not changed",
                    &c,
                    &(view::error(&e) + &format!(r#"<p>{}</p>"#, view::entry_link(&target, None))),
                ),
            )
        }
    }
}

async fn delete(
    State(w): State<Arc<Web>>,
    h: HeaderMap,
    client: Option<axum::Extension<Client>>,
    Form(f): Form<DnForm>,
) -> Response {
    let parent = dn::normalize(&f.dn)
        .ok()
        .and_then(|n| dn::parent(&n).map(str::to_string))
        .unwrap_or_else(|| w.dir.suffix().to_string());
    one_change(
        w,
        h,
        client_of(client),
        f,
        "Deleted.",
        move |_| format!("/ui/entry?dn={}", q(&parent)),
        |d, me, f| {
            if f.sure.as_deref() != Some("yes") {
                return Err(DirError::Unwilling("Tick \"I'm sure\" to delete.".into()));
            }
            d.delete(&me.who, &f.dn).map(|_| ())
        },
    )
    .await
}

/// Whether `me` is a user (not the configured admin) looking at their own entry.
fn is_own(me: &Me, target: &str) -> bool {
    matches!(me.who, Principal::User(_)) && dn::normalize(target).is_ok_and(|n| n == me.dn)
}

/// Set a password. Your own needs your current one (a wrong one counts towards lockout, as a
/// failed login does); anyone else's is a reset, allowed by the access rules and kept in the
/// entry's history. Either way every older login of that user stops working; after changing
/// your own you stay logged in with a new cookie.
async fn password(
    State(w): State<Arc<Web>>,
    h: HeaderMap,
    client: Option<axum::Extension<Client>>,
    Form(f): Form<DnForm>,
) -> Response {
    let client = client_of(client);
    let own = me(&w, &h, client)
        .filter(|m| is_own(m, &f.dn))
        .map(|m| m.dn);
    let ww = w.clone();
    let mut r = one_change(
        w,
        h,
        client,
        f,
        "Password set.",
        |t| format!("/ui/entry?dn={}", q(t)),
        |d, me, f| {
            // The rules are core's password policy (every path), which names the one broken.
            let new = f
                .new
                .as_deref()
                .filter(|p| !p.is_empty())
                .ok_or_else(|| DirError::Unwilling("Enter a new password.".into()))?;
            let old = if is_own(me, &f.dn) {
                Some(
                    f.current
                        .as_deref()
                        .filter(|c| !c.is_empty())
                        .ok_or_else(|| {
                            DirError::Unwilling("Enter your current password.".into())
                        })?,
                )
            } else {
                None
            };
            match old {
                Some(_) => d
                    .password_modify(&me.client, &me.who, Some(&f.dn), old, Some(new))
                    .map(|_| ()),
                None => d
                    .reset_password(&me.who, &f.dn, Some(new), f.must_change.is_some())
                    .map(|_| ()),
            }
        },
    )
    .await;
    if r.status() == StatusCode::SEE_OTHER
        && let Some(dn) = own
        && let Some(v) = session_cookie(&ww, dn, false)
    {
        r.headers_mut().insert(header::SET_COOKIE, v);
    }
    r
}

async fn unlock(
    State(w): State<Arc<Web>>,
    h: HeaderMap,
    client: Option<axum::Extension<Client>>,
    Form(f): Form<DnForm>,
) -> Response {
    one_change(
        w,
        h,
        client_of(client),
        f,
        "Unlocked.",
        |t| format!("/ui/entry?dn={}", q(t)),
        |d, me, f| {
            d.modify(
                &me.who,
                &f.dn,
                &[Modification::Delete(LOCKED_UNTIL.into(), vec![])],
            )
            .map(|_| ())
        },
    )
    .await
}

#[cfg(test)]
mod api_tests;
#[cfg(test)]
mod tests;
