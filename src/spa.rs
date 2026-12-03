//! The static files of talaan-web-tailwind under /ui, the way its docs/API-NEEDS.md asks: files
//! through tower-http's ServeDir (no hand-made path joins), an SPA fallback to index.html for
//! pages, a fresh CSP style nonce in every index.html, and the exact /ui headers. /ui/api is not
//! here: it's the API router (`UiMode::ApiOnly`), whose own fallback answers unknown API paths.

use axum::Router;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri, header};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::get;
use base64::Engine;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tower::ServiceExt;
use tower_http::services::ServeDir;

const NONCE_MARK: &str = "__CSP_NONCE__";

struct Spa {
    index: String,
    files: ServeDir,
}

/// Serves `assets_dir` (talaan-web-tailwind's built `dist/`) under /ui. Merge it with the API
/// router (`WebConfig { ui: UiMode::ApiOnly, .. }`). Fails when `assets_dir` has no index.html.
pub fn spa_router(assets_dir: impl Into<PathBuf>) -> std::io::Result<Router> {
    let dir = assets_dir.into();
    only_files_and_dirs(&dir)?;
    let index = std::fs::read_to_string(dir.join("index.html"))?;
    let spa = Arc::new(Spa {
        index,
        files: ServeDir::new(dir).append_index_html_on_directories(false),
    });
    Ok(Router::new()
        .route("/ui", get(|| async { Redirect::permanent("/ui/") }))
        .route("/ui/", get(serve_index))
        .route("/ui/index.html", get(serve_index))
        .route("/ui/{*path}", get(file_or_page))
        .with_state(spa))
}

/// Refuses a symlink (or socket, device, ...) anywhere under `dir`: ServeDir follows symlinks, so
/// one could serve a file from outside `assets_dir`. Copy the build with `cp -RL` to resolve them.
fn only_files_and_dirs(dir: &Path) -> std::io::Result<()> {
    for e in std::fs::read_dir(dir)? {
        let p = e?.path();
        let t = std::fs::symlink_metadata(&p)?.file_type();
        if t.is_dir() {
            only_files_and_dirs(&p)?;
        } else if !t.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "{}: not a regular file or directory (a symlink?); the UI's files must be plain copies (cp -RL)",
                    p.display()
                ),
            ));
        }
    }
    Ok(())
}

fn csp(nonce: Option<&str>) -> String {
    let style = match nonce {
        Some(n) => format!("'self' 'nonce-{n}'"),
        None => "'self'".into(),
    };
    format!(
        "default-src 'none'; script-src 'self'; style-src {style}; img-src 'self'; font-src 'self'; \
         connect-src 'self'; manifest-src 'self'; form-action 'self'; frame-ancestors 'none'; \
         base-uri 'none'; object-src 'none'"
    )
}

fn headers(h: &mut HeaderMap, csp: &str, cache: &'static str) {
    for (k, v) in [
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "same-origin"),
        ("cross-origin-opener-policy", "same-origin"),
        ("cross-origin-resource-policy", "same-origin"),
        (
            "permissions-policy",
            "camera=(), microphone=(), geolocation=()",
        ),
        ("cache-control", cache),
    ] {
        h.insert(k, HeaderValue::from_static(v));
    }
    if let Ok(v) = HeaderValue::from_str(csp) {
        h.insert(header::CONTENT_SECURITY_POLICY, v);
    }
}

/// index.html with a fresh 128-bit-plus nonce (two v4 UUIDs: 244 random bits), never cached.
async fn serve_index(State(s): State<Arc<Spa>>) -> Response {
    let mut raw = uuid::Uuid::new_v4().as_bytes().to_vec();
    raw.extend_from_slice(uuid::Uuid::new_v4().as_bytes());
    let nonce = base64::engine::general_purpose::STANDARD.encode(raw);
    let mut r = (
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        s.index.replace(NONCE_MARK, &nonce),
    )
        .into_response();
    headers(r.headers_mut(), &csp(Some(&nonce)), "no-store");
    r
}

async fn file_or_page(State(s): State<Arc<Spa>>, req: Request) -> Response {
    let path = req
        .uri()
        .path()
        .strip_prefix("/ui")
        .unwrap_or("/")
        .to_string();
    // A page (the browser asks for HTML) that isn't a file: the app routes it.
    let wants_html = req
        .headers()
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|a| a.contains("text/html"));
    let Ok(uri) = path.parse::<Uri>() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let (mut parts, _) = req.into_parts();
    parts.uri = uri;
    let file_req = Request::from_parts(parts, Body::empty());
    let Ok(r) = s.files.clone().oneshot(file_req).await;
    if r.status() == StatusCode::NOT_FOUND && wants_html {
        return serve_index(State(s)).await;
    }
    let mut r = r.map(Body::new).into_response();
    // Hashed names under assets/ never change; anything else may.
    let cache = if path.starts_with("/assets/") && r.status().is_success() {
        "public, max-age=31536000, immutable"
    } else {
        "no-store"
    };
    headers(r.headers_mut(), &csp(None), cache);
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;

    /// A root holding `dist/` (the assets_dir) and, beside it, a file that must stay out of reach.
    fn dist() -> tempfile::TempDir {
        let root = tempfile::tempdir().unwrap();
        let d = root.path().join("dist");
        std::fs::create_dir(&d).unwrap();
        std::fs::write(root.path().join("talaan-spa-outside.txt"), "secret").unwrap();
        std::fs::write(
            d.join("index.html"),
            r#"<meta name="csp-nonce" content="__CSP_NONCE__"><div id=root></div>"#,
        )
        .unwrap();
        std::fs::create_dir(d.join("assets")).unwrap();
        std::fs::write(d.join("assets/app-1a2b.js"), "console.log(1)").unwrap();
        std::fs::write(d.join("favicon.svg"), "<svg/>").unwrap();
        root
    }

    async fn get(app: &Router, uri: &str, accept: &str) -> (StatusCode, HeaderMap, String) {
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .header(header::ACCEPT, accept)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let (s, h) = (r.status(), r.headers().clone());
        let b = to_bytes(r.into_body(), 1 << 20).await.unwrap();
        (s, h, String::from_utf8_lossy(&b).into_owned())
    }

    #[tokio::test]
    async fn files_pages_nonce_headers_and_no_escape() {
        let d = dist();
        let app = spa_router(d.path().join("dist")).unwrap();
        let html = "text/html,application/xhtml+xml";

        // index.html: a fresh nonce in the page and the CSP, never cached.
        let (s, h, body) = get(&app, "/ui/", html).await;
        assert_eq!(s, StatusCode::OK);
        assert!(!body.contains(NONCE_MARK));
        let csp = h[header::CONTENT_SECURITY_POLICY]
            .to_str()
            .unwrap()
            .to_string();
        let nonce = csp
            .split("'nonce-")
            .nth(1)
            .unwrap()
            .split('\'')
            .next()
            .unwrap();
        assert!(body.contains(nonce) && nonce.len() >= 22, "{nonce}");
        assert_eq!(h[header::CACHE_CONTROL], "no-store");
        for k in [
            "x-content-type-options",
            "referrer-policy",
            "cross-origin-opener-policy",
            "cross-origin-resource-policy",
            "permissions-policy",
        ] {
            assert!(h.contains_key(k), "{k}");
        }
        let (_, h2, _) = get(&app, "/ui/", html).await;
        assert_ne!(
            h2[header::CONTENT_SECURITY_POLICY],
            h[header::CONTENT_SECURITY_POLICY]
        );

        // A deep link is the app's page; a missing file that isn't a page is a 404.
        let (s, h, body) = get(&app, "/ui/people/alice", html).await;
        assert_eq!(s, StatusCode::OK);
        assert!(body.contains("id=root") && h[header::CACHE_CONTROL] == "no-store");
        assert_eq!(
            get(&app, "/ui/missing.js", "*/*").await.0,
            StatusCode::NOT_FOUND
        );

        // Hashed assets are immutable; other files are not; no nonce outside index.html.
        let (s, h, body) = get(&app, "/ui/assets/app-1a2b.js", "*/*").await;
        assert_eq!((s, body.as_str()), (StatusCode::OK, "console.log(1)"));
        assert_eq!(
            h[header::CACHE_CONTROL],
            "public, max-age=31536000, immutable"
        );
        assert!(
            !h[header::CONTENT_SECURITY_POLICY]
                .to_str()
                .unwrap()
                .contains("nonce")
        );
        let (s, h, _) = get(&app, "/ui/favicon.svg", "*/*").await;
        assert_eq!(
            (s, &h[header::CACHE_CONTROL]),
            (StatusCode::OK, &HeaderValue::from_static("no-store"))
        );

        // Nothing outside assets_dir, however the path is spelled.
        for p in [
            "/ui/../talaan-spa-outside.txt",
            "/ui/%2e%2e/talaan-spa-outside.txt",
            "/ui/..%2ftalaan-spa-outside.txt",
        ] {
            let (s, _, body) = get(&app, p, "*/*").await;
            assert!(!body.contains("secret"), "{p}: {s}");
        }
        assert_eq!(
            get(&app, "/ui", html).await.0,
            StatusCode::PERMANENT_REDIRECT
        );
    }

    #[tokio::test]
    async fn api_paths_stay_the_apis() {
        let d = dist();
        let tmp = tempfile::tempdir().unwrap();
        let store = talaan_store_redb::RedbStore::open(&tmp.path().join("t.redb")).unwrap();
        let dir = Arc::new(
            talaan_core::Directory::new(Arc::new(store), vec![], "dc=x", "cn=admin,dc=x", "pw")
                .unwrap(),
        );
        let app = crate::router(
            dir,
            crate::WebConfig {
                ui: crate::UiMode::ApiOnly,
                ..Default::default()
            },
        )
        .merge(spa_router(d.path().join("dist")).unwrap());
        // An unknown API path is the API's 404 problem, never index.html, even asking for HTML.
        let (s, h, body) = get(&app, "/ui/api/nope", "text/html").await;
        assert_eq!(s, StatusCode::NOT_FOUND);
        assert!(!body.contains("id=root"));
        assert!(
            h[header::CONTENT_TYPE]
                .to_str()
                .unwrap()
                .contains("problem+json")
        );
        assert_eq!(
            get(&app, "/ui/api/me", "*/*").await.0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(get(&app, "/ui/", "text/html").await.0, StatusCode::OK);
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlinks_anywhere_under_assets_dir() {
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret"), "s").unwrap();
        for at in ["leak", "assets/leak"] {
            let d = dist();
            let link = d.path().join("dist").join(at);
            std::fs::create_dir_all(link.parent().unwrap()).unwrap();
            std::os::unix::fs::symlink(outside.path().join("secret"), &link).unwrap();
            let Err(e) = spa_router(d.path().join("dist")) else {
                panic!("{at}: a symlink was accepted")
            };
            assert!(e.to_string().contains("not a regular file"), "{e}");
        }
    }

    #[test]
    fn needs_an_index() {
        let d = tempfile::tempdir().unwrap();
        assert!(spa_router(d.path().join("dist")).is_err());
    }
}
