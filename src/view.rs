//! HTML, rendered on the server. No scripts, so the CSP can forbid them outright.

use std::fmt::Write;
use talaan_core::{DirError, DirectoryEvent, Entry};

pub fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            c => o.push(c),
        }
    }
    o
}

/// Percent-encode a query value.
pub fn q(s: &str) -> String {
    let mut o = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            o.push(b as char);
        } else {
            let _ = write!(o, "%{b:02X}");
        }
    }
    o
}

pub struct Chrome<'a> {
    pub user: Option<&'a str>,
    pub csrf: &'a str,
    pub suffix: &'a str,
    /// Set while looking at the past: the moment in words, and the same page now.
    pub past: Option<(String, String)>,
}

pub fn page(title: &str, c: &Chrome, body: &str) -> String {
    let mut h = String::new();
    let _ = write!(
        h,
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{t} · Talaan</title><link rel="stylesheet" href="/ui/style.css"></head>
<body class="{cls}"><header class="bar"><a class="mark" href="/ui/entry?dn={sq}">Talaan</a>"#,
        t = esc(title),
        cls = if c.past.is_some() { "past" } else { "" },
        sq = q(c.suffix),
    );
    if let Some(u) = c.user {
        let _ = write!(
            h,
            r#"<form class="find" action="/ui/search" method="get" role="search">
<label class="sr" for="f">Search</label><input id="f" name="filter" placeholder="(uid=alice) or a name">
<input type="hidden" name="base" value="{s}"></form>
<span class="who" title="{u}">{short}</span>
<form method="post" action="/ui/logout"><input type="hidden" name="csrf" value="{c}"><button class="quiet">Log out</button></form>"#,
            s = esc(c.suffix),
            u = esc(u),
            short = esc(&rdn_value(u)),
            c = esc(c.csrf)
        );
    }
    h.push_str("</header>");
    if let Some((when, now)) = &c.past {
        let _ = write!(
            h,
            r#"<p class="archive">You're looking at the directory as it was {}. Changes since then are hidden. <a href="{}">Back to now</a></p>"#,
            esc(when),
            esc(now)
        );
    }
    let _ = write!(h, "<main>{body}</main></body></html>");
    h
}

pub fn rdn_value(dn: &str) -> String {
    talaan_core::domain::dn::rdn(dn).map_or(dn.to_string(), |(_, v)| v)
}

pub fn error(e: &DirError) -> String {
    let msg = match e {
        DirError::NoSuchObject => "There's no entry at that DN.".to_string(),
        DirError::InsufficientAccess => "Your account isn't allowed to do that here.".to_string(),
        DirError::Referral(url) => {
            format!("This server only serves reads. Make changes on the cluster leader: {url}")
        }
        DirError::Unavailable(m) => {
            format!("The directory can't take changes right now ({m}). Try again in a few seconds.")
        }
        DirError::Throttled { retry_ms, .. } => format!(
            "Too many attempts from here. Try again in {} s.",
            retry_ms.div_ceil(1000)
        ),
        DirError::AlreadyExists => "An entry with that DN already exists.".to_string(),
        DirError::NotAllowedOnNonLeaf => "Delete the entries under it first.".to_string(),
        other => other.to_string(),
    };
    format!(r#"<p class="note bad" role="alert">{}</p>"#, esc(&msg))
}

pub fn notice(msg: &str) -> String {
    format!(r#"<p class="note good" role="status">{}</p>"#, esc(msg))
}

pub fn hidden(name: &str, value: &str) -> String {
    format!(
        r#"<input type="hidden" name="{name}" value="{}">"#,
        esc(value)
    )
}

pub fn entry_link(dn: &str, as_of: Option<&str>) -> String {
    let t = as_of
        .map(|s| format!("&as_of={}", q(s)))
        .unwrap_or_default();
    format!(
        r#"<a class="dn" href="/ui/entry?dn={}{t}">{}</a>"#,
        q(dn),
        esc(dn)
    )
}

/// The attribute sheet: the entry's own attributes, then what the server keeps.
pub fn sheet(e: &Entry) -> String {
    let rows = |own: bool| {
        let mut h = String::new();
        for a in e
            .attrs
            .values()
            .filter(|a| crate::text::editable(&a.name) == own)
        {
            let shown: Vec<String> = if a.name.eq_ignore_ascii_case("userPassword") {
                vec!["(set)".into()]
            } else {
                a.values.iter().map(|v| esc(v)).collect()
            };
            let _ = write!(
                h,
                r#"<tr><th scope="row">{}</th><td>{}</td></tr>"#,
                esc(&a.name),
                shown.join("<br>")
            );
        }
        h
    };
    let mut h = format!(
        r#"<table class="sheet"><tbody>{}</tbody></table>"#,
        rows(true)
    );
    let kept = rows(false);
    if !kept.is_empty() {
        let _ = write!(
            h,
            r#"<details class="kept"><summary>Kept by the server</summary><table class="sheet"><tbody>{kept}</tbody></table></details>"#
        );
    }
    h
}

/// Which attributes an event changed, compared with the entry before it.
fn changed(before: Option<&Entry>, after: Option<&Entry>) -> Vec<String> {
    let (Some(b), Some(a)) = (before, after) else {
        return vec![];
    };
    let mut names: Vec<String> = Vec::new();
    for x in a.attrs.values().chain(b.attrs.values()) {
        let k = x.name.to_ascii_lowercase();
        let noise = ["modifytimestamp", "modifiersname"].contains(&k.as_str());
        if noise || names.iter().any(|n| n.eq_ignore_ascii_case(&k)) {
            continue;
        }
        if a.get(&x.name) != b.get(&x.name) {
            names.push(x.name.clone());
        }
    }
    names
}

pub fn when(ms: u64) -> String {
    let s = rfc3339(ms);
    format!(
        r#"<time datetime="{s}">{}</time>"#,
        s.replace('T', " ").trim_end_matches('Z')
    )
}

/// RFC 3339 in UTC, seconds precision, without another dependency.
pub fn rfc3339(ms: u64) -> String {
    let secs = (ms / 1000) as i64;
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    let (y, m, d) = civil(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// Days since 1970-01-01 → (year, month, day). Howard Hinnant's civil_from_days.
fn civil(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

pub fn history(dn: &str, events: &[DirectoryEvent]) -> String {
    if events.is_empty() {
        return "<p>No recorded changes.</p>".into();
    }
    // Each line shows the directory's change number, the one time travel (`as_of`) uses, rather
    // than a per-entry count that would not match the amber page's "change #N".
    let mut h = String::from(r#"<ul class="log">"#);
    // The state before each event is the state after the one before it.
    let befores: Vec<Option<&Entry>> = std::iter::once(None)
        .chain(events.iter().map(|e| e.entry.as_ref()))
        .collect();
    for (i, ev) in events.iter().enumerate().rev() {
        let names = changed(befores[i], ev.entry.as_ref());
        let detail = if names.is_empty() {
            String::new()
        } else {
            format!(r#" <span class="attrs">{}</span>"#, esc(&names.join(", ")))
        };
        let what = match ev.kind.as_str() {
            "added" => "Created",
            "modified" => "Changed",
            "deleted" => "Deleted",
            _ => "Renamed",
        };
        let moved = ev
            .from
            .as_ref()
            .map(|f| format!(" from {}", esc(f)))
            .unwrap_or_default();
        let _ = write!(
            h,
            r#"<li><span class="seq">#{seq}</span> <span class="what">{what}{moved}</span>{detail} by <span class="dn">{actor}</span>, {at}
<a href="/ui/entry?dn={d}&as_of={seq}">See it then</a></li>"#,
            actor = esc(&ev.actor),
            at = when(ev.at_ms),
            d = q(if ev.entry.is_some() { &ev.dn } else { dn }),
            seq = ev.seq,
        );
    }
    h.push_str("</ul>");
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escaping_and_dates() {
        assert_eq!(
            esc(r#"<a href="x">&'"#),
            "&lt;a href=&quot;x&quot;&gt;&amp;&#39;"
        );
        assert_eq!(q("uid=a,dc=x y"), "uid%3Da%2Cdc%3Dx%20y");
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(1_798_761_600_000), "2027-01-01T00:00:00Z");
        assert_eq!(civil(19_782), (2024, 2, 29));
    }
}
