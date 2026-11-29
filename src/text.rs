//! An entry as editable text, one `attribute: value` per line (like LDIF, without the DN).

use std::collections::BTreeMap;
use talaan_core::{Entry, Modification};

/// Kept by the server: shown, never edited as text. Passwords have their own form.
pub const READ_ONLY: &[&str] = &[
    "entryuuid",
    "createtimestamp",
    "modifytimestamp",
    "creatorsname",
    "modifiersname",
    "memberof",
    "talaanlockeduntil",
    "userpassword",
];

pub fn editable(name: &str) -> bool {
    !READ_ONLY.contains(&name.to_ascii_lowercase().as_str())
}

pub fn to_text(e: &Entry) -> String {
    let mut out = String::new();
    for a in e.attrs.values().filter(|a| editable(&a.name)) {
        for v in &a.values {
            out.push_str(&format!("{}: {}\n", a.name, v));
        }
    }
    out
}

/// Attribute name (as first written) → values, in order. Blank lines and `#` comments skipped.
pub fn parse(text: &str) -> Result<BTreeMap<String, (String, Vec<String>)>, String> {
    let mut out: BTreeMap<String, (String, Vec<String>)> = BTreeMap::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.trim_end_matches('\r');
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| format!("line {}: write it as \"attribute: value\"", i + 1))?;
        let name = name.trim();
        if name.is_empty()
            || !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == ';')
        {
            return Err(format!(
                "line {}: \"{name}\" is not an attribute name",
                i + 1
            ));
        }
        if !editable(name) {
            return Err(format!(
                "line {}: {name} is kept by the server and can't be edited here",
                i + 1
            ));
        }
        let value = value.strip_prefix(' ').unwrap_or(value).to_string();
        out.entry(name.to_ascii_lowercase())
            .or_insert_with(|| (name.to_string(), vec![]))
            .1
            .push(value);
    }
    Ok(out)
}

/// The modifications that turn `old` into `new` (editable attributes only). Replace and
/// delete are idempotent, so submitting the same form twice changes nothing more.
pub fn diff(old: &Entry, new: &BTreeMap<String, (String, Vec<String>)>) -> Vec<Modification> {
    let mut mods = Vec::new();
    for a in old.attrs.values().filter(|a| editable(&a.name)) {
        if !new.contains_key(&a.name.to_ascii_lowercase()) {
            mods.push(Modification::Delete(a.name.clone(), vec![]));
        }
    }
    for (key, (name, values)) in new {
        let same = old
            .attrs
            .values()
            .find(|a| a.name.eq_ignore_ascii_case(key))
            .is_some_and(|a| a.values == *values);
        if !same {
            mods.push(Modification::Replace(name.clone(), values.clone()));
        }
    }
    mods
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_round_trip_and_diff() {
        let e = Entry::new("uid=a,dc=x")
            .with("objectClass", &["top", "person"])
            .with("cn", &["A"])
            .with("sn", &["Old"])
            .with("description", &["gone soon"])
            .with("entryUUID", &["123"]);
        let t = to_text(&e);
        assert!(!t.contains("entryUUID"));
        let parsed = parse(&t).unwrap();
        assert!(diff(&e, &parsed).is_empty(), "unchanged text, no changes");

        let edited =
            parse("objectClass: top\nobjectClass: person\ncn: A\nsn: New\n# note\n\nmail: a@x\n")
                .unwrap();
        let mods = diff(&e, &edited);
        assert!(mods.contains(&Modification::Delete("description".into(), vec![])));
        assert!(mods.contains(&Modification::Replace("sn".into(), vec!["New".into()])));
        assert!(mods.contains(&Modification::Replace("mail".into(), vec!["a@x".into()])));
        assert_eq!(mods.len(), 3);

        assert!(parse("no colon").is_err());
        assert!(
            parse("userPassword: x").is_err(),
            "passwords have their own form"
        );
        assert!(parse("bad name: x").is_err());
        assert_eq!(
            parse("cn:  two spaces").unwrap()["cn"].1,
            vec![" two spaces"]
        );
    }
}
