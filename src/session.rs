//! Signed login cookies and CSRF tokens. Stateless, so any member with the same secret
//! accepts them.

use base64::Engine;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::URL_SAFE_NO_PAD;

#[derive(Debug, Clone, PartialEq)]
pub struct Session {
    /// Normalised DN of who logged in.
    pub dn: String,
    /// The configured admin (not an entry, bypasses access rules).
    pub admin: bool,
    /// Unix ms after which the cookie is refused.
    pub expires_ms: u64,
    /// [`pw_stamp`] of the user's stored password at login: a change from anywhere (web,
    /// LDAP, SCIM, an admin reset) makes every older cookie of that user stop working.
    pub pw: String,
}

/// A short keyed fingerprint of a stored password (already a hash). Keyed with the session
/// secret, so the cookie reveals nothing about it.
pub fn pw_stamp(secret: &[u8], stored: &[String]) -> String {
    B64.encode(&mac(secret, format!("pw:{}", stored.join("\n")).as_bytes())[..12])
}

fn mac(secret: &[u8], data: &[u8]) -> Vec<u8> {
    let mut m = Hmac::<Sha256>::new_from_slice(secret).expect("HMAC takes any key length");
    m.update(data);
    m.finalize().into_bytes().to_vec()
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

impl Session {
    pub fn encode(&self, secret: &[u8]) -> String {
        let body = format!(
            "{}|{}|{}|{}",
            self.expires_ms, self.admin as u8, self.pw, self.dn
        );
        format!(
            "{}.{}",
            B64.encode(body.as_bytes()),
            B64.encode(mac(secret, body.as_bytes()))
        )
    }

    pub fn decode(secret: &[u8], cookie: &str, now_ms: u64) -> Option<Session> {
        let (body, sig) = cookie.split_once('.')?;
        let body = B64.decode(body).ok()?;
        if !ct_eq(&B64.decode(sig).ok()?, &mac(secret, &body)) {
            return None;
        }
        let body = String::from_utf8(body).ok()?;
        // The DN goes last: it is the only part that may contain '|'.
        let mut parts = body.splitn(4, '|');
        let expires_ms: u64 = parts.next()?.parse().ok()?;
        let admin = parts.next()? == "1";
        let pw = parts.next()?.to_string();
        let dn = parts.next()?.to_string();
        (now_ms < expires_ms).then_some(Session {
            dn,
            admin,
            expires_ms,
            pw,
        })
    }
}

/// The token every form carries: tied to this login, useless to another site.
pub fn csrf(secret: &[u8], cookie: &str) -> String {
    B64.encode(mac(secret, format!("csrf:{cookie}").as_bytes()))
}

pub fn csrf_ok(secret: &[u8], cookie: &str, given: &str) -> bool {
    ct_eq(csrf(secret, cookie).as_bytes(), given.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_tamper_expiry_csrf() {
        let k = b"k1";
        let s = Session {
            dn: "uid=a,ou=people,dc=x".into(),
            admin: false,
            expires_ms: 1_000,
            pw: pw_stamp(k, &["{ARGON2}x".into()]),
        };
        let c = s.encode(k);
        assert_eq!(Session::decode(k, &c, 999), Some(s.clone()));
        assert_eq!(Session::decode(k, &c, 1_000), None, "expired");
        assert_eq!(Session::decode(b"k2", &c, 0), None, "other secret");
        let forged = Session { admin: true, ..s }.encode(b"guess");
        let (body, _) = forged.split_once('.').unwrap();
        let (_, sig) = c.split_once('.').unwrap();
        assert_eq!(
            Session::decode(k, &format!("{body}.{sig}"), 0),
            None,
            "swapped body"
        );
        let t = csrf(k, &c);
        assert!(csrf_ok(k, &c, &t));
        assert!(!csrf_ok(k, "other-cookie", &t));
        assert_ne!(
            pw_stamp(k, &["{ARGON2}x".into()]),
            pw_stamp(k, &["{ARGON2}y".into()]),
            "a new password, a new stamp"
        );
        assert_ne!(
            pw_stamp(k, &["{ARGON2}x".into()]),
            pw_stamp(b"k2", &["{ARGON2}x".into()]),
            "keyed"
        );
    }
}
