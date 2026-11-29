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
        let body = format!("{}|{}|{}", self.expires_ms, self.admin as u8, self.dn);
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
        let mut parts = body.splitn(3, '|');
        let expires_ms: u64 = parts.next()?.parse().ok()?;
        let admin = parts.next()? == "1";
        let dn = parts.next()?.to_string();
        (now_ms < expires_ms).then_some(Session {
            dn,
            admin,
            expires_ms,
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
    }
}
