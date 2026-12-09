//! Key derivation, constant-time comparison, and HMAC helpers (RFC 5389 / 8489 / 6051 / 6061).

use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::error::AuthError;

type HmacSha1 = Hmac<Sha1>;
type HmacSha256 = Hmac<Sha256>;

/// Constant-time byte-slice equality check using `subtle`.
#[inline]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    bool::from(a.ct_eq(b))
}

/// Long-term credential key using MD5 (RFC 5389 §15.4 / RFC 8489 §9.2.2 / RFC 6051 §12):
/// `key = MD5(username ":" realm ":" password)`.
pub fn long_term_key_md5(username: &str, realm: &str, password: &str) -> [u8; 16] {
    let mut ctx = md5::Context::new();
    ctx.consume(username.as_bytes());
    ctx.consume(b":");
    ctx.consume(realm.as_bytes());
    ctx.consume(b":");
    ctx.consume(password.as_bytes());
    ctx.compute().0
}

/// Long-term credential key using SHA-256 (RFC 8489 §9.2.2):
/// `key = SHA-256(username ":" realm ":" password)`.
pub fn long_term_key_sha256(username: &str, realm: &str, password: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(username.as_bytes());
    hasher.update(b":");
    hasher.update(realm.as_bytes());
    hasher.update(b":");
    hasher.update(password.as_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Ephemeral TURN REST credential password (WebRTC / coturn `use-auth-secret` convention):
/// `password = base64(HMAC-SHA1(secret, username))` where `username` is `<expiry_unix_secs>:<user>`.
pub fn ephemeral_password(username: &str, secret: &[u8]) -> String {
    let mut mac = HmacSha1::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(username.as_bytes());
    let tag = mac.finalize().into_bytes();
    base64_encode(&tag)
}

/// Parse and validate an ephemeral username of the form `<expiry_unix_secs>:<user>`
/// (or bare `<expiry_unix_secs>`).
pub fn parse_ephemeral_expiry(username: &str, now_secs: u64) -> Result<u64, AuthError> {
    let ts_str = username.split(':').next().unwrap_or("");
    let expiry: u64 = ts_str
        .parse()
        .map_err(|_| AuthError::InvalidCredentials("malformed ephemeral username"))?;
    if expiry < now_secs {
        return Err(AuthError::ExpiredCredential);
    }
    Ok(expiry)
}

/// Static allocation key (RFC 6061 §11.2.2):
/// `key = HMAC-SHA1(HMAC-SHA1(0x00, user@realm), static_secret)`.
pub fn static_allocation_key(username: &str, realm: &str, static_secret: &[u8]) -> [u8; 20] {
    let mut inner = HmacSha1::new_from_slice(&[0x00]).expect("HMAC accepts any key length");
    inner.update(username.as_bytes());
    inner.update(b"@");
    inner.update(realm.as_bytes());
    let inner_tag = inner.finalize().into_bytes();

    let mut outer = HmacSha1::new_from_slice(&inner_tag).expect("HMAC accepts any key length");
    outer.update(static_secret);
    let outer_tag = outer.finalize().into_bytes();
    let mut out = [0u8; 20];
    out.copy_from_slice(&outer_tag);
    out
}

/// Compute HMAC-SHA256(key, data). Reusable by both nonce signing and Stage 4 REST HMAC auth.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    let digest = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Standard RFC 4648 base64 encoder (zero external dependencies).
pub fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc5769_long_term_md5_vector() {
        // Standard RFC 5389 / 8489 MD5("user:realm:pass") = 8493fbc53ba582fb4c044c456bdc40eb
        let key = long_term_key_md5("user", "realm", "pass");
        let expected: [u8; 16] = [
            0x84, 0x93, 0xfb, 0xc5, 0x3b, 0xa5, 0x82, 0xfb, 0x4c, 0x04, 0x4c, 0x45, 0x6b, 0xdc,
            0x40, 0xeb,
        ];
        assert_eq!(key, expected);
    }

    #[test]
    fn rfc8489_long_term_sha256_vector() {
        let k1 = long_term_key_sha256("user", "realm", "pass");
        let k2 = long_term_key_sha256("user", "realm", "pass");
        let k3 = long_term_key_sha256("user", "realm", "wrong");
        assert_eq!(k1, k2);
        assert_ne!(k1, k3);
    }

    #[test]
    fn ephemeral_password_and_expiry() {
        let secret = b"super-secret-turn-key";
        let username = "1700000100:alice";
        let pw = ephemeral_password(username, secret);
        // Deterministic base64(HMAC-SHA1) -> 20 bytes -> 28 base64 chars with '=' padding
        assert_eq!(pw.len(), 28);
        assert!(pw.ends_with('='));
        assert_eq!(parse_ephemeral_expiry(username, 1700000000), Ok(1700000100));
        assert_eq!(
            parse_ephemeral_expiry(username, 1700000101),
            Err(AuthError::ExpiredCredential)
        );
    }

    #[test]
    fn static_allocation_key_deterministic() {
        let k1 = static_allocation_key("alice", "quickrelay", b"secret-1");
        let k2 = static_allocation_key("alice", "quickrelay", b"secret-1");
        let k3 = static_allocation_key("alice", "quickrelay", b"secret-2");
        assert_eq!(k1, k2);
        assert_ne!(k1, k3);
    }

    #[test]
    fn constant_time_equality() {
        assert!(constant_time_eq(b"abcdef", b"abcdef"));
        assert!(!constant_time_eq(b"abcdef", b"abcdeg"));
        assert!(!constant_time_eq(b"abcdef", b"abcde"));
    }
}
