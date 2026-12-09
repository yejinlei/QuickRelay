//! Multi-instance isolated Nonce generation, verification, and replay protection.
//!
//! Each QuickRelay instance carries its own `instance_id` and `salt`, so nonces
//! issued by instance A are cryptographically rejected (`438 Stale Nonce`) by
//! instance B (architecture.md §7.4).

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use crate::error::AuthError;
use crate::key::{constant_time_eq, hmac_sha256};

/// Default nonce lifetime in seconds (10 minutes).
pub const DEFAULT_NONCE_TTL_SECS: u64 = 600;

/// Maximum entries tracked in the single-use replay table before evicting expired entries.
const REPLAY_TABLE_CAP: usize = 65_536;

/// Issues and validates HMAC-authenticated nonces bound to `(instance_id, salt)`.
pub struct NonceManager {
    instance_id: String,
    instance_tag: [u8; 4],
    mac_key: [u8; 32],
    ttl_secs: u64,
    counter: AtomicU64,
    /// Tracks consumed nonces (nonce -> expiry_secs) for strict anti-replay checks.
    consumed: Mutex<HashMap<String, u64>>,
}

impl NonceManager {
    /// Create a new nonce manager bound to `instance_id` and `salt`.
    pub fn new(instance_id: impl Into<String>, salt: &[u8], ttl_secs: u64) -> Self {
        let instance_id = instance_id.into();
        let mac_key = hmac_sha256(salt, format!("quickrelay-nonce:{}", instance_id).as_bytes());
        let id_hash = hmac_sha256(&mac_key, instance_id.as_bytes());
        let mut instance_tag = [0u8; 4];
        instance_tag.copy_from_slice(&id_hash[..4]);
        Self {
            instance_id,
            instance_tag,
            mac_key,
            ttl_secs: ttl_secs.max(1),
            counter: AtomicU64::new(1),
            consumed: Mutex::new(HashMap::new()),
        }
    }

    /// Instance identifier bound to this manager.
    pub fn instance_id(&self) -> &str {
        &self.instance_id
    }

    /// Issue a fresh nonce valid from `now_secs` for `ttl_secs`.
    ///
    /// Wire format (ASCII, 59 bytes, well under RFC 8489's 128-char limit):
    /// `<ts_16hex>.<inst_8hex>.<seq_16hex>.<mac_16hex>`
    pub fn issue(&self, now_secs: u64) -> String {
        let seq = self.counter.fetch_add(1, Ordering::Relaxed);
        let payload = format!(
            "{:016x}.{:02x}{:02x}{:02x}{:02x}.{:016x}",
            now_secs,
            self.instance_tag[0],
            self.instance_tag[1],
            self.instance_tag[2],
            self.instance_tag[3],
            seq
        );
        let mac = hmac_sha256(&self.mac_key, payload.as_bytes());
        format!(
            "{}.{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            payload, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], mac[6], mac[7]
        )
    }

    /// Verify that `nonce` was issued by this instance, has a valid MAC, and has not expired.
    pub fn verify(&self, nonce: &str, now_secs: u64) -> Result<(), AuthError> {
        let (ts, payload, tag_hex) = parse_nonce_parts(nonce)?;

        // Check expiry and future skew (allow up to 5s clock skew).
        if now_secs > ts.saturating_add(self.ttl_secs) {
            return Err(AuthError::StaleNonce("nonce expired"));
        }
        if ts > now_secs.saturating_add(5) {
            return Err(AuthError::StaleNonce("nonce timestamp in future"));
        }

        let expected_mac = hmac_sha256(&self.mac_key, payload.as_bytes());
        let expected_hex = format!(
            "{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            expected_mac[0],
            expected_mac[1],
            expected_mac[2],
            expected_mac[3],
            expected_mac[4],
            expected_mac[5],
            expected_mac[6],
            expected_mac[7]
        );
        if !constant_time_eq(tag_hex.as_bytes(), expected_hex.as_bytes()) {
            return Err(AuthError::StaleNonce("nonce signature mismatch"));
        }
        Ok(())
    }

    /// Verify `nonce` and mark it as consumed so any replay is rejected with `438 Stale Nonce`.
    pub fn verify_and_consume(&self, nonce: &str, now_secs: u64) -> Result<(), AuthError> {
        self.verify(nonce, now_secs)?;
        let mut table = self.consumed.lock().unwrap();
        if table.len() >= REPLAY_TABLE_CAP {
            table.retain(|_, exp| *exp >= now_secs);
        }
        if table.contains_key(nonce) {
            return Err(AuthError::StaleNonce("nonce replayed"));
        }
        table.insert(nonce.to_owned(), now_secs.saturating_add(self.ttl_secs));
        Ok(())
    }
}

fn parse_nonce_parts(nonce: &str) -> Result<(u64, &str, &str), AuthError> {
    let last_dot = nonce
        .rfind('.')
        .ok_or(AuthError::StaleNonce("malformed nonce"))?;
    let payload = &nonce[..last_dot];
    let tag_hex = &nonce[last_dot + 1..];
    if tag_hex.len() != 16 {
        return Err(AuthError::StaleNonce("malformed nonce tag"));
    }
    let first_dot = payload
        .find('.')
        .ok_or(AuthError::StaleNonce("malformed nonce header"))?;
    let ts = u64::from_str_radix(&payload[..first_dot], 16)
        .map_err(|_| AuthError::StaleNonce("malformed nonce timestamp"))?;
    Ok((ts, payload, tag_hex))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issue_and_verify_valid_nonce() {
        let mgr = NonceManager::new("relay-1", b"salt-a", 300);
        let n = mgr.issue(1_000);
        assert!(n.len() <= 128);
        assert_eq!(mgr.verify(&n, 1_000), Ok(()));
        assert_eq!(mgr.verify(&n, 1_300), Ok(()));
        assert_eq!(
            mgr.verify(&n, 1_301),
            Err(AuthError::StaleNonce("nonce expired"))
        );
    }

    #[test]
    fn cross_instance_nonce_rejected() {
        let mgr_a = NonceManager::new("relay-a", b"shared-salt", 300);
        let mgr_b = NonceManager::new("relay-b", b"shared-salt", 300);
        let nonce_a = mgr_a.issue(2_000);
        assert_eq!(mgr_a.verify(&nonce_a, 2_010), Ok(()));
        assert!(matches!(
            mgr_b.verify(&nonce_a, 2_010),
            Err(AuthError::StaleNonce(_))
        ));
    }

    #[test]
    fn replay_rejected_on_consume() {
        let mgr = NonceManager::new("relay-1", b"salt-a", 300);
        let n = mgr.issue(5_000);
        assert_eq!(mgr.verify_and_consume(&n, 5_001), Ok(()));
        assert_eq!(
            mgr.verify_and_consume(&n, 5_002),
            Err(AuthError::StaleNonce("nonce replayed"))
        );
    }
}
