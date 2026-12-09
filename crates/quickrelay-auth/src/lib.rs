//! # quickrelay-auth
//!
//! STUN/TURN authentication, key derivation, and multi-instance isolated nonce
//! management for QuickRelay (RFC 5389 / 8489 / 6051 / 6061).

pub mod error;
pub mod key;
pub mod nonce;
pub mod provider;

pub use error::AuthError;
pub use key::{
    base64_encode, constant_time_eq, ephemeral_password, hmac_sha256, long_term_key_md5,
    long_term_key_sha256, parse_ephemeral_expiry, static_allocation_key,
};
pub use nonce::{NonceManager, DEFAULT_NONCE_TTL_SECS};
pub use provider::{AuthConfig, AuthContext, CredentialKind, CredentialProvider, StaticCredentialStore};
