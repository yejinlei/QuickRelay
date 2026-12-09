//! Authentication error types mapped to RFC 8489 / RFC 8656 STUN/TURN error codes.

use std::fmt;

/// STUN/TURN authentication failure reasons.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthError {
    /// Request lacked USERNAME, REALM, NONCE, or MESSAGE-INTEGRITY (401 Unauthorized).
    MissingCredentials(&'static str),
    /// Unknown user, wrong key, or MESSAGE-INTEGRITY mismatch (401 Unauthorized).
    InvalidCredentials(&'static str),
    /// Ephemeral credential timestamp has expired (401 Unauthorized).
    ExpiredCredential,
    /// REALM did not match the server's configured realm (401 Unauthorized).
    RealmMismatch,
    /// NONCE is expired, malformed, forged, replayed, or from another instance (438 Stale Nonce).
    StaleNonce(&'static str),
}

impl AuthError {
    /// The RFC 8489 / 8656 numeric error code for this failure.
    pub const fn stun_error_code(&self) -> u16 {
        match self {
            AuthError::MissingCredentials(_)
            | AuthError::InvalidCredentials(_)
            | AuthError::ExpiredCredential
            | AuthError::RealmMismatch => 401,
            AuthError::StaleNonce(_) => 438,
        }
    }

    /// Standard reason phrase for the STUN ERROR-CODE attribute.
    pub const fn reason_phrase(&self) -> &'static str {
        match self {
            AuthError::MissingCredentials(_)
            | AuthError::InvalidCredentials(_)
            | AuthError::ExpiredCredential
            | AuthError::RealmMismatch => "Unauthorized",
            AuthError::StaleNonce(_) => "Stale Nonce",
        }
    }
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AuthError::MissingCredentials(detail) => write!(f, "missing credentials: {detail}"),
            AuthError::InvalidCredentials(detail) => write!(f, "invalid credentials: {detail}"),
            AuthError::ExpiredCredential => write!(f, "ephemeral credential expired"),
            AuthError::RealmMismatch => write!(f, "realm mismatch"),
            AuthError::StaleNonce(detail) => write!(f, "stale nonce: {detail}"),
        }
    }
}

impl std::error::Error for AuthError {}
