//! RFC 8656 / 8489 TURN state machine error codes.

use std::fmt;
use std::net::SocketAddr;

/// Errors returned by [`crate::AllocShard`] operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TurnError {
    /// 300 Try Alternate (multi-instance overload or graceful drain redirect).
    TryAlternate(SocketAddr),
    /// 400 Bad Request (invalid channel number, conflicting binding, etc.).
    BadRequest(&'static str),
    /// 403 Forbidden (permission denied or policy violation).
    Forbidden(&'static str),
    /// 437 Allocation Mismatch (allocation already exists or does not exist).
    AllocationMismatch(&'static str),
    /// 440 Address Family Not Supported (RFC 6156).
    AddressFamilyNotSupported,
    /// 441 Wrong Credentials (username does not match allocation owner).
    WrongCredentials,
    /// 442 Unsupported Transport Protocol (UDP=17 and TCP=6 are supported).
    UnsupportedTransport,
    /// 447 Connection Timeout or Failure (RFC 6062 peer TCP connect failed).
    ConnectionFailure,
    /// 448 Connection Already Exists (RFC 6062 §5.2).
    ConnectionAlreadyExists,
    /// 486 Allocation Quota Reached (per-user quota exceeded).
    AllocationQuotaReached,
    /// 508 Insufficient Capacity (max_alloc reached or relay port pool exhausted).
    InsufficientCapacity(&'static str),
    /// Rate limit exceeded (packet dropped silently on data path).
    RateLimited,
}

impl TurnError {
    pub const fn stun_error_code(&self) -> u16 {
        match self {
            TurnError::TryAlternate(_) => 300,
            TurnError::BadRequest(_) => 400,
            TurnError::Forbidden(_) => 403,
            TurnError::AllocationMismatch(_) => 437,
            TurnError::AddressFamilyNotSupported => 440,
            TurnError::WrongCredentials => 441,
            TurnError::UnsupportedTransport => 442,
            TurnError::ConnectionFailure => 447,
            TurnError::ConnectionAlreadyExists => 448,
            TurnError::AllocationQuotaReached => 486,
            TurnError::InsufficientCapacity(_) => 508,
            // Rate limiting is not a named TURN error code; 486 (Allocation
            // Quota Reached) is the closest IANA-registered code for
            // "request denied due to quota/throttle". 429 is HTTP-only and
            // must never appear in a STUN/TURN response.
            TurnError::RateLimited => 486,
        }
    }

    pub const fn reason_phrase(&self) -> &'static str {
        match self {
            TurnError::TryAlternate(_) => "Try Alternate",
            TurnError::BadRequest(_) => "Bad Request",
            TurnError::Forbidden(_) => "Forbidden",
            TurnError::AllocationMismatch(_) => "Allocation Mismatch",
            TurnError::AddressFamilyNotSupported => "Address Family Not Supported",
            TurnError::WrongCredentials => "Wrong Credentials",
            TurnError::UnsupportedTransport => "Unsupported Transport Protocol",
            TurnError::ConnectionFailure => "Connection Timeout or Failure",
            TurnError::ConnectionAlreadyExists => "Connection Already Exists",
            TurnError::AllocationQuotaReached => "Allocation Quota Reached",
            TurnError::InsufficientCapacity(_) => "Insufficient Capacity",
            TurnError::RateLimited => "Allocation Quota Reached",
        }
    }
}

impl fmt::Display for TurnError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.stun_error_code(), self.reason_phrase())
    }
}

impl std::error::Error for TurnError {}
