import io

p = r'crates/quickrelay-binding/src/error_codes.rs'
s = io.open(p, encoding='utf-8').read()

def rep(old, new):
    global s
    assert s.count(old) == 1, ('count=%d' % s.count(old), old[:80])
    s = s.replace(old, new)


rep(
"""//! Error-code decisions for STUN Binding responses.
//!
//! Every value here MUST be assigned in the IANA STUN registry
//! (`stun-parameters`, updated 2024-12-20): `STUN Error Codes` and
//! `Extension Codes` are registered in the same registry. 430, 390 and 370
//! are Unassigned and must never be emitted; the legacy RFC 3489 codes are
//! obsolete.
""",
"""//! Error-code decisions for STUN Binding responses.
//!
//! Every value here has a row in the STUN error-code table, which RFC 5389
//! Section 15.6 and RFC 8489 Section 14.8 reproduce (300, 400, 401, 420, 438,
//! 500) and RFC 8445 Section 16.2 extends (487). Nothing in this file invents
//! a number: every `number()` below is quoted from one of those tables.
//!
//! The three numbers a duplicate request used to be answered with are gone.
//! 370, 390 and 430 appear in no STUN error-code table — 430 was RFC 3489's
//! "Stale Credentials" and died with that document — so there is no variant
//! for them, and no code to remove. A duplicate request is not an error at
//! all: the server replays the datagram it already sent, which is the
//! transaction cache in `quickrelay-server`.
""")


rep(
"""pub enum ErrorCode {
    /// Bad Request (RFC 5389 Section 12.1.1).
    BadRequest,
    /// Unauthorized (RFC 5389 Section 12.1.2).
    Unauthorized,
    /// Forbidden (RFC 5389 Section 12.1.3).
    Forbidden,
    /// Unknown Attribute (RFC 5389 Section 12.1.4).
    UnknownAttribute,
    /// Stale Nonce (RFC 8489 Section 9.2.5).
    StaleNonce,
    /// Unsupported Address Family (RFC 5389 Section 12.2.6).
    UnsupportedAddressFamily,
    /// Role Conflict (RFC 8445 Section 7.2.1.1).
    RoleConflict,
    /// Too Many Bindings (RFC 5389 Section 12.2.1).
    TooManyBindings,
    /// Too Many Requests (RFC 7675).
    TooManyRequests,
    /// Change-Address Unassigned (RFC 5389 Section 12.2.7).
    ChangeAddress,
    /// Server Error (RFC 5389 Section 12.2.3).
    ServerError,
}""",
"""pub enum ErrorCode {
    /// The client should contact an alternate server (RFC 8489 Section 14.8).
    TryAlternate,
    /// The request was malformed (RFC 8489 Section 14.8).
    BadRequest,
    /// The request did not contain the correct credentials. Kept the name
    /// `Unauthorized` so call sites stay put; RFC 8489 renamed the registered
    /// reason phrase to `Unauthenticated`, and `reason()` below follows the
    /// rename.
    Unauthorized,
    /// The server received a comprehension-required attribute it did not
    /// understand (RFC 8489 Section 14.8).
    UnknownAttribute,
    /// The NONCE was no longer valid (RFC 8489 Section 14.8).
    StaleNonce,
    /// The Binding request asserted an ICE role that conflicted with the
    /// server (RFC 8445 Section 16.2).
    RoleConflict,
    /// The server suffered a temporary error (RFC 8489 Section 14.8).
    ServerError,
}""")


rep(
"""    pub const fn number(self) -> u16 {
        match self {
            ErrorCode::BadRequest => 400,
            ErrorCode::Unauthorized => 401,
            ErrorCode::Forbidden => 403,
            ErrorCode::UnknownAttribute => 388,
            ErrorCode::StaleNonce => 438,
            ErrorCode::UnsupportedAddressFamily => 437,
            ErrorCode::RoleConflict => 487,
            ErrorCode::TooManyBindings => 486,
            ErrorCode::TooManyRequests => 488,
            ErrorCode::ChangeAddress => 386,
            ErrorCode::ServerError => 500,
        }
    }""",
"""    pub const fn number(self) -> u16 {
        match self {
            ErrorCode::TryAlternate => 300,
            ErrorCode::BadRequest => 400,
            ErrorCode::Unauthorized => 401,
            ErrorCode::UnknownAttribute => 420,
            ErrorCode::StaleNonce => 438,
            ErrorCode::RoleConflict => 487,
            ErrorCode::ServerError => 500,
        }
    }""")


rep(
"""    pub const fn reason(self) -> ReasonPhrase {
        match self {
            ErrorCode::BadRequest => ReasonPhrase::BadRequest,
            ErrorCode::Unauthorized => ReasonPhrase::Unauthorized,
            ErrorCode::Forbidden => ReasonPhrase::Forbidden,
            ErrorCode::UnknownAttribute => ReasonPhrase::UnknownAttribute,
            ErrorCode::StaleNonce => ReasonPhrase::StaleNonce,
            ErrorCode::UnsupportedAddressFamily => ReasonPhrase::UnsupportedAddressFamily,
            ErrorCode::RoleConflict => ReasonPhrase::RoleConflict,
            ErrorCode::TooManyBindings => ReasonPhrase::TooManyBindings,
            ErrorCode::TooManyRequests => ReasonPhrase::TooManyRequests,
            ErrorCode::ChangeAddress => ReasonPhrase::ChangeAddress,
            ErrorCode::ServerError => ReasonPhrase::ServerError,
        }
    }""",
"""    pub const fn reason(self) -> ReasonPhrase {
        match self {
            ErrorCode::TryAlternate => ReasonPhrase::TryAlternate,
            ErrorCode::BadRequest => ReasonPhrase::BadRequest,
            ErrorCode::Unauthorized => ReasonPhrase::Unauthorized,
            ErrorCode::UnknownAttribute => ReasonPhrase::UnknownAttribute,
            ErrorCode::StaleNonce => ReasonPhrase::StaleNonce,
            ErrorCode::RoleConflict => ReasonPhrase::RoleConflict,
            ErrorCode::ServerError => ReasonPhrase::ServerError,
        }
    }""")


rep(
"""pub enum ReasonPhrase {
    BadRequest,
    Unauthorized,
    Forbidden,
    UnknownAttribute,
    StaleNonce,
    UnsupportedAddressFamily,
    RoleConflict,
    TooManyBindings,
    TooManyRequests,
    ChangeAddress,
    ServerError,
}""",
"""pub enum ReasonPhrase {
    TryAlternate,
    BadRequest,
    Unauthorized,
    UnknownAttribute,
    StaleNonce,
    RoleConflict,
    ServerError,
}""")


rep(
"""    pub const fn as_str(self) -> &'static str {
        match self {
            ReasonPhrase::BadRequest => "Bad Request",
            ReasonPhrase::Unauthorized => "Unauthorized",
            ReasonPhrase::Forbidden => "Forbidden",
            ReasonPhrase::UnknownAttribute => "Unknown Attribute",
            ReasonPhrase::StaleNonce => "Stale Nonce",
            ReasonPhrase::UnsupportedAddressFamily => "Unsupported Address Family",
            ReasonPhrase::RoleConflict => "Role Conflict",
            ReasonPhrase::TooManyBindings => "Too Many Bindings",
            ReasonPhrase::TooManyRequests => "Too Many Requests",
            ReasonPhrase::ChangeAddress => "Change-Address Unassigned",
            ReasonPhrase::ServerError => "Server Error",
        }
    }""",
"""    pub const fn as_str(self) -> &'static str {
        match self {
            ReasonPhrase::TryAlternate => "Try Alternate",
            ReasonPhrase::BadRequest => "Bad Request",
            ReasonPhrase::Unauthorized => "Unauthenticated",
            ReasonPhrase::UnknownAttribute => "Unknown Attribute",
            ReasonPhrase::StaleNonce => "Stale Nonce",
            ReasonPhrase::RoleConflict => "Role Conflict",
            ReasonPhrase::ServerError => "Server Error",
        }
    }""")


io.open(p, 'w', encoding='utf-8', newline='').write(s)
print('error_codes.rs part 1 patched')
