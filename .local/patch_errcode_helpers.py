import io

def patch(path, pairs):
    s = io.open(path, encoding='utf-8').read()
    before = s
    for old, new in pairs:
        c = s.count(old)
        assert c == 1, '%s count=%d for %r' % (path, c, old[:70])
        s = s.replace(old, new)
    io.open(path, 'w', encoding='utf-8', newline='').write(s)
    assert s != before
    print('patched', path)


# --- attribute.rs: retire the helper block that invented error codes
patch(r'crates/quickrelay-protocol/src/attribute.rs', [
    ("""/// 0x000A, UNKNOWN-ATTRIBUTES (RFC 5389 Section 13.4).""",
     """/// 0x000A, UNKNOWN-ATTRIBUTES (RFC 5389 Section 15.9)."""),

    # The whole block from the module header to the closing brace.
    ("""/// RFC 5389 Section 12.2 error codes, exposed for convenience.
pub mod error_code {
    use super::ErrorCode;

    /// 300, Too Many Bindings.
    pub fn too_many_bindings() -> ErrorCode {
        ErrorCode { class: 3, number: 0, reason: b"Too Many Bindings".to_vec() }
    }
    /// 370, Stale Nonce.
    pub fn stale_nonce() -> ErrorCode {
        ErrorCode { class: 3, number: 70, reason: b"Stale Nonce".to_vec() }
    }
    /// 388, Unknown Attribute. The RFC 5389 Section 12.2 code, which RFC
    /// 8489 Section 12.2 deprecated in favour of `420`; kept for reading
    /// messages from RFC 5389-era peers (RFC 5769 Section 2.5 uses it).
    pub fn legacy_unknown_attribute() -> ErrorCode {
        ErrorCode { class: 3, number: 88, reason: b"Unknown Attribute".to_vec() }
    }
    /// 400, Bad Request.
    pub fn bad_request() -> ErrorCode {
        ErrorCode { class: 4, number: 0, reason: b"Bad Request".to_vec() }
    }
    /// 420, Unknown Attribute. The RFC 8489 Section 12.2 code, which obsoletes
    /// the RFC 5389 code `388` that [`legacy_unknown_attribute`] retains.
    pub fn unknown_attribute() -> ErrorCode {
        ErrorCode { class: 4, number: 20, reason: b"Unknown Attribute".to_vec() }
    }
    /// 401, Unauthorized.
    pub fn unauthorized() -> ErrorCode {
        ErrorCode { class: 4, number: 1, reason: b"Unauthorized".to_vec() }
    }
    /// 438, Unsupported Address Family.
    pub fn unsupported_address_family() -> ErrorCode {
        ErrorCode { class: 4, number: 38, reason: b"Unsupported Address Family".to_vec() }
    }
    /// 439, Stale Credentials.
    pub fn stale_credentials() -> ErrorCode {
        ErrorCode { class: 4, number: 39, reason: b"Stale Credentials".to_vec() }
    }
    /// 480, Role Conflict.
    pub fn role_conflict() -> ErrorCode {
        ErrorCode { class: 4, number: 80, reason: b"Role Conflict".to_vec() }
    }
    /// 487, Allocation Mismatch.
    pub fn allocation_mismatch() -> ErrorCode {
        ErrorCode { class: 4, number: 87, reason: b"Allocation Mismatch".to_vec() }
    }
    /// 488, Unsupported Transport.
    pub fn unsupported_transport() -> ErrorCode {
        ErrorCode { class: 4, number: 88, reason: b"Unsupported Transport".to_vec() }
    }
    /// 500, Server Error.
    pub fn server_error() -> ErrorCode {
        ErrorCode { class: 5, number: 0, reason: b"Server Error".to_vec() }
    }
    /// 508, Out of Resources.
    pub fn out_of_resources() -> ErrorCode {
        ErrorCode { class: 5, number: 8, reason: b"Out of Resources".to_vec() }
    }
    /// 538, Unsupported Address Family.
    pub fn turn_unsupported_address_family() -> ErrorCode {
        ErrorCode { class: 5, number: 38, reason: b"Unsupported Address Family".to_vec() }
    }
    /// 539, Connection ID Conflicts.
    pub fn connection_id_conflicts() -> ErrorCode {
        ErrorCode { class: 5, number: 39, reason: b"Connection ID Conflicts".to_vec() }
    }
    /// 601, Forwards Forbidden.
    pub fn forwards_forbidden() -> ErrorCode {
        ErrorCode { class: 6, number: 1, reason: b"Forwards Forbidden".to_vec() }
    }
    /// 603, Forbidden (RFC 7635 third-party authorization rejected).
    pub fn forbidden() -> ErrorCode {
        ErrorCode { class: 6, number: 3, reason: b"Forbidden".to_vec() }
    }
}""",
"""/// STUN error codes a message can carry, as ready-made [`ErrorCode`] values.
///
/// Only codes with a row in a published error-code table are offered here:
/// the six STUN codes RFC 5389 Section 15.6 defines (300, 400, 401, 420, 438,
/// 500), the ICE role conflict 487 that RFC 8445 Section 16.2 adds, and the
/// TURN-only 508 that RFC 8656 Section 19 registers. 370, 386, 388 and 430
/// appear in no current STUN error-code table -- 430 was RFC 3489's "Stale
/// Credentials" and 386/388 were draft numbers that never made 5389 -- so
/// there is no helper for them: a peer that still sends one is read through
/// [`ErrorCode::read_value`], never written by this crate.
pub mod error_code {
    use super::ErrorCode;

    /// 300, Try Alternate.
    pub fn try_alternate() -> ErrorCode {
        ErrorCode { class: 3, number: 0, reason: b"Try Alternate".to_vec() }
    }
    /// 400, Bad Request.
    pub fn bad_request() -> ErrorCode {
        ErrorCode { class: 4, number: 0, reason: b"Bad Request".to_vec() }
    }
    /// 401, Unauthenticated. RFC 8489 renamed the registered phrase from
    /// `Unauthorized` to `Unauthenticated`; the wire string follows it.
    pub fn unauthenticated() -> ErrorCode {
        ErrorCode { class: 4, number: 1, reason: b"Unauthenticated".to_vec() }
    }
    /// 420, Unknown Attribute.
    pub fn unknown_attribute() -> ErrorCode {
        ErrorCode { class: 4, number: 20, reason: b"Unknown Attribute".to_vec() }
    }
    /// 438, Stale Nonce.
    pub fn stale_nonce() -> ErrorCode {
        ErrorCode { class: 4, number: 38, reason: b"Stale Nonce".to_vec() }
    }
    /// 487, Role Conflict (RFC 8445 Section 16.2).
    pub fn role_conflict() -> ErrorCode {
        ErrorCode { class: 4, number: 87, reason: b"Role Conflict".to_vec() }
    }
    /// 500, Server Error.
    pub fn server_error() -> ErrorCode {
        ErrorCode { class: 5, number: 0, reason: b"Server Error".to_vec() }
    }
    /// 508, Insufficient Capacity (RFC 8656 Section 19, TURN).
    pub fn insufficient_capacity() -> ErrorCode {
        ErrorCode { class: 5, number: 8, reason: b"Insufficient Capacity".to_vec() }
    }
    /// 403, Forbidden (RFC 8656 Section 19, TURN).
    pub fn forbidden() -> ErrorCode {
        ErrorCode { class: 4, number: 3, reason: b"Forbidden".to_vec() }
    }
    /// 440, Address Family not Supported (RFC 8656 Section 19, TURN).
    pub fn address_family_not_supported() -> ErrorCode {
        ErrorCode {
            class: 4,
            number: 40,
            reason: b"Address Family not Supported".to_vec(),
        }
    }
}"""),

    ("""    #[test]
    fn error_code_helpers_are_correct() {
        assert_eq!(error_code::too_many_bindings().as_u16(), 300);
        assert_eq!(error_code::stale_nonce().as_u16(), 370);
        assert_eq!(error_code::unknown_attribute().as_u16(), 420);
        assert_eq!(error_code::legacy_unknown_attribute().as_u16(), 388);
        assert_eq!(error_code::bad_request().as_u16(), 400);
        assert_eq!(error_code::unauthorized().as_u16(), 401);
        assert_eq!(error_code::unsupported_address_family().as_u16(), 438);
        assert_eq!(error_code::stale_credentials().as_u16(), 439);
        assert_eq!(error_code::role_conflict().as_u16(), 480);
        assert_eq!(error_code::allocation_mismatch().as_u16(), 487);
        assert_eq!(error_code::unsupported_transport().as_u16(), 488);
        assert_eq!(error_code::server_error().as_u16(), 500);
        assert_eq!(error_code::out_of_resources().as_u16(), 508);
        assert_eq!(error_code::turn_unsupported_address_family().as_u16(), 538);
        assert_eq!(error_code::connection_id_conflicts().as_u16(), 539);
        assert_eq!(error_code::forwards_forbidden().as_u16(), 601);
        assert_eq!(error_code::forbidden().as_u16(), 603);
    }""",
"""    #[test]
    fn error_code_helpers_are_the_assigned_values() {
        // Each helper is a row of a published table: 300/400/401/420/438/500
        // are RFC 5389 Section 15.6, 487 is RFC 8445 Section 16.2, and the
        // 4xx/5xx codes marked TURN are RFC 8656 Section 19.
        let codes = [
            (error_code::try_alternate(), 300),
            (error_code::bad_request(), 400),
            (error_code::unauthenticated(), 401),
            (error_code::unknown_attribute(), 420),
            (error_code::stale_nonce(), 438),
            (error_code::role_conflict(), 487),
            (error_code::server_error(), 500),
            (error_code::server_error(), 500),
            (error_code::insufficient_capacity(), 508),
            (error_code::forbidden(), 403),
            (error_code::address_family_not_supported(), 440),
        ];
        for (code, number) in codes {
            assert_eq!(code.as_u16(), number);
        }
        assert_eq!(
            error_code::unauthenticated().reason,
            b"Unauthenticated".to_vec()
        );
    }

    #[test]
    fn there_is_no_helper_for_a_code_no_table_defines() {
        // 370, 386, 388 and 430 are absent from the helpers for a reason: a
        // code with no table row must not be one call away. 386 and 388 are
        // not in RFC 5389 Section 15.6 at all, and 430 was RFC 3489's "Stale
        // Credentials".
        let codes = [error_code::try_alternate(), error_code::bad_request(),
                     error_code::unauthenticated(), error_code::unknown_attribute(),
                     error_code::stale_nonce(), error_code::role_conflict(),
                     error_code::server_error(), error_code::insufficient_capacity(),
                     error_code::forbidden(),
                     error_code::address_family_not_supported()];
        for code in codes {
            for retired in [370u16, 386, 388, 430] {
                assert_ne!(code.as_u16(), retired);
            }
        }
    }"""),
])

# --- error.rs: the section number 13.4 belongs to no draft
patch(r'crates/quickrelay-protocol/src/error.rs', [
    ("""    /// An unknown comprehension-required attribute was received; RFC 5389
    /// Section 13.4 mandates replying 388 and discarding the request.""",
"""    /// An unknown comprehension-required attribute was received. RFC 5389
    /// Section 7.3 checks for those and Section 15.6 answers them with
    /// 420 (Unknown Attribute); requests are retransmitted by the client, so
    /// a reply must be sent rather than the request discarded."""),
])

# --- message.rs: 13.4 -> 7.3 (the comprehension rule) / 15.6 (the code)
patch(r'crates/quickrelay-protocol/src/message.rs', [
    ("""//! Section 13.4): a comprehension-required code (high bit clear) is an error
//! the caller must answer with error code `420 Unknown Attribute` carrying an""",
"""//! Section 7.3): a comprehension-required code (high bit clear) is an error
//! the caller must answer with error code `420 Unknown Attribute` carrying an"""),

    ("""        assert!(crate::attribute::error_code::unknown_attribute().to_string().starts_with("420"));
        assert!(crate::attribute::error_code::legacy_unknown_attribute()
            .to_string()
            .starts_with("388"));""",
"""        assert!(crate::attribute::error_code::unknown_attribute().to_string().starts_with("420"));
        assert!(crate::attribute::error_code::stale_nonce().to_string().starts_with("438"));"""),
])

# --- message_type.rs: 13.4 never existed; 388 was never a code
patch(r'crates/quickrelay-protocol/src/message_type.rs', [
    ("""    /// Whether a `420 Unknown Attribute` reply can be sent for a message of
    /// this type, per RFC 8489 Section 6.3.1 (RFC 5389 Section 13.4 says the
    /// same for error code `388`, which RFC 8489 renumbered to `420`).""",
"""    /// Whether a `420 Unknown Attribute` reply can be sent for a message of
    /// this type, per RFC 8489 Section 6.3.1; RFC 5389 Section 7.3.1 says the
    /// same for requests, which it answers with the code its Section 15.6
    /// table assigns to it, 420."""),

    ("""    /// RFC 8489 Section 6.3.1 and RFC 5389 Section 13.4 specify the error""",
"""    /// RFC 8489 Section 6.3.1 and RFC 5389 Section 7.3.1 specify the error"""),
])
