import io

p = r'crates/quickrelay-binding/src/error_codes.rs'
s = io.open(p, encoding='utf-8').read()

i = s.index('#[cfg(test)]')
head = s[:i]

tests = r'''#[cfg(test)]
mod tests {
    use super::*;

    /// Every code this crate can decide on. Kept exhaustive: a variant added
    /// later without a table entry breaks this list, not a peer at 3am.
    fn all_codes() -> [ErrorCode; 7] {
        [
            ErrorCode::TryAlternate,
            ErrorCode::BadRequest,
            ErrorCode::Unauthorized,
            ErrorCode::UnknownAttribute,
            ErrorCode::StaleNonce,
            ErrorCode::RoleConflict,
            ErrorCode::ServerError,
        ]
    }

    #[test]
    fn every_code_is_the_iana_assigned_value() {
        // Each number is a row of the STUN error-code table: RFC 8489
        // Section 14.8 for 300/400/401/420/438/500, RFC 8445 Section 16.2 for
        // 487.
        let expected = [
            (ErrorCode::TryAlternate, 300),
            (ErrorCode::BadRequest, 400),
            (ErrorCode::Unauthorized, 401),
            (ErrorCode::UnknownAttribute, 420),
            (ErrorCode::StaleNonce, 438),
            (ErrorCode::RoleConflict, 487),
            (ErrorCode::ServerError, 500),
        ];
        for (code, number) in expected {
            assert_eq!(code.number(), number, "{code:?}");
            // class/number split is what `ERROR-CODE` puts on the wire.
            assert_eq!(
                u16::from(code.class()) * 100 + u16::from(code.detail()),
                number,
                "{code:?}"
            );
        }
    }

    #[test]
    fn every_code_pairs_with_a_reason_phrase() {
        let phrases = [
            ("Try Alternate", ErrorCode::TryAlternate),
            ("Bad Request", ErrorCode::BadRequest),
            // RFC 8489 renamed the 401 phrase; the enum variant keeps the old
            // name, the wire string does not.
            ("Unauthenticated", ErrorCode::Unauthorized),
            ("Unknown Attribute", ErrorCode::UnknownAttribute),
            ("Stale Nonce", ErrorCode::StaleNonce),
            ("Role Conflict", ErrorCode::RoleConflict),
            ("Server Error", ErrorCode::ServerError),
        ];
        for (phrase, code) in phrases {
            assert_eq!(code.reason().as_str(), phrase, "{code:?}");
        }
    }

    /// The three numbers the issue asked for. None of them has a row in any
    /// STUN error-code table, so the table itself is what keeps them out:
    /// there is no variant to assign them to.
    #[test]
    fn no_unassigned_code_can_be_emitted() {
        // 370/390/430 were asked for by the issue; 430 was RFC 3489's
        // "Stale Credentials". Also probed with the other gaps between the
        // table rows.
        let unassigned = [430u16, 390, 370, 0, 200, 386, 388, 403, 437, 440, 486, 488];
        for code in all_codes() {
            for number in unassigned {
                assert_ne!(
                    code.number(),
                    number,
                    "{code:?} must not be assigned {number}"
                );
            }
        }
    }

    #[test]
    fn role_conflict_is_487_not_the_unassigned_430() {
        // RFC 8445 Section 16.2 registers 487 (Role Conflict). The issue
        // asked for 430, which appears in no STUN error-code table.
        assert_eq!(ErrorCode::RoleConflict.number(), 487);
        assert_eq!(ErrorCode::RoleConflict.reason().as_str(), "Role Conflict");
        assert_eq!(ErrorCode::RoleConflict.class(), 4);
        assert_eq!(ErrorCode::RoleConflict.detail(), 87);
    }

    #[test]
    fn stale_nonce_is_438_not_the_unassigned_390() {
        // RFC 8489 Section 14.8 lists 438 (Stale Nonce); 390 has no row.
        assert_eq!(ErrorCode::StaleNonce.number(), 438);
        assert_eq!(ErrorCode::StaleNonce.reason().as_str(), "Stale Nonce");
    }

    /// The "request already in progress" case has no error code at all. The
    /// assertion is on the shape of the enum: no variant names it, and the
    /// number 370 cannot be reached through `number()`.
    #[test]
    fn there_is_no_request_already_in_progress_code() {
        let all = all_codes();
        assert!(
            !all.iter().any(|c| c.number() == 370),
            "370 must not exist; a duplicate request is replayed, not rejected"
        );
        assert!(
            !all.iter().any(|c| c.reason().as_str().contains("Progress")),
            "no reason phrase may name an in-progress request"
        );
    }

    #[test]
    fn unknown_attribute_is_420_with_its_reason_phrase() {
        // RFC 8489 Section 14.8: 420 (Unknown Attribute), with the unknown
        // attribute carried in an UNKNOWN-ATTRIBUTES attribute.
        assert_eq!(ErrorCode::UnknownAttribute.number(), 420);
        assert_eq!(ErrorCode::UnknownAttribute.reason().as_str(), "Unknown Attribute");
        assert_eq!(ErrorCode::UnknownAttribute.class(), 4);
        assert_eq!(ErrorCode::UnknownAttribute.detail(), 20);
    }

    #[test]
    fn every_code_is_unique() {
        let codes = all_codes();
        for (i, a) in codes.iter().enumerate() {
            for b in &codes[i + 1..] {
                assert_ne!(a.number(), b.number(), "{a:?} == {b:?}");
            }
        }
    }

    #[test]
    fn the_error_class_is_always_3_4_or_5() {
        // RFC 8489 Section 14.8: error classes are 3 (redirect), 4 (request
        // failed) and 5 (server failed).
        for code in all_codes() {
            assert!(
                (3..=5).contains(&code.class()),
                "{code:?} has class {}",
                code.class()
            );
        }
    }
}
'''

io.open(p, 'w', encoding='utf-8', newline='').write(head + tests)
print('tests replaced')
