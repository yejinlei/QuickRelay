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


patch(r'crates/quickrelay-binding/src/ice.rs', [
    ("""//! * `ICE-PRIORITY` present -- it belongs on a candidate-check, not on a
//!   `Binding` request: 388 Unknown Attribute.
""", """//! * `ICE-PRIORITY` present -- it belongs on a candidate-check, not on a
//!   `Binding` request: 420 Unknown Attribute.
"""),
    ("""    fn unknown_attributes_map_to_388() {
        assert_eq!(
            IceValidation::UnknownAttribute.error(),
            Some(ErrorCode::UnknownAttribute)
        );
        assert_eq!(ErrorCode::UnknownAttribute.number(), 388);
    }""", """    fn unknown_attributes_map_to_420() {
        assert_eq!(
            IceValidation::UnknownAttribute.error(),
            Some(ErrorCode::UnknownAttribute)
        );
        assert_eq!(ErrorCode::UnknownAttribute.number(), 420);
    }"""),
])

patch(r'crates/quickrelay-binding/src/response.rs', [
    ("""            .with_change_action(ChangeResponseAction::UnsupportedFamily, default);
        assert_eq!(
            plan.outcome,
            Outcome::Error(ErrorCode::UnsupportedAddressFamily)
        );""", """            .with_change_action(ChangeResponseAction::Unsatisfiable, default);
        assert_eq!(plan.outcome, Outcome::Error(ErrorCode::UnknownAttribute));
        assert_eq!(plan.outcome.error().unwrap().number(), 420);"""),
])

patch(r'crates/quickrelay-binding/src/change_request.rs', [
    ("""//!   code at all, and 437 is TURN's `Allocation Mismatch` (RFC 8656 Section
//!   12.1), not a STUN code. Every unsatisfiable row emits 420.
""", """//!   code at all, and 437 is TURN's `Allocation Mismatch` (RFC 8656 Section
//!   19), not a STUN code. Every unsatisfiable row emits 420.
"""),
])
