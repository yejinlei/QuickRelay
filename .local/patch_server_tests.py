import io

p = r'crates/quickrelay-server/src/binding_chain.rs'
s = io.open(p, encoding='utf-8').read()
before = s


def rep(old, new):
    global s
    assert s.count(old) == 1, 'count=%d for %r' % (s.count(old), old[:70])
    s = s.replace(old, new)


rep("""    fn an_ice_priority_on_a_binding_request_answers_388() {""",
    """    fn an_ice_priority_on_a_binding_request_answers_420() {""")
rep("""        assert_eq!(
            plan.outcome.error().unwrap().number(),
            388
        );""",
    """        assert_eq!(
            plan.outcome.error().unwrap().number(),
            420
        );""")
rep("""    fn an_attribute_the_binding_server_does_not_comprehend_answers_388() {""",
    """    fn an_attribute_the_binding_server_does_not_comprehend_answers_420() {""")

rep("""    fn a_change_request_no_candidate_satisfies_answers_437() {
        // `B` alone asks for the same address on a different port, and the
        // listen list holds only the default: 437, with no mapped address.
        let default = default_identity();
        let msg = parsed(&[change_attr(0x0000_0002)]);
        let plan = plan_for_request(&msg, peer(), Some(default), &[default]);
        assert_eq!(plan.outcome, Outcome::Error(binding::ErrorCode::UnsupportedAddressFamily));
        assert_eq!(plan.outcome.error().unwrap().number(), 437);
        assert!(!plan.include_xor_mapped);

        let bytes = render_plan(&plan, protocol::TransactionId::from(TXID), default).unwrap();
        let reply = protocol::parse(&bytes).unwrap();
        assert_eq!(reply.msg_type(), protocol::MessageType::BINDING_ERROR);
        let error = reply.error().expect("ERROR-CODE");
        assert_eq!(error.as_u16(), binding::ErrorCode::UnsupportedAddressFamily.number());
        assert_eq!(&error.reason, binding::ErrorCode::UnsupportedAddressFamily.reason().as_str().as_bytes());
    }

    #[test]
    fn a_combined_change_request_with_no_candidate_answers_386() {
        // The IPv4 form of `A`|`B` is what the legacy CHANGE-ADDRESS meant, so
        // the error is 386 Change-Address rather than 437.
        let default = default_identity();
        let msg = parsed(&[change_attr(0x0000_0003)]);
        let plan = plan_for_request(&msg, peer(), Some(default), &[default]);
        assert_eq!(plan.outcome, Outcome::Error(binding::ErrorCode::ChangeAddress));
        assert_eq!(plan.outcome.error().unwrap().number(), 386);
    }""",
    """    fn a_change_request_no_candidate_satisfies_answers_420() {
        // `B` alone asks for the same address on a different port, and the
        // listen list holds only the default: no alternate address and port,
        // so RFC 5780 Section 6.1's 420, with no mapped address.
        let default = default_identity();
        let msg = parsed(&[change_attr(0x0000_0002)]);
        let plan = plan_for_request(&msg, peer(), Some(default), &[default]);
        assert_eq!(plan.outcome, Outcome::Error(binding::ErrorCode::UnknownAttribute));
        assert_eq!(plan.outcome.error().unwrap().number(), 420);
        assert!(!plan.include_xor_mapped);

        let bytes = render_plan(&plan, protocol::TransactionId::from(TXID), default).unwrap();
        let reply = protocol::parse(&bytes).unwrap();
        assert_eq!(reply.msg_type(), protocol::MessageType::BINDING_ERROR);
        let error = reply.error().expect("ERROR-CODE");
        assert_eq!(error.as_u16(), binding::ErrorCode::UnknownAttribute.number());
        assert_eq!(
            &error.reason,
            binding::ErrorCode::UnknownAttribute.reason().as_str().as_bytes()
        );
    }

    #[test]
    fn a_combined_change_request_with_no_candidate_answers_420() {
        // `A`|`B` asks for both dimensions to change; with one listener neither
        // does, so the answer is the same 420 the port-only request got.
        let default = default_identity();
        let msg = parsed(&[change_attr(0x0000_0003)]);
        let plan = plan_for_request(&msg, peer(), Some(default), &[default]);
        assert_eq!(plan.outcome, Outcome::Error(binding::ErrorCode::UnknownAttribute));
        assert_eq!(plan.outcome.error().unwrap().number(), 420);
    }""")

rep("""    fn a_change_request_without_any_source_answers_437() {
        // No default source and no listen list: a `B` request cannot be met.
        let msg = parsed(&[change_attr(0x0000_0002)]);
        let plan = plan_for_request(&msg, peer(), None, &[]);
        assert_eq!(plan.outcome, Outcome::Error(binding::ErrorCode::UnsupportedAddressFamily));""",
    """    fn a_change_request_without_any_source_answers_420() {
        // No default source and no listen list: a `B` request cannot be met,
        // and there is no socket at all to answer from, so no alternate.
        let msg = parsed(&[change_attr(0x0000_0002)]);
        let plan = plan_for_request(&msg, peer(), None, &[]);
        assert_eq!(plan.outcome, Outcome::Error(binding::ErrorCode::UnknownAttribute));
        assert_eq!(plan.outcome.error().unwrap().number(), 420);""")

rep("""            binding::ErrorCode::BadRequest,
            binding::ErrorCode::Unauthorized,
            binding::ErrorCode::Forbidden,
            binding::ErrorCode::UnknownAttribute,
            binding::ErrorCode::StaleNonce,
            binding::ErrorCode::UnsupportedAddressFamily,
            binding::ErrorCode::RoleConflict,
            binding::ErrorCode::TooManyBindings,
            binding::ErrorCode::ServerError,
        ] {""",
    """            binding::ErrorCode::TryAlternate,
            binding::ErrorCode::BadRequest,
            binding::ErrorCode::Unauthorized,
            binding::ErrorCode::UnknownAttribute,
            binding::ErrorCode::StaleNonce,
            binding::ErrorCode::RoleConflict,
            binding::ErrorCode::ServerError,
        ] {""")

io.open(p, 'w', encoding='utf-8', newline='').write(s)
assert s != before
print('patched server lib tests')

p2 = r'crates/quickrelay-server/tests/binding_e2e.rs'
s2 = io.open(p2, encoding='utf-8').read()
b2 = s2
rep2 = lambda old, new: (
    [globals().__setitem__('s2', s2)] if False else None
)


def rep2(old, new):
    global s2
    assert s2.count(old) == 1, 'count=%d for %r' % (s2.count(old), old[:70])
    s2 = s2.replace(old, new)


rep2("quickrelay_binding::ErrorCode::UnsupportedAddressFamily.number()",
     "quickrelay_binding::ErrorCode::UnknownAttribute.number()")
rep2("        quickrelay_binding::ErrorCode::ChangeAddress.number()",
     "        quickrelay_binding::ErrorCode::UnknownAttribute.number()")
io.open(p2, 'w', encoding='utf-8', newline='').write(s2)
assert s2 != b2
print('patched binding_e2e')
