import io

p = r'crates/quickrelay-binding/src/decision.rs'
s = io.open(p, encoding='utf-8').read()
before = s

def rep(old, new, n=1):
    global s
    assert s.count(old) == n, 'count=%d for %r' % (s.count(old), old[:80])
    s = s.replace(old, new)


rep("""    // 2. ICE validation: a role conflict is 487, a malformed role attribute is
    // 400, an OTHER-ADDRESS family mismatch is 437.""",
"""    // 2. ICE validation: a role conflict is 487, a malformed role attribute or
    // an OTHER-ADDRESS family mismatch is 400.""")

rep("""    fn an_unknown_attribute_must_be_rejected_with_388() {""",
    """    fn an_unknown_attribute_must_be_rejected_with_420() {""")
rep("""        assert_eq!(plan.outcome.error().unwrap().number(), 388);
        assert!(!plan.include_xor_mapped);""",
"""        assert_eq!(plan.outcome.error().unwrap().number(), 420);
        assert!(!plan.include_xor_mapped);""")


rep("""    fn an_unhonorably_requested_change_answers_437() {
        // `A`|`B` against an IPv6 peer: the combined row must differ in both
        // dimensions, and there is no second listener. 437 is the error for a
        // flag the family cannot carry.
        let default =
            ServerIdentity::ipv6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 1], 3478);
        let facts = BindingRequestFacts {
            peer: peer_value("[::1]:50000"),
            change: Some(ChangeRequest::from_value(0x0000_0003)),
            ice: IceAttributes::default(),
            software_requested: false,
            unknown_attributes: None,
            redirect_to: None,
        };
        let plan = decide(&facts, Some(default), &[default]);
        assert_eq!(
            plan.outcome,
            Outcome::Error(ErrorCode::UnsupportedAddressFamily)
        );
        assert_eq!(plan.outcome.error().unwrap().number(), 437);
        assert!(!plan.include_xor_mapped);
    }""",
"""    fn an_unhonorably_requested_change_answers_420() {
        // `A`|`B` with only one listener: both dimensions must differ and no
        // second address exists. RFC 5780 Section 6.1 defines a single error
        // for this, and it is 420.
        let default =
            ServerIdentity::ipv6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 1], 3478);
        let facts = BindingRequestFacts {
            peer: peer_value("[::1]:50000"),
            change: Some(ChangeRequest::from_value(0x0000_0003)),
            ice: IceAttributes::default(),
            software_requested: false,
            unknown_attributes: None,
            redirect_to: None,
        };
        let plan = decide(&facts, Some(default), &[default]);
        assert_eq!(
            plan.outcome,
            Outcome::Error(ErrorCode::UnknownAttribute)
        );
        assert_eq!(plan.outcome.error().unwrap().number(), 420);
        assert!(!plan.include_xor_mapped);
    }""")


rep("""    fn change_ip_from_an_ipv4_peer_answers_unsupported_family() {
        // `A` alone means "another IPv6 address in the same scope", and IPv4
        // has no scopes: 437, not the 386 that CHANGE-ADDRESS carries.
        let default = listen_id(3478);
        let facts = BindingRequestFacts {
            peer: peer_value(PEER),
            change: Some(ChangeRequest::from_value(0x0000_0001)),
            ice: IceAttributes::default(),
            software_requested: false,
            unknown_attributes: None,
            redirect_to: None,
        };
        let plan = decide(&facts, Some(default), &[default]);
        assert_eq!(
            plan.outcome,
            Outcome::Error(ErrorCode::UnsupportedAddressFamily)
        );
        assert_eq!(plan.outcome.error().unwrap().number(), 437);
    }""",
"""    fn change_ip_from_an_ipv4_peer_answers_420() {
        // `A` has no address-family restriction, but the host has no second
        // address to answer from, so there is no alternate address and port.
        let default = listen_id(3478);
        let facts = BindingRequestFacts {
            peer: peer_value(PEER),
            change: Some(ChangeRequest::from_value(0x0000_0001)),
            ice: IceAttributes::default(),
            software_requested: false,
            unknown_attributes: None,
            redirect_to: None,
        };
        let plan = decide(&facts, Some(default), &[default]);
        assert_eq!(plan.outcome, Outcome::Error(ErrorCode::UnknownAttribute));
        assert_eq!(plan.outcome.error().unwrap().number(), 420);
    }""")


rep("""    fn a_combined_change_from_an_ipv4_peer_answers_change_address() {
        // The IPv4 form of the combined bit is what CHANGE-ADDRESS meant.
        let default = listen_id(3478);
        let facts = BindingRequestFacts {
            peer: peer_value(PEER),
            change: Some(ChangeRequest::from_value(0x0000_0003)),
            ice: IceAttributes::default(),
            software_requested: false,
            unknown_attributes: None,
            redirect_to: None,
        };
        let plan = decide(&facts, Some(default), &[default]);
        assert_eq!(plan.outcome, Outcome::Error(ErrorCode::ChangeAddress));
        assert_eq!(plan.outcome.error().unwrap().number(), 386);
        assert_eq!(
            plan.outcome.error().unwrap().reason(),
            ReasonPhrase::ChangeAddress
        );
    }""",
"""    fn a_combined_change_from_an_ipv4_peer_answers_420() {
        // The same request answers 420 over either family: RFC 5780 Section 6.1
        // defines one error for every unsatisfiable CHANGE-REQUEST.
        let default = listen_id(3478);
        let facts = BindingRequestFacts {
            peer: peer_value(PEER),
            change: Some(ChangeRequest::from_value(0x0000_0003)),
            ice: IceAttributes::default(),
            software_requested: false,
            unknown_attributes: None,
            redirect_to: None,
        };
        let plan = decide(&facts, Some(default), &[default]);
        assert_eq!(plan.outcome, Outcome::Error(ErrorCode::UnknownAttribute));
        assert_eq!(plan.outcome.error().unwrap().number(), 420);
        assert_eq!(
            plan.outcome.error().unwrap().reason(),
            ReasonPhrase::UnknownAttribute
        );
    }""")


rep("""    fn change_port_from_an_ipv6_peer_answers_unsupported_family() {
        // `B` alone is satisfiable by a second listener, and there is none here:
        // nothing the server can offer is not the default, so 437.
        let default =
            ServerIdentity::ipv6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 1], 3478);
        let facts = BindingRequestFacts {
            peer: peer_value("[::1]:50000"),
            change: Some(ChangeRequest::from_value(0x0000_0002)),
            ice: IceAttributes::default(),
            software_requested: false,
            unknown_attributes: None,
            redirect_to: None,
        };
        let plan = decide(&facts, Some(default), &[default]);
        assert_eq!(
            plan.outcome,
            Outcome::Error(ErrorCode::UnsupportedAddressFamily)
        );
    }""",
"""    fn change_port_from_an_ipv6_peer_answers_420() {
        // `B` alone needs a second listener, and there is none here: nothing
        // the server can offer is not the default.
        let default =
            ServerIdentity::ipv6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 1], 3478);
        let facts = BindingRequestFacts {
            peer: peer_value("[::1]:50000"),
            change: Some(ChangeRequest::from_value(0x0000_0002)),
            ice: IceAttributes::default(),
            software_requested: false,
            unknown_attributes: None,
            redirect_to: None,
        };
        let plan = decide(&facts, Some(default), &[default]);
        assert_eq!(plan.outcome, Outcome::Error(ErrorCode::UnknownAttribute));
        assert_eq!(plan.outcome.error().unwrap().number(), 420);
    }""")


rep("""        let plan = decide(&facts, None, &[]);
        assert_eq!(
            plan.outcome,
            Outcome::Error(ErrorCode::UnsupportedAddressFamily)
        );
    }

    #[test]
    fn with_no_default_source_a_plain_request_still_succeeds() {""",
"""        let plan = decide(&facts, None, &[]);
        assert_eq!(plan.outcome, Outcome::Error(ErrorCode::UnknownAttribute));
        assert_eq!(plan.outcome.error().unwrap().number(), 420);
    }

    #[test]
    fn with_no_default_source_a_plain_request_still_succeeds() {""")


rep("""        // 1. The legacy CHANGE-ADDRESS code is unknown: 388.""",
    """        // 1. The legacy CHANGE-ADDRESS code is unknown: 420.""")
rep("""        // 3. With the role valid, CHANGE-REQUEST is what fails. `A` alone from
        // an IPv4 peer is IPv6-only, so 437.""",
"""        // 3. With the role valid, CHANGE-REQUEST is what fails: no second
        // address exists, so 420.""")
rep("""            decide(&facts, Some(default), &[default]).outcome,
            Outcome::Error(ErrorCode::UnsupportedAddressFamily)
        );
    }

    #[test]
    fn an_empty_change_request_is_a_no_op() {""",
"""            decide(&facts, Some(default), &[default]).outcome,
            Outcome::Error(ErrorCode::UnknownAttribute)
        );
    }

    #[test]
    fn an_empty_change_request_is_a_no_op() {""")


rep("""    fn the_change_action_to_plan_bridge_preserves_the_error() {
        let default = listen_id(3478);
        let plan = BindingResponsePlan::success(ChangeSource::Default)
            .with_change_action(ChangeResponseAction::ChangeAddressOnly, default);
        assert_eq!(plan.outcome, Outcome::Error(ErrorCode::ChangeAddress));
        assert!(!plan.include_xor_mapped);
    }""",
"""    fn the_change_action_to_plan_bridge_preserves_the_error() {
        let default = listen_id(3478);
        let plan = BindingResponsePlan::success(ChangeSource::Default)
            .with_change_action(ChangeResponseAction::Unsatisfiable, default);
        assert_eq!(plan.outcome, Outcome::Error(ErrorCode::UnknownAttribute));
        assert_eq!(plan.outcome.error().unwrap().number(), 420);
        assert!(!plan.include_xor_mapped);
    }

    #[test]
    fn an_unhonorably_requested_change_names_the_attribute() {
        // RFC 8489 Section 14.8 requires a 420 to carry the unknown code in an
        // UNKNOWN-ATTRIBUTES attribute. The decision names the code point; the
        // reply renders it.
        let default = listen_id(3478);
        let unknown = [0x0003u16];
        let facts = BindingRequestFacts {
            peer: peer_value(PEER),
            change: Some(ChangeRequest::from_value(0x0000_0003)),
            ice: IceAttributes::default(),
            software_requested: false,
            unknown_attributes: Some(&unknown),
            redirect_to: None,
        };
        let plan = decide(&facts, Some(default), &[default]);
        assert_eq!(plan.outcome, Outcome::Error(ErrorCode::UnknownAttribute));
        assert_eq!(plan.outcome.error().unwrap().number(), 420);
    }""")


rep("""        // does not describe the connection it is on, so 400, not 437. The""",
    """        // does not describe the connection it is on, so 400. The""")

io.open(p, 'w', encoding='utf-8', newline='').write(s)
assert s != before
print('decision tests patched')
