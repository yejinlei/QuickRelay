p = r'crates/quickrelay-protocol/src/attribute.rs'
t = open(p, encoding='utf-8').read()


def rep(a, b):
    global t
    c = t.count(a)
    assert c == 1, (c, a[:90])
    t = t.replace(a, b)


NL = "\\n"

# ---- CHANGE-REQUEST 0x0003 (workspace-layout 4.11 item 1) ----
rep(
    "    /// 0x0006, USERNAME (RFC 5389 Section 15.5).\n    Username,",
    "    /// 0x0003, CHANGE-REQUEST (RFC 8489 Section 15.11).\n    ChangeRequest,\n"
    "    /// 0x0006, USERNAME (RFC 5389 Section 15.5).\n    Username,",
)
rep(
    "            AttrCode::Username => 0x0006,",
    "            AttrCode::ChangeRequest => 0x0003,\n            AttrCode::Username => 0x0006,",
)
rep(
    "            0x0006 => AttributeKind::Known(AttrCode::Username),",
    "            0x0003 => AttributeKind::Known(AttrCode::ChangeRequest),\n"
    "            0x0006 => AttributeKind::Known(AttrCode::Username),",
)
rep(
    "            AttrCode::ResponsePort => Some(2),",
    "            AttrCode::ResponsePort => Some(2),\n            AttrCode::ChangeRequest => Some(4),",
)
rep(
    '            AttrCode::Username => "USERNAME",',
    '            AttrCode::ChangeRequest => "CHANGE-REQUEST",\n            AttrCode::Username => "USERNAME",',
)
rep(
    "            AttrCode::Username,\n            AttrCode::MessageIntegrity,",
    "            AttrCode::ChangeRequest,\n            AttrCode::Username,\n            AttrCode::MessageIntegrity,",
)
rep(
    "    /// USERNAME.\n    Username(String),",
    "    /// CHANGE-REQUEST flags (RFC 8489 Section 15.11).\n    ChangeRequest(u32),\n"
    "    /// USERNAME.\n    Username(String),",
)
rep(
    "        Attribute::Username(_) => AttributeKind::Known(AttrCode::Username),",
    "        Attribute::ChangeRequest(_) => AttributeKind::Known(AttrCode::ChangeRequest),\n"
    "        Attribute::Username(_) => AttributeKind::Known(AttrCode::Username),",
)
rep(
    "        AttrCode::Username => utf8_attr(code, buf).map(Attribute::Username),",
    "        AttrCode::ChangeRequest => {\n            check_exact(code, buf, 4)?;\n"
    "            Ok(Attribute::ChangeRequest(u32::from_be_bytes(\n"
    "                [buf[0], buf[1], buf[2], buf[3]],\n            )))\n        }\n"
    "        AttrCode::Username => utf8_attr(code, buf).map(Attribute::Username),",
)
rep(
    "        Attribute::XorPeerAddress(a) => write_xor_address(a, txid, out),",
    "        Attribute::XorPeerAddress(a) => write_xor_address(a, txid, out),\n"
    "        Attribute::ChangeRequest(v) => write_exact(out, &v.to_be_bytes()),",
)
rep(
    "        assert_eq!(AttrCode::Username.as_u16(), 0x0006);",
    "        assert_eq!(AttrCode::ChangeRequest.as_u16(), 0x0003);\n"
    "        assert_eq!(AttrCode::Username.as_u16(), 0x0006);",
)
rep(
    "            (Attribute::XorMappedAddress(MappedAddress::from_ipv4(1, 2, 3, 4, 5)), 0x0020),",
    "            (Attribute::ChangeRequest(0x0000_0001), 0x0003),\n"
    "            (Attribute::XorMappedAddress(MappedAddress::from_ipv4(1, 2, 3, 4, 5)), 0x0020),",
)
rep(
    """    fn reserved_code_points_are_not_buildable() {
        // 0x0002 (was RESPONSE-ADDRESS) and 0x0003 (was CHANGE-REQUEST) are reserved.
        assert_eq!(AttrCode::attr_from_wire(0x0002), AttributeKind::Unknown(0x0002));
        assert_eq!(AttrCode::attr_from_wire(0x0003), AttributeKind::Unknown(0x0003));
        let v = parse_attribute_value(AttributeKind::Unknown(0x0003), &[0x01, 0x02], &TXID).unwrap();
        assert_eq!(v, Attribute::Unknown { kind: 0x0003, value: vec![1, 2] });
    }""",
    """    fn reserved_code_points_are_not_buildable() {
        // 0x0002 (was RESPONSE-ADDRESS) and 0x0004 are unassigned, so they stay
        // unknown.
        assert_eq!(AttrCode::attr_from_wire(0x0002), AttributeKind::Unknown(0x0002));
        assert_eq!(AttrCode::attr_from_wire(0x0004), AttributeKind::Unknown(0x0004));
        let v = parse_attribute_value(AttributeKind::Unknown(0x0004), &[0x01, 0x02], &TXID).unwrap();
        assert_eq!(v, Attribute::Unknown { kind: 0x0004, value: vec![1, 2] });
    }

    #[test]
    fn change_request_roundtrip() {
        // IANA marks 0x0003 "Reserved; was CHANGE-REQUEST prior to RFC 5389",
        // but RFC 8489 Section 15.11 and coturn still send and receive it, so
        // the code point is wired (workspace-layout 4.11 item 1).
        assert_eq!(AttrCode::attr_from_wire(0x0003), AttributeKind::Known(AttrCode::ChangeRequest));
        assert_eq!(AttrCode::ChangeRequest.as_u16(), 0x0003);
        assert_eq!(AttrCode::ChangeRequest.fixed_len(), Some(4));
        assert_eq!(AttrCode::ChangeRequest.name(), "CHANGE-REQUEST");
        assert!(!is_comprehension_optional(AttributeKind::Known(AttrCode::ChangeRequest)));
        let a = Attribute::ChangeRequest(0x0000_0001);
        assert_eq!(attribute_kind(&a), AttributeKind::Known(AttrCode::ChangeRequest));
        let mut value = [0u8; 8];
        assert_eq!(write_attribute_value(&a, &TXID, &mut value).unwrap(), 4);
        assert_eq!(&value[..4], &[0x00, 0x00, 0x00, 0x01]);
        assert_eq!(
            parse_attribute_value(
                AttributeKind::Known(AttrCode::ChangeRequest),
                &value[..4],
                &TXID
            )
            .unwrap(),
            a
        );
        assert_eq!(
            parse_attribute_value(
                AttributeKind::Known(AttrCode::ChangeRequest),
                &[0x00, 0x00],
                &TXID
            )
            .unwrap_err()
            .kind,
            ErrorKind::MalformedAttribute
        );
        // 0x8003 is ALTERNATE-DOMAIN, not CHANGE-REQUEST.
        assert_eq!(AttrCode::attr_from_wire(0x8003), AttributeKind::Known(AttrCode::AlternateDomain));
        // 0x0005 is unassigned, so it stays unknown and comprehension-optional.
        assert_eq!(AttrCode::attr_from_wire(0x0005), AttributeKind::Unknown(0x0005));
        assert!(is_comprehension_optional(AttributeKind::Unknown(0x0005)));
    }""",
)
rep(
    """    fn names_are_non_empty() {
        for code in AttrCode::all() {
            assert!(!code.name().is_empty(), "name of 0x{:04x}", code.as_u16());
        }
        assert_eq!(AttrCode::Unknown(0x1234).name(), "UNKNOWN");
        assert!(AttrCode::all().all(|c| c.name().chars().all(|c| c.is_ascii_uppercase() || c == '-')));
    }""",
    """    fn names_are_non_empty() {
        for code in AttrCode::all() {
            assert!(!code.name().is_empty(), "name of 0x{:04x}", code.as_u16());
            // Registry names are uppercase ASCII, digits, and hyphens.
            assert!(
                code.name()
                    .chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '-'),
                "name of 0x{:04x}: {}",
                code.as_u16(),
                code.name()
            );
        }
        assert_eq!(AttrCode::Unknown(0x1234).name(), "UNKNOWN");
        // A code point without a registry name still reports something.
        assert!(!AttrCode::Unknown(0x0001).name().is_empty());
    }""",
)
open(p, 'w', encoding='utf-8', newline='\n').write(t)
print('attribute.rs patched')
