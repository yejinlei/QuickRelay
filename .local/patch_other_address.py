import io

def patch(path, pairs):
    s = io.open(path, encoding='utf-8').read()
    before = s
    for old, new in pairs:
        c = s.count(old)
        assert c == 1, '%s count=%d for %r' % (path, c, old[:80])
        s = s.replace(old, new)
    io.open(path, 'w', encoding='utf-8', newline='').write(s)
    assert s != before
    print('patched', path)


OTHER_VALUE_LAYOUT = """other_address_from_value"""

# --- attribute.rs: OTHER-ADDRESS is the MAPPED-ADDRESS layout, so it has two
# --- legal lengths and the 8-octet guard rejected every valid IPv6 value.
patch(r'crates/quickrelay-protocol/src/attribute.rs', [
    ("""    /// 0x802C, OTHER-ADDRESS (RFC 5780 Section 6.1).""",
     """    /// 0x802C, OTHER-ADDRESS (RFC 5780 Section 7.4)."""),

    # OTHER-ADDRESS is 8 octets for IPv4 and 20 for IPv6, so it has no single
    # fixed length.
    ("""            | AttrCode::XorPeerAddress
            | AttrCode::OtherAddress => Some(8),""",
     """            | AttrCode::XorPeerAddress => Some(8),"""),
    ("""            AttrCode::ErrorCode
            | AttrCode::AlternateServer
            | AttrCode::UnknownAttributes""",
     """            AttrCode::ErrorCode
            | AttrCode::AlternateServer
            | AttrCode::OtherAddress
            | AttrCode::UnknownAttributes"""),

    ("""        AttrCode::OtherAddress => {
            check_exact(code, buf, 8)?;
            MappedAddress::read_value(buf).map(Attribute::OtherAddress)
        }""",
     """        AttrCode::OtherAddress => {
            // RFC 5780 Section 7.4 keeps RFC 3489's CHANGED-ADDRESS number
            // under a new name, and RFC 3489 Section 11.2.3 calls that
            // attribute's syntax "identical to MAPPED-ADDRESS": 8 octets for
            // IPv4, 20 for IPv6. `MappedAddress::read_value` checks both the
            // family and the length that family implies, so no guard here.
            MappedAddress::read_value(buf).map(Attribute::OtherAddress)
        }"""),

    ("""    fn other_address_roundtrip() {
        let a = MappedAddress::from_ipv4(10, 0, 0, 1, 5000);
        let mut value = [0u8; 8];
        a.write_value(&mut value).unwrap();
        assert_eq!(
            parse_attribute_value(AttributeKind::Known(AttrCode::OtherAddress), &value, &TXID).unwrap(),
            Attribute::OtherAddress(a)
        );
        assert_eq!(
            parse_attribute_value(AttributeKind::Known(AttrCode::OtherAddress), &[0u8; 7], &TXID).unwrap_err().kind,
            ErrorKind::MalformedAttribute
        );
    }""",
     """    fn other_address_roundtrip() {
        let a = MappedAddress::from_ipv4(10, 0, 0, 1, 5000);
        let mut value = [0u8; 8];
        a.write_value(&mut value).unwrap();
        assert_eq!(
            parse_attribute_value(AttributeKind::Known(AttrCode::OtherAddress), &value, &TXID).unwrap(),
            Attribute::OtherAddress(a)
        );

        // The IPv6 form is 20 octets. An 8-octet length guard used to reject
        // it, so a peer sending a valid OTHER-ADDRESS over an IPv6 connection
        // would have been answered with a parse failure.
        let v6 = MappedAddress::from_ipv6([0xff; 16], 60000);
        let mut value6 = [0u8; 20];
        v6.write_value(&mut value6).unwrap();
        assert_eq!(
            parse_attribute_value(
                AttributeKind::Known(AttrCode::OtherAddress),
                &value6,
                &TXID,
            )
            .unwrap(),
            Attribute::OtherAddress(v6)
        );

        // Family IPv4 with only 4 octets present: the value is shorter than
        // that family requires.
        let mut bad = [0u8; 4];
        bad[1] = 0x01;
        assert_eq!(
            parse_attribute_value(
                AttributeKind::Known(AttrCode::OtherAddress),
                &bad,
                &TXID,
            )
            .unwrap_err()
            .kind,
            ErrorKind::MalformedAddress
        );
    }"""),

    ("""        assert_eq!(AttrCode::OtherAddress.fixed_len(), Some(8));""",
     """        assert_eq!(AttrCode::OtherAddress.fixed_len(), None);"""),
])

# --- ice.rs: the carrier claimed a family code at octet 8 and a 64-bit field
# --- in octets 0..8. No RFC puts the family there; the attribute is
# --- MAPPED-ADDRESS, with the family at octet 1 and the port at octets 2..4.
patch(r'crates/quickrelay-binding/src/ice.rs', [
    ("""    /// IPv4 (RFC 8445 Section 4.1.1.1, family `0x01`).""",
     """    /// IPv4 (RFC 8489 Section 14.1, family `0x01`)."""),

    ("""/// The `OTHER-ADDRESS` value: the peer's address as it knows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OtherAddress {
    /// The family of `address`.
    pub family: IpFamily,
    /// The attribute body verbatim: the 64-bit field in octets 0..8, the
    /// family code at octet 8 and 7 reserved octets. An IPv4 address sits in
    /// the low 32 bits of that field (octets 4..8), an IPv6 address from
    /// octet 4 on.
    pub address: [u8; 16],
}

/// Read the `OTHER-ADDRESS` value body: the address as the low 64 bits of a
/// 128-bit field, then a family code at octet 8, then 7 reserved octets. An
/// IPv4 address sits in the low 32 bits of that 64-bit field, so in this
/// carrier it occupies the last four address octets. Returns `None` when the
/// family code is not `0x01` or `0x02`.
///
/// Kept a free function rather than a field of [`IceAttributes`] so that
/// `quickrelay-server` can decide, per message, whether to pass the value
/// through; the attribute is optional.
pub fn other_address_from_bytes(bytes: [u8; 16]) -> Option<OtherAddress> {
    let family = match bytes[8] {
        0x01 => IpFamily::V4,
        0x02 => IpFamily::V6,
        _ => return None,
    };
    Some(OtherAddress { family, address: bytes })
}

/// Put an `OTHER-ADDRESS` value back into its 16-octet carrier.
pub fn other_address_to_bytes(other: OtherAddress) -> [u8; 16] {
    let mut bytes = other.address;
    bytes[8] = other.family.code();
    bytes
}

/// The address in `other` as an [`IpAddr`], respecting its family.
pub fn other_address_to_ip_addr(other: OtherAddress) -> Option<IpAddr> {
    match other.family {
        IpFamily::V4 => Some(IpAddr::from(Ipv4Addr::from([
            other.address[4],
            other.address[5],
            other.address[6],
            other.address[7],
        ]))),
        IpFamily::V6 => Some(IpAddr::V6(Ipv6Addr::from(other.address))),
    }
}""",
     """/// The `OTHER-ADDRESS` value, in the layout its defining RFCs give it.
///
/// RFC 5780 Section 7.4 makes OTHER-ADDRESS a rename of RFC 3489's
/// CHANGED-ADDRESS that keeps the same attribute number, and RFC 3489
/// Section 11.2.3 calls that attribute's syntax "identical to MAPPED-ADDRESS".
/// So the value is the MAPPED-ADDRESS body: a zero octet, the family code,
/// the port, then the address -- 8 octets for IPv4 and 20 for IPv6.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OtherAddress {
    /// The family of `address` and `port`.
    pub family: IpFamily,
    /// The port the attribute carries.
    pub port: u16,
    /// The address octets, zero-padded to 16 so an IPv4 value needs no
    /// special case. An IPv4 address sits in the first four octets.
    pub address: [u8; 16],
}

/// Decode an `OTHER-ADDRESS` value. Returns `None` when the leading octet is
/// not zero, the family code is not `0x01` or `0x02`, or the value's length
/// does not match its family -- 8 octets for IPv4, 20 for IPv6.
pub fn other_address_from_value(value: &[u8]) -> Option<OtherAddress> {
    if value.is_empty() || value[0] != 0 {
        return None;
    }
    let (family, octets) = match value.get(1).copied() {
        0x01 => (IpFamily::V4, 4),
        0x02 => (IpFamily::V6, 16),
        _ => return None,
    };
    if value.len() != 4 + octets {
        return None;
    }
    let mut address = [0u8; 16];
    address[..octets].copy_from_slice(&value[4..4 + octets]);
    Some(OtherAddress {
        family,
        port: u16::from_be_bytes([value[2], value[3]]),
        address,
    })
}

/// Encode `other` back into its value: 8 octets for IPv4, 20 for IPv6.
pub fn other_address_to_value(other: &OtherAddress) -> Vec<u8> {
    let octets = match other.family {
        IpFamily::V4 => 4,
        IpFamily::V6 => 16,
    };
    let mut out = vec![0u8; 4 + octets];
    out[1] = other.family.code();
    out[2..4].copy_from_slice(&other.port.to_be_bytes());
    out[4..4 + octets].copy_from_slice(&other.address[..octets]);
    out
}

/// The address in `other` as an [`IpAddr`], respecting its family.
pub fn other_address_to_ip_addr(other: &OtherAddress) -> Option<IpAddr> {
    match other.family {
        IpFamily::V4 => Some(IpAddr::V4(Ipv4Addr::from([
            other.address[0],
            other.address[1],
            other.address[2],
            other.address[3],
        ]))),
        IpFamily::V6 => Some(IpAddr::V6(Ipv6Addr::from(other.address))),
    }
}"""),

    # Tests: fixtures now use real values instead of a 16-octet carrier.
    ("""    fn other_address_must_match_the_peer_family() {
        let other = OtherAddress {
            family: IpFamily::V4,
            address: [0, 0, 0, 0, 10, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0, 0],
        };
        assert_eq!(
            other_address_to_ip_addr(other).unwrap().to_string(),
            "10.0.0.7"
        );""",
     """    fn other_address_must_match_the_peer_family() {
        let other = OtherAddress {
            family: IpFamily::V4,
            port: 50000,
            address: [10, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        };
        assert_eq!(
            other_address_to_ip_addr(&other).unwrap().to_string(),
            "10.0.0.7"
        );
        // Decode -> encode is the identity, in both families.
        let ipv4 = [0x00u8, 0x01, 0xC3, 0x50, 10, 0, 0, 7];
        assert_eq!(
            other_address_to_value(&other_address_from_value(&ipv4).unwrap()),
            &ipv4[..]
        );"""),

    ("""    fn other_address_rejects_an_unknown_family_code() {
        let mut bytes = [0u8; 16];
        bytes[4..8].copy_from_slice(&[10, 0, 0, 7]);
        bytes[8] = 0x03;
        assert!(other_address_from_bytes(bytes).is_none());

        bytes[8] = 0x01;
        let other = other_address_from_bytes(bytes).unwrap();
        assert_eq!(other.family, IpFamily::V4);
        assert_eq!(other_address_to_bytes(other), bytes);
    }""",
     """    fn other_address_rejects_a_value_its_family_does_not_fit() {
        // A value is 8 octets for IPv4 and 20 for IPv6; the family code
        // decides which, and anything else is neither.
        let ipv6: [u8; 20] = [
            0x00, 0x02, 0xC3, 0x50, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        ];
        assert_eq!(
            other_address_to_value(&other_address_from_value(&ipv6).unwrap()),
            &ipv6[..]
        );
        assert_eq!(
            other_address_from_value(&ipv6).unwrap().family,
            IpFamily::V6
        );

        // Family code 0x03 is not a family.
        assert!(other_address_from_value(&[0x00, 0x03, 0, 0, 0, 0, 0, 0]).is_none());
        // The leading octet must be zero.
        assert!(other_address_from_value(&[0x01, 0x01, 0, 0, 0, 0, 0, 0]).is_none());
        // An IPv6 family code with an IPv4-length value.
        assert!(other_address_from_value(&[0x00, 0x02, 0, 0, 0, 0, 0, 0]).is_none());
    }"""),
])

# --- decision.rs: fixtures move to the value form.
patch(r'crates/quickrelay-binding/src/decision.rs', [
    ("""        other_address_from_bytes, validate_other_address, IceAttributes, IceRole, IceTiebreaker,
        IceValidation, IpFamily,""",
     """        other_address_from_value, validate_other_address, IceAttributes, IceRole, IceTiebreaker,
        IceValidation, IpFamily, OtherAddress,"""),
    ("""            other_address: Some(other_address_from_bytes([
                0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00,
            ])
            .expect("family code 0x02 is valid")),""",
     """            other_address: other_value(IpFamily::V6, [0xff; 16], 50000)
                .expect("family code 0x02 is valid"),"""),
    ("""            other_address: Some(other_address_from_bytes([
                0, 0, 0, 0, 10, 0, 0, 7, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            ])
            .expect("family code 0x01 is valid")),""",
     """            other_address: other_value(IpFamily::V4, [10, 0, 0, 7, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0], 50000)
                .expect("family code 0x01 is valid"),"""),
    ("""            other_address: Some(other_address_from_bytes([
                0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00,
            ])
            .unwrap()),""",
     """            other_address: other_value(IpFamily::V6, [0xff; 16], 50000).unwrap(),"""),
    ("""        let mut other_bytes = [0u8; 16];
        other_bytes[4..8].copy_from_slice(&[10, 0, 0, 7]);
        other_bytes[8] = 0x01;
        let other = other_address_from_bytes(other_bytes).unwrap();""",
     """        let other = other_value(IpFamily::V4, [10, 0, 0, 7, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0], 50000)
            .unwrap();"""),
    # The helper the fixtures now go through.
    ("""    #[test]
    fn an_other_address_family_mismatch_is_bad_request() {""",
     """    /// Build an `OTHER-ADDRESS` value in the on-wire layout: a zero octet,
    /// the family code, the port, then the address.
    fn other_value(family: IpFamily, address: [u8; 16], port: u16) -> Option<OtherAddress> {
        let octets = match family {
            IpFamily::V4 => 4,
            IpFamily::V6 => 16,
        };
        let mut value = vec![0u8; 4 + octets];
        value[1] = family.code();
        value[2..4].copy_from_slice(&port.to_be_bytes());
        value[4..4 + octets].copy_from_slice(&address[..octets]);
        other_address_from_value(&value)
    }

    #[test]
    fn an_other_address_family_mismatch_is_bad_request() {"""),
])

# --- binding_chain.rs: the extractor no longer has to re-seat the address.
patch(r'crates/quickrelay-server/src/binding_chain.rs', [
    ("""/// caller knows. Returns `None` when the body is not an 8-octet address with a
/// recognised family code, so a peer that sends a truncated attribute is
/// answered 420 rather than 400: the family question is unanswerable.""",
     """/// OTHER-ADDRESS carries the MAPPED-ADDRESS layout (RFC 5780 Section 7.4,
/// RFC 3489 Section 11.2.3), so the parsed value maps onto the decision's
/// carrier field for field. Returns `None` when the peer sent none: the
/// attribute is optional, so its absence is not an error."""),
    ("""    match addr.family {
        protocol::AddressFamily::Ipv4 => Some(binding::OtherAddress {
            family: binding::IpFamily::V4,
            address: {
                // MAPPED-ADDRESS keeps the IPv4 address in the low 4 octets
                // of its 16-octet carrier, but OTHER-ADDRESS places it in
                // the low 32 bits of a 64-bit field: octets 4..8.
                let mut a = [0u8; 16];
                a[4..8].copy_from_slice(&addr.ip[..4]);
                a
            },
        }),
        protocol::AddressFamily::Ipv6 => Some(binding::OtherAddress {
            family: binding::IpFamily::V6,
            address: addr.ip,
        }),
    }
}""",
     """    Some(binding::OtherAddress {
        family: match addr.family {
            protocol::AddressFamily::Ipv4 => binding::IpFamily::V4,
            protocol::AddressFamily::Ipv6 => binding::IpFamily::V6,
        },
        port: addr.port,
        address: addr.ip,
    })
}"""),
    ("""    /// An `OTHER-ADDRESS` on the IPv4 side of a 16-octet carrier: the address
    /// sits in the low 32 bits of the 64-bit field (octets 4..8) and the
    /// family code at octet 8.""",
     """    /// An `OTHER-ADDRESS`, which carries the MAPPED-ADDRESS layout: an IPv4
    /// address sits in the first four address octets, an IPv6 one in all
    /// sixteen."""),
    ("""            protocol::MappedAddress::from_ipv4(
                address[4],
                address[5],
                address[6],
                address[7],
                port,
            )""",
     """            protocol::MappedAddress::from_ipv4(
                address[0],
                address[1],
                address[2],
                address[3],
                port,
            )"""),
    ("""        let other = other_addr(
            true,
            [0, 0, 0, 0, 10, 0, 0, 7, 0x01, 0, 0, 0, 0, 0, 0, 0],
            50000,
        );""",
     """        let other = other_addr(true, [10, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 50000);"""),
])

# --- ice_tcp_loopback.rs: same fixture move.
patch(r'crates/quickrelay-binding/tests/ice_tcp_loopback.rs', [
    ("""    let mut bytes = [0u8; 16];
    // The IPv4 form places the 32-bit address in the low 32 bits of the
    // 64-bit field, so octets 4..8; the family code sits at octet 8.
    bytes[4..8].copy_from_slice(&[10, 0, 0, 7]);
    bytes[8] = 0x01;
    let other = binding::ice::other_address_from_bytes(bytes).unwrap();""",
     """    // OTHER-ADDRESS carries the MAPPED-ADDRESS layout (RFC 5780 Section 7.4,
    // RFC 3489 Section 11.2.3): a zero octet, the family code, the port,
    // then the address.
    let other = binding::ice::other_address_from_value(&[0x00, 0x01, 0xC3, 0x50, 10, 0, 0, 7])
        .unwrap();"""),
    ("""        binding::ice::other_address_to_ip_addr(other).unwrap().is_ipv4()""",
     """        binding::ice::other_address_to_ip_addr(&other).unwrap().is_ipv4()"""),
])
print('done')
