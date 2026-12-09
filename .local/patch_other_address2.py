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
    ("""                address[4],
                address[5],
                address[6],
                address[7],
                port,""",
     """                address[0],
                address[1],
                address[2],
                address[3],
                port,"""),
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
