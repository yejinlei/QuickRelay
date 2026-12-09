def load(p):
    return open(p, encoding='utf-8').read()


def save(p, t):
    open(p, 'w', encoding='utf-8', newline='\n').write(t)


def rep(t, a, b, n=1):
    c = t.count(a)
    assert c == n, (c, a[:110])
    return t.replace(a, b)


p = r'crates/quickrelay-protocol/src/message.rs'
t = load(p)

# --- RFC 5769 offsets: 20 header octets are part of the datagram ---
rep(t, "integrity_off(&RFC5769_2_1).unwrap().off, 80", "integrity_off(&RFC5769_2_1).unwrap().off, 76")
rep(t, "fingerprint_off(&RFC5769_2_1), Some(104)", "fingerprint_off(&RFC5769_2_1), Some(100)")
rep(t, "fingerprint_off(&RFC5769_2_2), Some(64)", "fingerprint_off(&RFC5769_2_2), Some(72)")
rep(t, "fingerprint_off(&RFC5769_2_3), Some(76)", "fingerprint_off(&RFC5769_2_3), Some(84)")
rep(t, "msg.fingerprint_offset(), Some(64)", "msg.fingerprint_offset(), Some(72)")
rep(t, "msg.fingerprint_offset(), Some(76)", "msg.fingerprint_offset(), Some(84)")
rep(t, "fingerprint_off(&buf) == Some(76)", "fingerprint_off(&buf) == Some(84)")
rep(t, "assert!(verify_fp(&buf, 76).is_ok());", "assert!(verify_fp(&buf, 84).is_ok());")

# --- §2.1 MESSAGE-INTEGRITY tail: RFC 5769 Appendix A prints "c1 b5 71 a2" ---
rep(t, "0xc1, 0x17, 0x57, 0x1a", "0xc1, 0xb5, 0x71, 0xa2")

# --- §2.3: SOFTWARE is a real attribute, so the message carries 4 attributes ---
rep(t,
    """        assert_eq!(msg.len(), 3);
        assert!(!msg.is_empty());
        assert_eq!(msg.get(0), Some(&Attribute::XorMappedAddress(MappedAddress::from_ipv6(
            [
                0x20, 0x01, 0x0d, 0xb8, 0x12, 0x34, 0x56, 0x78, 0x00, 0x11, 0x22, 0x33, 0x44,
                0x55, 0x66, 0x77
            ],
            32853
        ))));
        assert_eq!(msg.xor_mapped_address().unwrap().port, 32853);
        assert_eq!(
            msg.xor_mapped_address().unwrap().ipv6(),
            Some([
                0x20, 0x01, 0x0d, 0xb8, 0x12, 0x34, 0x56, 0x78, 0x00, 0x11, 0x22, 0x33, 0x44,
                0x55, 0x66, 0x77
            ])
        );
        assert!(msg.xor_mapped_address().unwrap().ipv4().is_none());
        assert!(msg.xor_relayed_address().is_none());
        assert_eq!(
            msg.get(1),
            Some(&Attribute::MessageIntegrity([
                0xa3, 0x82, 0x95, 0x4e, 0x4b, 0x67, 0xbf, 0x11, 0x78, 0x4c, 0x97, 0xc8, 0x29,
                0x2c, 0x27, 0x5b, 0xfe, 0x3e, 0xd4, 0x01
            ]))
        );
        assert_eq!(msg.get(2), Some(&Attribute::Fingerprint(0xc8fb_0b4c)));
        assert!(msg.get(3).is_none());
        assert!(msg.get(0).unwrap().needs_txid());
        assert!(!msg.get(1).unwrap().needs_txid());""",
    """        assert_eq!(msg.len(), 4);
        assert!(!msg.is_empty());
        assert_eq!(msg.get(0), Some(&Attribute::Software("test vector".to_string())));
        assert_eq!(msg.software(), Some("test vector"));
        assert_eq!(msg.get(1), Some(&Attribute::XorMappedAddress(MappedAddress::from_ipv6(
            [
                0x20, 0x01, 0x0d, 0xb8, 0x12, 0x34, 0x56, 0x78, 0x00, 0x11, 0x22, 0x33, 0x44,
                0x55, 0x66, 0x77
            ],
            32853
        ))));
        assert_eq!(msg.xor_mapped_address().unwrap().port, 32853);
        assert_eq!(
            msg.xor_mapped_address().unwrap().ipv6(),
            Some([
                0x20, 0x01, 0x0d, 0xb8, 0x12, 0x34, 0x56, 0x78, 0x00, 0x11, 0x22, 0x33, 0x44,
                0x55, 0x66, 0x77
            ])
        );
        assert!(msg.xor_mapped_address().unwrap().ipv4().is_none());
        assert!(msg.xor_relayed_address().is_none());
        assert_eq!(
            msg.get(2),
            Some(&Attribute::MessageIntegrity([
                0xa3, 0x82, 0x95, 0x4e, 0x4b, 0xe6, 0x7b, 0xf1, 0x17, 0x84, 0xc9, 0x7c, 0x82,
                0x92, 0xc2, 0x75, 0xbf, 0xe3, 0xed, 0x41
            ]))
        );
        assert_eq!(msg.get(3), Some(&Attribute::Fingerprint(0xc8fb_0b4c)));
        assert!(msg.get(4).is_none());
        assert!(!msg.get(0).unwrap().needs_txid());
        assert!(msg.get(1).unwrap().needs_txid());""")

# --- §2.4 long-term key: MD5("マトリックス:example.org:TheMatrIX") = ...11d2dab2a9 ---
rep(t, "0x8e, 0x31, 0x29, 0x11, 0x2d,\n                0xda, 0xb2, 0xa9",
    "0x8e, 0x31, 0x29, 0x11, 0xd2,\n                0xda, 0xb2, 0xa9")

# --- §2.2 header: message_length is 0x3c = 60, not 80 ---
rep(t, 'assert!(format!("{h:?}").contains("80"));',
    'assert!(format!("{h:?}").contains("60"), "Debug prints message_length 0x3c = 60");')

# --- 8 body attributes + MESSAGE-INTEGRITY + FINGERPRINT = 10 parsed attributes ---
rep(t, "assert!(msg.get(8).unwrap().needs_txid());", "assert!(msg.get(9).unwrap().needs_txid());")

# --- the username length field is at octets 22..24, not 24 ---
rep(t,
    """        bad[24] = 0x10;
        assert!(matches!(""",
    """        bad[22] = 0x10;
        bad[23] = 0x08;
        assert!(matches!(""")

# --- the SHA-256 rewrite targets the final attribute header, 4 octets from the end ---
t = rep(t, "bad[tail - 8] = 0x1c;\n        bad[tail - 7] = 0x00;\n        bad[tail - 6] = 0x00;\n        bad[tail - 5] = 0x03;",
    "bad[tail - 4] = 0x1c;\n        bad[tail - 3] = 0x00;\n        bad[tail - 2] = 0x00;\n        bad[tail - 1] = 0x03;", 1)
t = rep(t, "bad2[tail2 - 8] = 0x1c;\n        bad2[tail2 - 7] = 0x00;\n        bad2[tail2 - 6] = 0x00;\n        bad2[tail2 - 5] = 0x05;",
    "bad2[tail2 - 4] = 0x1c;\n        bad2[tail2 - 3] = 0x00;\n        bad2[tail2 - 2] = 0x00;\n        bad2[tail2 - 1] = 0x05;", 1)

# --- a Binding (method 0x001) error response is 0x0111 ---
rep(t, "assert_eq!(reply.bits(), 0x0110);", "assert_eq!(reply.bits(), 0x0111);")

# --- the trailing-octets fixture needs its 3 pad octets or the length field is wrong ---
rep(t,
    """        body.extend_from_slice(&trailing);
        let datagram = build_datagram(0x0000, t, &body, None, false);""",
    """        body.extend_from_slice(&trailing);
        body.extend_from_slice(&[0u8; 3]);
        let datagram = build_datagram(0x0000, t, &body, None, false);""")

# --- +4 keeps the declared length consistent; +8 makes it over-declared ---
rep(t, "let bumped = bad[LENGTH_OFFSET + 1] + 4;", "let bumped = bad[LENGTH_OFFSET + 1] + 8;")

# --- a comprehension-optional attribute is still an attribute ---
rep(t,
    """        assert_eq!(msg.len(), 1);
        assert!(!msg.is_empty());
        assert_eq!(msg.get(0), Some(&Attribute::Username("evtj:h6vY".to_string())));
        assert!(msg.get(1).is_none());""",
    """        assert_eq!(msg.len(), 2);
        assert!(!msg.is_empty());
        assert_eq!(
            msg.get(0),
            Some(&Attribute::Unknown {
                kind: 0x8005,
                value: vec![0xde, 0xad, 0xbe, 0xef]
            })
        );
        assert_eq!(msg.get(1), Some(&Attribute::Username("evtj:h6vY".to_string())));
        assert!(msg.get(2).is_none());""")

# --- fp_off is relative to the datagram start, not to the body start ---
rep(t,
    """        let fp_off = datagram.len() - 20;
        let err = parse(&datagram).unwrap_err();
        assert_eq!(err.kind, ErrorKind::FingerprintNotLast);
        assert_eq!(err.attribute, Some(FINGERPRINT_CODE));
        assert!(err.to_string().contains("0x8028"));
        assert!(format!("{err:?}").contains("FingerprintNotLast"));
        assert!(fp_off == 32);""",
    """        // The FINGERPRINT header sits at datagram offset 40, not 32: it is
        // body offset 20 plus the 20-octet header.
        let fp_off = datagram.len() - 20;
        assert_eq!(fp_off, 40);
        assert_eq!(datagram.len(), 52);
        let err = parse(&datagram).unwrap_err();
        assert_eq!(err.kind, ErrorKind::FingerprintNotLast);
        assert_eq!(err.attribute, Some(FINGERPRINT_CODE));
        assert!(err.to_string().contains("0x8028"));
        assert!(format!("{err:?}").contains("FingerprintNotLast"));""")

save(p, t)
print('message.rs patched')
