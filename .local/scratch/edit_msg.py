def load(p):
    return open(p, encoding='utf-8').read()


def save(p, t):
    open(p, 'w', encoding='utf-8', newline='\n').write(t)


def rep(t, a, b, n=1):
    c = t.count(a)
    assert c == n, (c, a[:110])
    return t.replace(a, b)


# ---------------- message.rs ----------------
p = r'crates/quickrelay-protocol/src/message.rs'
t = load(p)

# --- RFC 5769 offsets: the attribute list is 20 + body + trailers, header included ---
rep(t, "integrity_off(&RFC5769_2_1).unwrap().off, 80", "integrity_off(&RFC5769_2_1).unwrap().off, 76")
rep(t, "fingerprint_off(&RFC5769_2_1), Some(104)", "fingerprint_off(&RFC5769_2_1), Some(100)")
rep(t, "fingerprint_off(&RFC5769_2_2), Some(64)", "fingerprint_off(&RFC5769_2_2), Some(72)")
rep(t, "fingerprint_off(&RFC5769_2_3), Some(76)", "fingerprint_off(&RFC5769_2_3), Some(84)")

# --- §2.1 MESSAGE-INTEGRITY tail: RFC 5769 prints "c1 b5 71 a2" ---
rep(t, "0xc1, 0x17, 0x57, 0x1a", "0xc1, 0xb5, 0x71, 0xa2")

# --- §2.2 fingerprint offset ---
rep(t, "msg.fingerprint_offset(), Some(64)", "msg.fingerprint_offset(), Some(72)")
t = rep(t, "verify_fp(&buf, 64)", "verify_fp(&buf, 72)", 3)

# --- §2.3: SOFTWARE is a real attribute, so the message has 4 attributes ---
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
# --- §2.4 long-term key: MD5("マトリックス:example.org:TheMatrIX") ---
rep(t, "0x8e, 0x31, 0x29, 0x11, 0x2d,\n                0xda, 0xb2, 0xa9",
    "0x8e, 0x31, 0x29, 0x11, 0xd2,\n                0xda, 0xb2, 0xa9")

# --- Header::parse of §2.2: message_length is 0x3c = 60, not 80 ---
rep(t, 'assert!(format!("{h:?}").contains("80"));',
    'assert!(format!("{h:?}").contains("60"), "Debug prints message_length 0x3c = 60");')

# --- the round trip has 10 parsed attributes: 8 body + MESSAGE-INTEGRITY + FINGERPRINT ---
rep(t, "assert!(msg.get(8).unwrap().needs_txid());", "assert!(msg.get(9).unwrap().needs_txid());")

# --- a 16-decided-length USERNAME at 20 occupies octets 24..36, so octet 22 is the length ---
rep(t,
    """        bad[24] = 0x10;
        assert!(matches!(""",
    """        bad[22] = 0x10;
        bad[23] = 0x08;
        assert!(matches!(""")

# --- the SHA-256 rewrite targets the last attribute header (4 octets from the end) ---
t = rep(t, "bad[tail - 8] = 0x1c;\n        bad[tail - 7] = 0x00;\n        bad[tail - 6] = 0x00;\n        bad[tail - 5] = 0x03;",
    "bad[tail - 4] = 0x1c;\n        bad[tail - 3] = 0x00;\n        bad[tail - 2] = 0x00;\n        bad[tail - 1] = 0x03;", 1)
t = rep(t, "bad2[tail2 - 8] = 0x1c;\n        bad2[tail2 - 7] = 0x00;\n        bad2[tail2 - 6] = 0x00;\n        bad2[tail2 - 5] = 0x05;",
    "bad2[tail2 - 4] = 0x1c;\n        bad2[tail2 - 3] = 0x00;\n        bad2[tail2 - 2] = 0x00;\n        bad2[tail2 - 1] = 0x05;", 1)

# --- Binding (method 0x001) error response is 0x0111 ---
rep(t, "assert_eq!(reply.bits(), 0x0110);", "assert_eq!(reply.bits(), 0x0111);")

# --- the trailing-octets fixture needs its 3 pad octets, or the header length is wrong ---
rep(t,
    """        body.extend_from_slice(&trailing);
        let datagram = build_datagram(0x0000, t, &body, None, false);""",
    """        body.extend_from_slice(&trailing);
        body.extend_from_slice(&[0u8; 3]);
        let datagram = build_datagram(0x0000, t, &body, None, false);""")

# --- +4 to a 16-octet length keeps the datagram consistent; +8 makes it over-declared ---
rep(t, "let bumped = bad[LENGTH_OFFSET + 1] + 4;", "let bumped = bad[LENGTH_OFFSET + 1] + 8;")

# --- a comprehension-optional attribute counts in Message::attributes ---
rep(t,
    """        assert_eq!(msg.len(), 1);
        assert!(!msg.is_empty());
        assert_eq!(msg.get(0), Some(&Attribute::Username("evtj:h6vY".to_string())));
        assert!(msg.get(1).is_none());""",
    """        assert_eq!(msg.len(), 2);
        assert!(!msg.is_empty());
        assert_eq!(msg.get(0), Some(&Attribute::Unknown { kind: 0x8005, value: vec![0xde, 0xad, 0xbe, 0xef] }));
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
    """        // The FINGERPRINT header starts at body offset 20, i.e. datagram offset 40.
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

# ---------------- fingerprint.rs ----------------
p = r'crates/quickrelay-protocol/src/fingerprint.rs'
t = load(p)
rep(t,
    """        let mut msg = RFC5769_2_2;
        msg[73] ^= 0x01;
        assert_eq!(verify(&msg, 72).unwrap_err().kind, ErrorKind::FingerprintMismatch);
        let mut msg2 = RFC5769_2_2;
        msg2[0] = 0x02;
        assert_eq!(verify(&msg2, 72).unwrap_err().kind, ErrorKind::FingerprintMismatch);
        let mut msg3 = RFC5769_2_2;
        msg3[77] ^= 0x80;
        assert_eq!(verify(&msg3, 72).unwrap_err().kind, ErrorKind::FingerprintMismatch);""",
    """        // The first 16 octets of the stored value.
        let mut msg = RFC5769_2_2;
        msg[73] ^= 0x01;
        assert_eq!(verify(&msg, 72).unwrap_err().kind, ErrorKind::FingerprintMismatch);
        // The message type, which the prefix covers.
        let mut msg2 = RFC5769_2_2;
        msg2[0] = 0x02;
        assert_eq!(verify(&msg2, 72).unwrap_err().kind, ErrorKind::FingerprintMismatch);
        // The last octet of the stored value, on a fresh copy.
        let mut msg3 = RFC5769_2_2;
        msg3[77] ^= 0x80;
        assert_eq!(verify(&msg3, 72).unwrap_err().kind, ErrorKind::FingerprintMismatch);""")
rep(t,
    """        // Zeroing the length field — the MESSAGE-INTEGRITY rule — breaks the
        // check, which proves the two rules are different.
        let mut msg = RFC5769_2_2;
        msg[2..4].fill(0);
        assert_eq!(verify(&msg, 72).unwrap_err().kind, ErrorKind::FingerprintMismatch);""",
    """        // Zeroing the length field — the MESSAGE-INTEGRITY rule — breaks the
        // check, which proves the two rules are different. A zeroed length
        // field means the datagram no longer matches its own declaration, so
        // it is reported as a length mismatch rather than a CRC mismatch.
        let mut msg = RFC5769_2_2;
        msg[2..4].fill(0);
        assert_eq!(verify(&msg, 72).unwrap_err().kind, ErrorKind::LengthMismatch);
        // With the length field left intact, a changed prefix fails as a CRC
        // mismatch instead: that is the case that proves the field is covered.
        let mut msg2 = RFC5769_2_2;
        msg2[30] ^= 0x01;
        assert_eq!(verify(&msg2, 72).unwrap_err().kind, ErrorKind::FingerprintMismatch);""")
rep(t,
    """        let short = [0u8; 12];
        assert_eq!(verify(&short, 0).unwrap_err().kind, ErrorKind::MalformedAttribute);
        assert_eq!(compute(&mut [0u8; 12], 0).unwrap_err().kind, ErrorKind::TooShort);""",
    """        let short = [0u8; 12];
        assert_eq!(verify(&short, 0).unwrap_err().kind, ErrorKind::TooShort);
        assert_eq!(compute(&mut short, 0).unwrap_err().kind, ErrorKind::TooShort);
        // Twelve octets is longer than the header, but the FINGERPRINT header
        // still does not fit, so it is a malformed attribute, not TooShort.
        assert_eq!(verify(&short, 4).unwrap_err().kind, ErrorKind::MalformedAttribute);
        assert_eq!(compute(&mut [0u8; 12], 4).unwrap_err().kind, ErrorKind::MalformedAttribute);""")
save(p, t)
print('fingerprint.rs patched')

# ---------------- integrity.rs ----------------
p = r'crates/quickrelay-protocol/src/integrity.rs'
t = load(p)
rep(t,
    """        // A one-octet difference anywhere in the message fails.
        for at in [0usize, 3, 20, 40, 75] {
            let mut msg = RFC5769_2_1;
            msg[at] ^= 0x01;
            if at >= loc.off + 4 {
                continue;
            }
            assert_eq!(
                verify(&msg, loc.off, IntegrityAlgorithm::Sha1, SECRET).unwrap_err().kind,
                ErrorKind::MessageIntegrityMismatch,
                "octet {at}"
            );
        }""",
    """        // A one-octet difference anywhere in the MAC input fails. Octets of the
        // MESSAGE-INTEGRITY value itself are excluded, so they are not tested
        // here — `integrity_must_exclude_its_own_attribute` covers that.
        for at in [0usize, 20, 40, 75] {
            let mut msg = RFC5769_2_1;
            msg[at] ^= 0x01;
            assert_eq!(
                verify(&msg, loc.off, IntegrityAlgorithm::Sha1, SECRET).unwrap_err().kind,
                ErrorKind::MessageIntegrityMismatch,
                "octet {at}"
            );
        }
        // The message-length field is covered too.
        let mut msg = RFC5769_2_1;
        msg[2] ^= 0x01;
        assert_eq!(
            verify(&msg, loc.off, IntegrityAlgorithm::Sha1, SECRET).unwrap_err().kind,
            ErrorKind::MessageIntegrityMismatch
        );""")
save(p, t)
print('integrity.rs patched')

# ---------------- attribute.rs ----------------
p = r'crates/quickrelay-protocol/src/attribute.rs'
t = load(p)
rep(t,
    """        emit_attribute(&mut out, AttributeKind::Known(AttrCode::XorMappedAddress),
            &[0, 1, 2, 3, 4, 5, 6, 7],
        )
        .unwrap();
        assert_eq!(out.len(), 24, "an 8-octet value adds no pad either");""",
    """        emit_attribute(
            &mut out,
            AttributeKind::Known(AttrCode::XorMappedAddress),
            &[0, 1, 2, 3, 4, 5, 6, 7, 8],
        )
        .unwrap();
        assert_eq!(out.len(), 28, "a 9-octet value needs 3 pad octets");""")
rep(t, "AttributeKind::Known(AttrCode::ResponsePort), &[0x0d, 0x8e], &TXID",
    "AttributeKind::Known(AttrCode::ResponsePort), &[0x0d, 0xba], &TXID")
save(p, t)
print('attribute.rs patched')
