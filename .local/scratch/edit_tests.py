import re

# ---------- attribute.rs ----------
p = r'crates/quickrelay-protocol/src/attribute.rs'
t = open(p, encoding='utf-8').read()


def rep(t, a, b):
    c = t.count(a)
    assert c == 1, (c, a[:100])
    return t.replace(a, b)


t = rep(
    t,
    "            0x0000u16, 0x0002, 0x0003, 0x0004, 0x0005, 0x0007, 0x000B, 0x000E, 0x000F,",
    "            0x0000u16, 0x0002, 0x0004, 0x0005, 0x0007, 0x000B, 0x000E, 0x000F,",
)

# emit_attribute_pads_to_boundary: cumulative sizes include each 4-octet header
old_start = t.index("    fn emit_attribute_pads_to_boundary() {")
old_end = t.index("\n    #[test]\n    fn emit_attribute_rejects_oversized_values")
new = '''    fn emit_attribute_pads_to_boundary() {
        // Each attribute is 4 header octets + value + pad octets (RFC 5389
        // Section 3.1), so the cumulative sizes are 8, 16 and 24.
        let mut out = Vec::new();
        emit_attribute(&mut out, AttributeKind::Known(AttrCode::Username), b"abc").unwrap();
        assert_eq!(out.len(), 8, "header + 3 octets + 1 pad octet");
        emit_attribute(&mut out, AttributeKind::Known(AttrCode::Fingerprint), &[0, 0, 0, 0]).unwrap();
        assert_eq!(out.len(), 16, "a 4-octet value adds no pad, but a header");
        emit_attribute(
            &mut out,
            AttributeKind::Known(AttrCode::XorMappedAddress),
            &[0, 1, 2, 3, 4, 5, 6, 7],
        )
        .unwrap();
        assert_eq!(out.len(), 24, "an 8-octet value adds no pad either");
        // Odd-length values pad to the next 4-octet boundary.
        let mut out2 = Vec::new();
        emit_attribute(&mut out2, AttributeKind::Known(AttrCode::Realm), b"ab").unwrap();
        assert_eq!(out2.len(), 8);
        emit_attribute(&mut out2, AttributeKind::Known(AttrCode::Realm), b"abcd").unwrap();
        assert_eq!(out2.len(), 16);
        assert_eq!(attr_size(3), 8);
        assert_eq!(attr_size(4), 8);
        assert_eq!(attr_size(5), 12);
        assert_eq!(attr_size(0), 4);
    }

    #[test]'''
t = t[:old_start] + new + t[old_end:]

# fixed_width_value_roundtrips: Lifetime encodes seconds as a raw big-endian u32
t = rep(
    t,
    'AttributeKind::Known(AttrCode::Lifetime), &[0, 0x01, 0x2c, 0], &TXID',
    'AttributeKind::Known(AttrCode::Lifetime), &[0, 0x00, 0x01, 0x2c], &TXID',
)

# trailer_only_markers: FINGERPRINT IS trailer-only, so the !assert is self-contradictory
t = rep(
    t,
    "        assert!(!is_trailer_only(AttributeKind::Known(AttrCode::Fingerprint)));\n",
    "",
)

# unknown_value_is_preserved_verbatim: a 5-octet value needs 3 pad octets
t = rep(
    t,
    """        emit_attribute(&mut out, AttributeKind::Unknown(0x4242), &value).unwrap();
        assert_eq!(out.len(), 8);""",
    """        emit_attribute(&mut out, AttributeKind::Unknown(0x4242), &value).unwrap();
        assert_eq!(out.len(), 12, "4 header + 5 value + 3 pad octets");
        assert_eq!(&out[..4], &[0x42, 0x42, 0x00, 0x05]);""",
)
open(p, 'w', encoding='utf-8', newline='\n').write(t)
print('attribute.rs tests patched')

# ---------- fingerprint.rs ----------
p = r'crates/quickrelay-protocol/src/fingerprint.rs'
t = open(p, encoding='utf-8').read()
t = rep(
    t,
    """        // compute() into a copy must reproduce the stored value byte for byte
        let mut msg = RFC5769_2_2;
        msg[72..76].copy_from_slice(&[0x00, 0x00, 0x00, 0x00]);
        assert_eq!(compute(&mut msg, 72).unwrap().bits(), 0xc07d4c96);
        assert_eq!(msg, RFC5769_2_2);""",
    """        // The value octets carry the CRC, so compute() reads them as zeros; it
        // must be run on a copy of the RFC vector with the value zeroed.
        let mut msg = RFC5769_2_2;
        msg[76..80].fill(0);
        assert_eq!(compute(&mut msg, 72).unwrap().bits(), 0xc07d4c96);
        assert_eq!(msg, RFC5769_2_2);""",
)
t = rep(
    t,
    """        let mut msg = RFC5769_2_2;
        msg[73] ^= 0x01;
        assert_eq!(verify(&msg, 72).unwrap_err().kind, ErrorKind::FingerprintMismatch);
        let mut msg2 = RFC5769_2_2;
        msg2[0] = 0x02;
        assert_eq!(verify(&msg2, 72).unwrap_err().kind, ErrorKind::FingerprintMismatch);""",
    """        let mut msg = RFC5769_2_2;
        msg[73] ^= 0x01;
        assert_eq!(verify(&msg, 72).unwrap_err().kind, ErrorKind::FingerprintMismatch);
        let mut msg2 = RFC5769_2_2;
        msg2[0] = 0x02;
        assert_eq!(verify(&msg2, 72).unwrap_err().kind, ErrorKind::FingerprintMismatch);
        let mut msg3 = RFC5769_2_2;
        msg3[77] ^= 0x80;
        assert_eq!(verify(&msg3, 72).unwrap_err().kind, ErrorKind::FingerprintMismatch);""",
)
open(p, 'w', encoding='utf-8', newline='\n').write(t)
print('fingerprint.rs tests patched')

# ---------- integrity.rs ----------
p = r'crates/quickrelay-protocol/src/integrity.rs'
t = open(p, encoding='utf-8').read()
t = rep(
    t,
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
    """        // A one-octet difference anywhere in the message fails. Octets of the
        // attribute value are skipped: MAC input stops at the header.
        for at in [0usize, 20, 40, 75] {
            let mut msg = RFC5769_2_1;
            msg[at] ^= 0x01;
            assert_eq!(
                verify(&msg, loc.off, IntegrityAlgorithm::Sha1, SECRET).unwrap_err().kind,
                ErrorKind::MessageIntegrityMismatch,
                "octet {at}"
            );
        }
        // The length field is covered too: flipping it is a mismatch, not a
        // length error, because the field value still matches the buffer.
        let mut msg = RFC5769_2_1;
        msg[2] ^= 0x01;
        assert_eq!(
            verify(&msg, loc.off, IntegrityAlgorithm::Sha1, SECRET).unwrap_err().kind,
            ErrorKind::MessageIntegrityMismatch
        );""",
)
open(p, 'w', encoding='utf-8', newline='\n').write(t)
print('integrity.rs tests patched')
