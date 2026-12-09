def load(p):
    return open(p, encoding='utf-8').read()


def save(p, t):
    open(p, 'w', encoding='utf-8', newline='\n').write(t)


def rep(t, a, b, n=1):
    c = t.count(a)
    assert c == n, (c, a[:110])
    return t.replace(a, b)


# ---------------- integrity.rs ----------------
p = r'crates/quickrelay-protocol/src/integrity.rs'
t = load(p)
if "[0usize, 3, 20, 40, 75]" in t:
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
print('integrity.rs ok')

# ---------------- attribute.rs ----------------
p = r'crates/quickrelay-protocol/src/attribute.rs'
t = load(p)
if 'assert_eq!(out.len(), 24, "an 8-octet value adds no pad either");' in t:
    rep(t,
        """        emit_attribute(
            &mut out,
            AttributeKind::Known(AttrCode::XorMappedAddress),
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
print('attribute.rs ok')
