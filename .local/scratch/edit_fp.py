def load(p):
    return open(p, encoding='utf-8').read()


def save(p, t):
    open(p, 'w', encoding='utf-8', newline='\n').write(t)


def rep(t, a, b, n=1):
    c = t.count(a)
    assert c == n, (c, a[:110])
    return t.replace(a, b)


p = r'crates/quickrelay-protocol/src/fingerprint.rs'
t = load(p)

rep(t,
    """        let mut msg3 = RFC5769_2_2;
        msg3[77] ^= 0x80;""",
    """        let mut msg3 = RFC5769_2_2;
        msg3[77] ^= 0x80;""")

rep(t,
    """        let mut msg = RFC5769_2_2;
        msg[2..4].fill(0);
        assert_eq!(verify(&msg, 72).unwrap_err().kind, ErrorKind::FingerprintMismatch);""",
    """        let mut msg = RFC5769_2_2;
        msg[2..4].fill(0);
        assert_eq!(verify(&msg, 72).unwrap_err().kind, ErrorKind::LengthMismatch);
        let mut msg2 = RFC5769_2_2;
        msg2[2..4].fill(0);
        assert_eq!(compute(&mut msg2, 72).unwrap_err().kind, ErrorKind::LengthMismatch);""")

rep(t,
    """        let short = [0u8; 12];
        assert_eq!(verify(&short, 0).unwrap_err().kind, ErrorKind::MalformedAttribute);
        assert_eq!(compute(&mut [0u8; 12], 0).unwrap_err().kind, ErrorKind::TooShort);
        let mut msg = RFC5769_2_2;
        msg[3] = 0x3d;
        assert_eq!(verify(&msg, 72).unwrap_err().kind, ErrorKind::FingerprintMismatch);
        assert_eq!(compute(&mut msg, 72).unwrap_err().kind, ErrorKind::LengthMismatch);""",
    """        let short = [0u8; 12];
        assert_eq!(verify(&short, 0).unwrap_err().kind, ErrorKind::TooShort);
        assert_eq!(compute(&mut [0u8; 12], 0).unwrap_err().kind, ErrorKind::TooShort);
        // A 20-octet datagram has a header but no FINGERPRINT attribute yet.
        assert_eq!(verify(&[0u8; 20], 0).unwrap_err().kind, ErrorKind::MalformedAttribute);
        assert_eq!(compute(&mut [0u8; 20], 0).unwrap_err().kind, ErrorKind::MalformedAttribute);
        // A too-large length field fails before the CRC is compared.
        let mut msg = RFC5769_2_2;
        msg[3] = 0x3d;
        assert_eq!(verify(&msg, 72).unwrap_err().kind, ErrorKind::LengthMismatch);
        assert_eq!(compute(&mut msg, 72).unwrap_err().kind, ErrorKind::LengthMismatch);
        // A too-small length field fails the same way.
        let mut msg2 = RFC5769_2_2;
        msg2[3] = 0x3b;
        assert_eq!(verify(&msg2, 72).unwrap_err().kind, ErrorKind::LengthMismatch);""")

save(p, t)
print('fingerprint.rs patched')
