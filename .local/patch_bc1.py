import io

p = 'crates/quickrelay-server/src/binding_chain.rs'
s = io.open(p, encoding='utf-8').read()


def R(a, b, label):
    global s
    assert a in s, label
    s = s.replace(a, b, 1)


# --- production fixes -------------------------------------------------------

R("""        match self.udp {
            Some(ref socket) => match parse_peer_addr(raw) {
                Some(dst) => ReplyPath::Udp(socket.try_clone().unwrap_or_else(|_| socket.clone()), dst),
                None => ReplyPath::None,
            },
            None => ReplyPath::None,
        }""",
  """        match self.udp {
            Some(socket) => {
                let Some(dst) = parse_peer_addr(raw) else {
                    return ReplyPath::None;
                };
                match socket.try_clone() {
                    // The sink needs its own handle on the sender: the loop
                    // still owns the original for the next datagram.
                    Ok(clone) => ReplyPath::Udp(clone, Some(dst)),
                    // The sender is broken; there is no path to answer on.
                    Err(_) => ReplyPath::None,
                }
            }
            None => ReplyPath::None,
        }""",
  'reply_path',
)

# --- test fixes -------------------------------------------------------------

R("""    use super::*;

    const TXID: [u8; 12]""",
  """    use super::*;

    use transport::BindingHandler as TBindingHandler;
    use transport::ReplyQueue as TReplyQueue;

    const TXID: [u8; 12]""",
  'test imports',
)

R("""        let v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), 5678);
        let mut raw = [0u8; 6];
        raw[..4].copy_from_slice(&v4.ip().octets());
        raw[4..].copy_from_slice(&v4.port().to_be_bytes());
        assert_eq!(parse_peer_addr(&raw), Some(v4));

        let v6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 1234);
        let mut raw = [0u8; 18];
        raw[..16].copy_from_slice(&v6.ip().octets());
        raw[16..].copy_from_slice(&v6.port().to_be_bytes());
        assert_eq!(parse_peer_addr(&raw), Some(v6));""",
  """        let v4 = Ipv4Addr::new(1, 2, 3, 4);
        let mut raw = [0u8; 6];
        raw[..4].copy_from_slice(&v4.octets());
        raw[4..].copy_from_slice(&5678u16.to_be_bytes());
        assert_eq!(
            parse_peer_addr(&raw),
            Some(SocketAddr::new(IpAddr::V4(v4), 5678))
        );

        let v6 = Ipv6Addr::LOCALHOST;
        let mut raw = [0u8; 18];
        raw[..16].copy_from_slice(&v6.octets());
        raw[16..].copy_from_slice(&1234u16.to_be_bytes());
        assert_eq!(
            parse_peer_addr(&raw),
            Some(SocketAddr::new(IpAddr::V6(v6), 1234))
        );""",
  'peer addr test',
)

R("""        assert_eq!(mapped_attr(ChangeSource::Explicit(v6)).ipv6(), Some([0u8; 15][..].into()));""",
  """        let mapped = mapped_attr(ChangeSource::Explicit(v6));
        assert_eq!(mapped.ipv6(), Some(Ipv6Addr::LOCALHOST.octets()));""",
  'ipv6 assert',
)

R("""        src_raw[..4].copy_from_slice(&from.ip().octets());
        src_raw[4..].copy_from_slice(&from.port().to_be_bytes());""",
  """        match from.ip() {
            IpAddr::V4(v4) => src_raw[..4].copy_from_slice(&v4.octets()),
            other => panic!("loopback peer is not IPv4: {other}"),
        }
        src_raw[4..].copy_from_slice(&from.port().to_be_bytes());""",
  'src_raw',
)

s = s.replace("handler.set_udp(server.clone());", "handler.set_udp(server.try_clone().unwrap());")
s = s.replace("transport::BindingHandler::", "TBindingHandler::")
s = s.replace("transport::ReplyQueue::", "TReplyQueue::")

io.open(p, 'w', encoding='utf-8', newline='\n').write(s)
print('ok')
