import io

p = 'crates/quickrelay-server/src/binding_chain.rs'
s = io.open(p, encoding='utf-8').read()


def R(a, b, label):
    global s
    assert a in s, label
    s = s.replace(a, b, 1)


R("""/// The path a rendered datagram goes back out on.
///
/// The socket is held by value because `UdpSocket` is not `Clone`; the peer is
/// `Option` so the variant stays cheap to copy by hand in the one place that
/// needs a copy.
#[derive(Debug)]
enum ReplyPath {
    /// A UDP reply: the sender socket and the peer the request came from.
    Udp(UdpSocket, Option<SocketAddr>),""",
"""/// The path a rendered datagram goes back out on.
///
/// A UDP path owns its own handle on the sender: `UdpSocket` is not `Clone`,
/// and the loop keeps the original for the next datagram.
#[derive(Debug)]
enum ReplyPath {
    /// A UDP reply: the sender socket and the peer the request came from.
    Udp(UdpSocket, SocketAddr),""",
'reply path decl',
)

R("""            ReplyPath::Udp(socket, Some(dst)) => {
                socket.send_to(&datagram, *dst)?;
                Ok(None)
            }""",
"""            ReplyPath::Udp(socket, dst) => {
                socket.send_to(&datagram, *dst)?;
                Ok(None)
            }
            ReplyPath::None => Ok(None),""",
'send',
)

R("""            ReplyPath::Tcp(id) => Ok(Some(transport::QueuedReply {
                id: *id,
                payload: datagram,
            })),
            ReplyPath::None => Ok(None),""",
"""            ReplyPath::Tcp(id) => Ok(Some(transport::QueuedReply {
                id: *id,
                payload: datagram,
            })),
            ReplyPath::None => Ok(None),""",
'send keep',
)

R("""        match self.udp {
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
"""        match self.udp {
            Some(ref socket) => {
                let Some(dst) = parse_peer_addr(raw) else {
                    return ReplyPath::None;
                };
                match socket.try_clone() {
                    // The sink gets its own handle; the loop keeps this one.
                    Ok(clone) => ReplyPath::Udp(clone, dst),
                    // The sender is broken; there is no path to answer on.
                    Err(_) => ReplyPath::None,
                }
            }
            None => ReplyPath::None,
        }""",
'reply path build',
)

s = s.replace(
    "plan_attributes(\n            &plan,\n            &protocol::TransactionId::from(TXID),\n        )",
    "plan_attributes(&plan)",
)
s = s.replace("plan_attributes(&plan, &protocol::TransactionId::from(TXID))", "plan_attributes(&plan)")

io.open(p, 'w', encoding='utf-8', newline='\n').write(s)
print('ok')
