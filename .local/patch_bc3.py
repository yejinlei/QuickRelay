import io

p = 'crates/quickrelay-server/src/binding_chain.rs'
s = io.open(p, encoding='utf-8').read()


def R(a, b, label):
    global s
    assert a in s, label
    s = s.replace(a, b, 1)


R("use std::collections::{HashMap, VecDeque};",
  "use std::collections::{HashSet, VecDeque};", 'imports')

R("""    /// Live control connections, keyed by the loop's connection id.
    conns: HashMap<transport::ConnectionId, ReplyPath>,""",
"""    /// Live control connections, keyed by the loop's connection id.
    conns: HashSet<transport::ConnectionId>,""", 'field')

R("""    fn on_tcp_stun(&mut self, buf: &[u8], len: usize, id: transport::ConnectionId) {
        let Ok(msg) = protocol::parse(&buf[..len]) else {
            return;
        };
        if msg.msg_type() != protocol::MessageType::BINDING_REQUEST {
            return;
        }
        let Some(dst) = self.conns.get(&id) else {
            // The connection is gone; there is no path to answer on.
            return;
        };
        let plan = plan_for_request(&msg, self.identity, None);
        let mut sink = ServerBindingSink::for_path(dst.clone());""",
"""    fn on_tcp_stun(&mut self, buf: &[u8], len: usize, id: transport::ConnectionId) {
        let Ok(msg) = protocol::parse(&buf[..len]) else {
            return;
        };
        if msg.msg_type() != protocol::MessageType::BINDING_REQUEST {
            return;
        }
        if !self.conns.contains(&id) {
            // The connection is gone; there is no path to answer on.
            return;
        }
        let plan = plan_for_request(&msg, self.identity, None);
        let mut sink = ServerBindingSink::for_path(ReplyPath::Tcp(id));""",
'on_tcp_stun',
)

io.open(p, 'w', encoding='utf-8', newline='\n').write(s)
print('ok')
