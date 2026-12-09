import io

p = 'crates/quickrelay-transport/src/worker.rs'
s = io.open(p, encoding='utf-8').read()


def R(a, b):
    global s
    assert a in s, repr(a[:70])
    s = s.replace(a, b, 1)


# 1. revert the ConnWrite experiment: the frozen trait has no write parameter
R(
    "            let pending = conn.write_len > 0;\n"
    "            let cap = conn.write_buf.len();\n"
    "            let mut cw = crate::ConnWrite {\n"
    "                buf: &mut conn.write_buf[..],\n"
    "                cap,\n"
    "                pending,\n"
    "            };\n"
    "            if cw.write_payload(&payload) {\n"
    "                conn.write_len = crate::framing::frame_wire_size(payload.len());\n"
    "                conn.pending_write = true;\n"
    "            }\n"
    "            self.handler.on_tcp_stun(&payload, payload.len(), id);\n"
    "            let Some(conn) = self.conns.get(id) else {\n"
    "                break;\n"
    "            };\n"
    "            let _ = modify_id(&self.poll, id, conn);\n",
    "            self.handler.on_tcp_stun(&payload, payload.len(), id);\n",
)

R("impl<H> Worker<H>\nwhere\n    H: BindingHandler,\n{\n",
  "impl<H> Worker<H>\nwhere\n    H: BindingHandler + crate::ReplyQueue,\n{\n")

R("    /// Write whatever the connection is holding, or re-arm for the writable edge.\n",
  "    /// Write back the replies a handler queued during this tick.\n"
  "    ///\n"
  "    /// The handler cannot write itself: the frozen [`BindingHandler`] has no\n"
  "    /// send callback, and writing here would pin the connection's read borrow\n"
  "    /// across the callback. Queuing keeps the replies safe until this call,\n"
  "    /// which is the next thing the loop does. A reply that no longer fits is\n"
  "    /// dropped rather than held against a half-used buffer -- dropping one\n"
  "    /// reply is harmless, a partial frame would not be.\n"
  "    fn drain_replies(&mut self) {\n"
  "        while let Some(reply) = self.handler.take_reply() {\n"
  "            let Some(mut conn) = self.conns.get(reply.id) else {\n"
  "                // The connection went away between the reply and now.\n"
  "                continue;\n"
  "            };\n"
  "            if conn.can_write(reply.payload.len()) {\n"
  "                conn.take_write(&reply.payload);\n"
  "                let _ = modify_id(&self.poll, reply.id, &mut conn);\n"
  "            }\n"
  "        }\n"
  "    }\n"
  "\n"
  "    /// Write whatever the connection is holding, or re-arm for the writable edge.\n")

ticks = (
    "            self.stats.ticks += 1;\n"
    "            if matches!(self.config.max_ticks, Some(n) if self.stats.ticks >= n) {\n"
    "                break;\n"
    "            }\n"
    "        }\n"
    "        self.stats\n"
    "    }\n"
)
R(ticks, "            self.drain_replies();\n" + ticks)

R("        fn on_tcp_stun(&mut self, buf: &[u8], len: usize, id: ConnectionId) {",
  "        fn on_tcp_stun(&mut self, _buf: &[u8], len: usize, id: ConnectionId) {")
R("        let (mut w, mut wake) = Worker::new(config, Rec::default()).unwrap();",
  "        let (w, wake) = Worker::new(config, Rec::default()).unwrap();")
R("        let (mut w, _wake) = Worker::new(config, Rec::default()).unwrap();\n"
  "        let stats = w.run(&mut Events::with_capacity(EVENT_CAPACITY));\n"
  "        assert_eq!(stats.ticks, 3);",
  "        let (w, _wake) = Worker::new(config, Rec::default()).unwrap();\n"
  "        let stats = w.run(&mut Events::with_capacity(EVENT_CAPACITY));\n"
  "        assert_eq!(stats.ticks, 3);")

io.open(p, 'w', encoding='utf-8', newline='\n').write(s)

p2 = 'crates/quickrelay-transport/src/lib.rs'
s2 = io.open(p2, encoding='utf-8').read()
start = s2.index("/// The write window the event loop hands its own connection buffer")
end = s2.index("/// Socket lifecycle, token space")
block = (
    "/// One reply a handler queued for a control connection, unframed.\n"
    "#[derive(Debug, Clone)]\n"
    "pub struct QueuedReply {\n"
    "    /// The connection the reply goes back on.\n"
    "    pub id: ConnectionId,\n"
    "    /// The datagram, not yet framed.\n"
    "    pub payload: Vec<u8>,\n"
    "}\n"
    "\n"
    "/// Optional outbox for a [`BindingHandler`].\n"
    "///\n"
    "/// The frozen [`BindingHandler`] has no send callback, and the worker owns\n"
    "/// the connection buffers, so a handler that must answer a\n"
    "/// control-connection packet queues the rendered datagram here and the\n"
    "/// worker writes it back on the next tick. The default answers nothing,\n"
    "/// which keeps a handler that only counts packets free of any obligation.\n"
    "pub trait ReplyQueue {\n"
    "    /// Take the next queued reply, oldest first, or `None` when there is none.\n"
    "    fn take_reply(&mut self) -> Option<QueuedReply> {\n"
    "        None\n"
    "    }\n"
    "}\n"
    "\n"
)
s2 = s2[:start] + block + s2[end:]
io.open(p2, 'w', encoding='utf-8', newline='\n').write(s2)
print('ok')
