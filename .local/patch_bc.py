import io
p = r'crates/quickrelay-server/src/binding_chain.rs'
s = io.open(p, encoding='utf-8').read()

def rep(old, new, n=1):
    global s
    assert s.count(old) == n, "count %d for %r" % (s.count(old), old[:60])
    s = s.replace(old, new)

rep('''        self.transactions.insert(key.clone(), datagram);    }
''', '''        self.transactions.insert(key.clone(), datagram);
    }
''')

rep('''        let mut sink = ServerBindingSink::for_path(path, default_identity);
        binding::ResponseSink::send_plan(&mut sink, &plan, txid);
        if sink.is_live() {
            // The datagram went out; file the exact bytes under the
            // transaction so a retransmission is answered with this one.
            if let Some(rendered) = sink.take_rendered() {
                self.transactions.insert(key, rendered);
            }
        }
    }
''', '''        let mut sink = ServerBindingSink::for_path(path, default_identity);
        binding::ResponseSink::send_plan(&mut sink, &plan, txid);
        // The sink already sent; file the exact bytes under the transaction
        // so a retransmission is answered with this same datagram.
        self.filed(&sink, &key);
    }
''')

rep('''    /// Queue a reply, dropping it when the outbox is full.''',
'''    /// File a rendered reply under its transaction: the sink has already put
    /// it on the wire, so this only remembers the bytes.
    fn filed(&mut self, sink: &ServerBindingSink, key: &TransactionKey) {
        if let Some(rendered) = sink.rendered() {
            self.transactions.insert(key.clone(), rendered.clone());
        }
    }

    /// Queue a reply, dropping it when the outbox is full.''')

rep('''    /// The datagram the plan rendered to, whether or not it was sent. `None`
    /// when the reply could not be rendered.
    pub fn take_rendered(&mut self) -> Option<Vec<u8>> {
        self.rendered.take()
    }''', '''    /// The datagram the plan rendered to, whether or not it was sent. `None`
    /// when the reply could not be rendered.
    fn rendered(&self) -> Option<&[u8]> {
        self.rendered.as_deref()
    }''')

rep('''                self.send_cached(&path, &key, replay);''',
    '''                self.deliver_reply(&path, &key, replay);''')
rep('''            self.send_cached(&ReplyPath::Tcp(id), &key, replay);''',
    '''            self.deliver_reply(&ReplyPath::Tcp(id), &key, replay);''')

rep('''        let mut sink = ServerBindingSink::for_path(ReplyPath::Tcp(id), default_identity, key.clone());
        binding::ResponseSink::send_plan(&mut sink, &plan, msg.transaction_id().into());
        if let Some(reply) = sink.drain() {
            self.keep_reply(&key, reply);
        }
    }''', '''        let mut sink = ServerBindingSink::for_path(ReplyPath::Tcp(id), default_identity);
        binding::ResponseSink::send_plan(&mut sink, &plan, msg.transaction_id().into());
        self.filed(&sink, &key);
    }''')

rep('''    fn filed(&mut self, sink: &ServerBindingSink, key: &TransactionKey) {
        if let Some(rendered) = sink.take_rendered() {
            self.transactions.insert(key.clone(), rendered);
        }
    }''', '''    fn filed(&mut self, sink: &ServerBindingSink, key: &TransactionKey) {
        if let Some(rendered) = sink.rendered() {
            self.transactions.insert(key.clone(), rendered.to_vec());
        }
    }''')

io.open(p, 'w', encoding='utf-8', newline='').write(s)
print('ok')
