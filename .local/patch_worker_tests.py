import io

p = 'crates/quickrelay-transport/src/worker.rs'
s = io.open(p, encoding='utf-8').read()


def R(a, b, label):
    global s
    assert a in s, label
    s = s.replace(a, b, 1)


R(
    "    use std::io::{Read, Write};\n\n    use super::*;",
    "    use std::io::{Read, Write};\n    use std::sync::{Arc, Mutex};\n\n    use super::*;",
    'imports',
)

R(
    """                self.queued.push(vec![ConnectionId(id.0), 0xAA, 0xBB, 0xCC]);""",
    """                self.queued.push(vec![id.0 as u8, 0xAA, 0xBB, 0xCC]);""",
    'queued push',
)

R(
    """    #[test]
    fn udp_datagram_reaches_the_handler() {
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let config = WorkerConfig {
            max_ticks: Some(20),
            poll_timeout: Duration::from_millis(5),
            udp_rcvbuf: 0,
            ..WorkerConfig::default()
        };
        let (mut w, _wake) = Worker::new(config.clone(), Rec::default()).unwrap();
        w.new_udp(addr, 0).unwrap();
        let bound = w.udp_local_addr().unwrap();

        let sender = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        sender.send_to(b"stun", bound).unwrap();

        let stats = w.run(&mut Events::with_capacity(EVENT_CAPACITY));
        assert_eq!(stats.udp_packets, 1);
        // The datagram and the peer address reach the handler intact: the
        // payload is the raw octets, and the address is the peer octets plus
        // the port big-endian (6 octets for an IPv4 peer).
        let from = sender.local_addr().unwrap();
        assert_eq!(w.handler.udp_payload, vec![b"stun".to_vec()]);
        assert_eq!(w.handler.udp_src.len(), 1);
        assert_eq!(w.handler.udp_src[0].len(), 6);
        assert_eq!(w.handler.udp_src[0][..4], from.ip().octets());
        assert_eq!(&w.handler.udp_src[0][4..], from.port().to_be_bytes());
    }""",
    """    /// A handler whose records outlive the worker that consumed them.
    ///
    /// `run` takes the worker by value, so a test that inspects the records
    /// afterwards hands the worker and the test clones of the same recorder.
    #[derive(Default)]
    struct SharedRecorder(Arc<Mutex<Rec>>);

    impl SharedRecorder {
        fn new(rec: Arc<Mutex<Rec>>) -> Self {
            SharedRecorder(rec)
        }
    }

    impl crate::ReplyQueue for SharedRecorder {}

    impl BindingHandler for SharedRecorder {
        fn on_stun(&mut self, buf: &[u8], len: usize, src_addr: &[u8]) {
            let mut rec = self.0.lock().unwrap();
            rec.udp.push(len);
            rec.udp_payload.push(buf[..len].to_vec());
            rec.udp_src.push(src_addr.to_vec());
        }
        fn on_tcp_connect(&mut self, id: ConnectionId) {
            self.0.lock().unwrap().connects.push(id.0);
        }
        fn on_tcp_stun(&mut self, _buf: &[u8], len: usize, id: ConnectionId) {
            self.0.lock().unwrap().stuns.push((len, id.0));
        }
        fn on_tcp_error(&mut self, id: ConnectionId) {
            self.0.lock().unwrap().errors.push(id.0);
        }
    }

    #[test]
    fn udp_datagram_reaches_the_handler() {
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let config = WorkerConfig {
            max_ticks: Some(20),
            poll_timeout: Duration::from_millis(5),
            udp_rcvbuf: 0,
            ..WorkerConfig::default()
        };
        let rec = Arc::new(Mutex::new(Rec::default()));
        let (mut w, _wake) =
            Worker::new(config.clone(), SharedRecorder::new(rec.clone())).unwrap();
        w.new_udp(addr, 0).unwrap();
        let bound = w.udp_local_addr().unwrap();

        let sender = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        sender.send_to(b"stun", bound).unwrap();

        let stats = w.run(&mut Events::with_capacity(EVENT_CAPACITY));
        assert_eq!(stats.udp_packets, 1);
        // The datagram and the peer address reach the handler intact: the
        // payload is the raw octets, and the address is the peer octets plus
        // the port big-endian (6 octets for an IPv4 peer).
        let from = sender.local_addr().unwrap();
        let rec = rec.lock().unwrap();
        assert_eq!(rec.udp, vec![4]);
        assert_eq!(rec.udp_payload, vec![b"stun".to_vec()]);
        assert_eq!(rec.udp_src.len(), 1);
        assert_eq!(rec.udp_src[0].len(), 6);
        assert_eq!(rec.udp_src[0][..4], from.ip().octets());
        assert_eq!(&rec.udp_src[0][4..], from.port().to_be_bytes());
    }""",
    'udp test',
)

io.open(p, 'w', encoding='utf-8', newline='\n').write(s)
print('ok')
