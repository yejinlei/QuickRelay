//! RFC 6062 TCP allocation + Connect + ConnectionBind + raw relay E2E.
//!
//! Flow:
//! 1. control TCP connection: unauthenticated Allocate -> 401
//! 2. authenticated Allocate(REQUESTED-TRANSPORT=6) -> relayed TCP address
//! 3. Connect(echo peer) -> success with server CONNECTION-ID
//! 4. second TCP connection: ConnectionBind(CONNECTION-ID) -> success
//! 5. raw bytes client -> peer -> client without RFC 4571 framing
//! 6. rejected Connect to a closed port -> 447

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use quickrelay_auth::{long_term_key_md5, AuthConfig, StaticCredentialStore};
use quickrelay_core::ShardConfig;
use quickrelay_protocol::address::MappedAddress;
use quickrelay_protocol::attribute::Attribute;
use quickrelay_protocol::integrity::IntegrityAlgorithm;
use quickrelay_protocol::message::{build_response, parse};
use quickrelay_protocol::TransactionId;
use quickrelay_server::tcp_frontend::spawn_tcp_listener;
use quickrelay_server::turn_engine::TurnEngine;

fn to_mapped(addr: SocketAddr) -> MappedAddress {
    match addr.ip() {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            MappedAddress::from_ipv4(o[0], o[1], o[2], o[3], addr.port())
        }
        IpAddr::V6(v6) => MappedAddress::from_ipv6(v6.octets(), addr.port()),
    }
}

fn from_mapped(m: &MappedAddress) -> SocketAddr {
    if let Some((a, b, c, d)) = m.ipv4() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(a, b, c, d)), m.port)
    } else {
        SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::from(m.ip)), m.port)
    }
}

/// Write a bare STUN/TURN message (RFC 8489 §6.2.2: no length prefix).
fn write_frame(stream: &mut TcpStream, payload: &[u8]) {
    stream.write_all(payload).unwrap();
    stream.flush().unwrap();
}

/// Read one complete STUN/TURN message using its own length field (offset 2..4).
fn read_frame(stream: &mut TcpStream) -> Vec<u8> {
    let mut head = [0u8; 20];
    stream.read_exact(&mut head).unwrap();
    let n = u16::from_be_bytes([head[2], head[3]]) as usize;
    let mut out = head.to_vec();
    let mut body = vec![0u8; n];
    stream.read_exact(&mut body).unwrap();
    out.extend_from_slice(&body);
    out
}

fn attr_nonce_realm(msg: &quickrelay_protocol::message::Message) -> (String, String, u16) {
    let mut nonce = String::new();
    let mut realm = String::new();
    let mut code = 0;
    for a in &msg.attributes {
        match a {
            Attribute::Nonce(v) => nonce = v.clone(),
            Attribute::Realm(v) => realm = v.clone(),
            Attribute::ErrorCode(ec) => code = ec.as_u16(),
            _ => {}
        }
    }
    (nonce, realm, code)
}

fn start_engine() -> (SocketAddr, quickrelay_server::turn_engine::TurnControl) {
    use std::sync::atomic::{AtomicU16, Ordering};
    // Each test gets a disjoint 60-port block so parallel test threads and
    // other E2E binaries never fight over relay ports.
    static NEXT_BLOCK: AtomicU16 = AtomicU16::new(0);
    let block = NEXT_BLOCK.fetch_add(1, Ordering::SeqCst);
    let base = 52100 + block * 100;
    let auth = Arc::new(StaticCredentialStore::new(AuthConfig {
        realm: "quickrelay.test".into(),
        instance_id: "rfc6062-e2e".into(),
        ..AuthConfig::default()
    }));
    auth.add_static_user("alice", "pass123");

    let (mut engine, control, bridge) = TurnEngine::bind_with_peer_tcp(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        ShardConfig {
            relay_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            relay_port_min: base,
            relay_port_max: base + 49,
            // Loopback peers are intentionally allowed in this test.
            block_loopback_peers: false,
            ..ShardConfig::default()
        },
        auth,
    )
    .unwrap();
    let udp_addr = engine.local_addr();
    std::thread::spawn(move || {
        let _ = engine.run();
    });
    let tcp_addr = spawn_tcp_listener("127.0.0.1:0".parse().unwrap(), bridge, udp_addr).unwrap();
    (tcp_addr, control)
}

fn start_echo_peer() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { break };
            std::thread::spawn(move || {
                let mut buf = [0u8; 65_536];
                loop {
                    match s.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if s.write_all(&buf[..n]).is_err() {
                                break;
                            }
                            let _ = s.flush();
                        }
                    }
                }
            });
        }
    });
    addr
}

#[test]
fn tcp_allocate_connect_bind_and_raw_relay() {
    let (server_addr, control) = start_engine();
    let peer_addr = start_echo_peer();

    let mut control_conn = TcpStream::connect(server_addr).unwrap();
    control_conn
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    control_conn.set_nodelay(true).unwrap();

    // 1. Unauthenticated Allocate -> 401.
    let tx = TransactionId::random();
    let req = build_response(0x0003, &tx, &[Attribute::RequestedTransport(6)], None, false).unwrap();
    write_frame(&mut control_conn, &req);
    let resp = parse(&read_frame(&mut control_conn)).unwrap();
    let (nonce, realm, code) = attr_nonce_realm(&resp);
    assert_eq!(code, 401, "first Allocate must challenge");
    assert_eq!(realm, "quickrelay.test");

    let key = long_term_key_md5("alice", &realm, "pass123");

    // 2. Authenticated TCP Allocate -> success + relayed address.
    let tx = TransactionId::random();
    let req = build_response(
        0x0003,
        &tx,
        &[
            Attribute::RequestedTransport(6),
            Attribute::Username("alice".into()),
            Attribute::Realm(realm.clone()),
            Attribute::Nonce(nonce.clone()),
        ],
        Some((&key, IntegrityAlgorithm::Sha1)),
        false,
    )
    .unwrap();
    write_frame(&mut control_conn, &req);
    let resp = parse(&read_frame(&mut control_conn)).unwrap();
    assert_eq!(
        resp.header.msg_type.bits(),
        0x0103,
        "TCP Allocate should succeed"
    );
    let relay_addr = resp
        .attributes
        .iter()
        .find_map(|a| match a {
            Attribute::XorRelayedAddress(m) => Some(from_mapped(m)),
            _ => None,
        })
        .expect("XOR-RELAYED-ADDRESS");
    assert!((52100..=52300).contains(&relay_addr.port()));

    // 3. Connect to echo peer -> success with server CONNECTION-ID.
    let tx = TransactionId::random();
    let req = build_response(
        0x000A,
        &tx,
        &[
            Attribute::XorPeerAddress(to_mapped(peer_addr)),
            Attribute::Username("alice".into()),
            Attribute::Realm(realm.clone()),
            Attribute::Nonce(nonce.clone()),
        ],
        Some((&key, IntegrityAlgorithm::Sha1)),
        false,
    )
    .unwrap();
    write_frame(&mut control_conn, &req);
    let resp = parse(&read_frame(&mut control_conn)).unwrap();
    assert_eq!(
        resp.header.msg_type.bits(),
        0x010A,
        "Connect should succeed after peer handshake"
    );
    let conn_id = resp
        .attributes
        .iter()
        .find_map(|a| match a {
            Attribute::ConnectionId(id) => Some(id.clone()),
            _ => None,
        })
        .expect("CONNECTION-ID in Connect success");
    assert_eq!(conn_id.len(), 8);

    // 4. New TCP data connection + ConnectionBind.
    let mut data_conn = TcpStream::connect(server_addr).unwrap();
    data_conn
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    data_conn.set_nodelay(true).unwrap();
    let tx = TransactionId::random();
    let req = build_response(
        0x000B,
        &tx,
        &[
            Attribute::ConnectionId(conn_id),
            Attribute::Username("alice".into()),
            Attribute::Realm(realm),
            Attribute::Nonce(nonce),
        ],
        Some((&key, IntegrityAlgorithm::Sha1)),
        false,
    )
    .unwrap();
    write_frame(&mut data_conn, &req);
    let resp = parse(&read_frame(&mut data_conn)).unwrap();
    assert_eq!(resp.header.msg_type.bits(), 0x010B);

    // 5. Once bound, the very next bytes are raw in both directions.
    let payload = b"rfc6062-raw-payload";
    data_conn.write_all(payload).unwrap();
    data_conn.flush().unwrap();
    let mut echo = [0u8; 64];
    let n = data_conn.read(&mut echo).expect("raw echo from peer");
    assert_eq!(&echo[..n], payload);

    control.stop();
}

#[test]
fn connect_to_closed_port_returns_447() {
    let (server_addr, control) = start_engine();

    // Reserve and immediately release a port: nothing is listening there.
    let closed = TcpListener::bind("127.0.0.1:0").unwrap();
    let peer_addr = closed.local_addr().unwrap();
    drop(closed);

    let mut control_conn = TcpStream::connect(server_addr).unwrap();
    control_conn
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();

    let tx = TransactionId::random();
    let req = build_response(0x0003, &tx, &[Attribute::RequestedTransport(6)], None, false).unwrap();
    write_frame(&mut control_conn, &req);
    let resp = parse(&read_frame(&mut control_conn)).unwrap();
    let (nonce, realm, _) = attr_nonce_realm(&resp);
    let key = long_term_key_md5("alice", &realm, "pass123");

    let tx = TransactionId::random();
    let req = build_response(
        0x0003,
        &tx,
        &[
            Attribute::RequestedTransport(6),
            Attribute::Username("alice".into()),
            Attribute::Realm(realm.clone()),
            Attribute::Nonce(nonce.clone()),
        ],
        Some((&key, IntegrityAlgorithm::Sha1)),
        false,
    )
    .unwrap();
    write_frame(&mut control_conn, &req);
    assert!(read_frame(&mut control_conn).len() > 20);

    let tx = TransactionId::random();
    let req = build_response(
        0x000A,
        &tx,
        &[
            Attribute::XorPeerAddress(to_mapped(peer_addr)),
            Attribute::Username("alice".into()),
            Attribute::Realm(realm),
            Attribute::Nonce(nonce),
        ],
        Some((&key, IntegrityAlgorithm::Sha1)),
        false,
    )
    .unwrap();
    write_frame(&mut control_conn, &req);
    let resp = parse(&read_frame(&mut control_conn)).unwrap();
    let (_, _, code) = attr_nonce_realm(&resp);
    assert_eq!(code, 447, "failed peer TCP connect must return 447");

    control.stop();
}
