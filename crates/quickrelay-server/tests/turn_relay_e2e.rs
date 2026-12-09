//! End-to-end loopback test for TURN Allocate -> CreatePermission -> Send/Data Indication
//! -> ChannelBind -> ChannelData bidirectional relay -> Refresh(0) teardown.

use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use quickrelay_auth::{long_term_key_md5, AuthConfig, StaticCredentialStore};
use quickrelay_core::{decode_channel_data, encode_channel_data, ShardConfig};
use quickrelay_protocol::address::MappedAddress;
use quickrelay_protocol::attribute::Attribute;
use quickrelay_protocol::integrity::IntegrityAlgorithm;
use quickrelay_protocol::message::{build_response, parse};
use quickrelay_protocol::message_type::{Class, Method};
use quickrelay_protocol::TransactionId;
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

#[test]
fn turn_full_relay_and_channel_data_e2e() {
    let auth = Arc::new(StaticCredentialStore::new(AuthConfig {
        realm: "quickrelay.test".into(),
        instance_id: "relay-e2e-1".into(),
        ..AuthConfig::default()
    }));
    auth.add_static_user("alice", "pass123");

    let (mut engine, control) = TurnEngine::bind(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        ShardConfig {
            relay_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            relay_port_min: 52000,
            relay_port_max: 52050,
            ..ShardConfig::default()
        },
        auth,
    )
    .expect("bind turn engine");
    let server_addr = engine.local_addr();

    let handle = thread::spawn(move || {
        let _ = engine.run();
    });

    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let peer_addr = peer.local_addr().unwrap();

    // 1. Unauthenticated Allocate -> 401 with REALM + NONCE
    let tx1 = TransactionId::random();
    let req1 = build_response(
        0x0003,
        &tx1,
        &[Attribute::RequestedTransport("UDP".into())],
        None,
        false,
    )
    .unwrap();
    client.send_to(&req1, server_addr).unwrap();
    let mut buf = [0u8; 2048];
    let (n, _) = client.recv_from(&mut buf).unwrap();
    let resp1 = parse(&buf[..n]).unwrap();
    let mut nonce = String::new();
    let mut realm = String::new();
    let mut err_code = 0u16;
    for a in &resp1.attributes {
        match a {
            Attribute::Nonce(v) => nonce = v.clone(),
            Attribute::Realm(v) => realm = v.clone(),
            Attribute::ErrorCode(ec) => err_code = (ec.class as u16) * 100 + (ec.number as u16),
            _ => {}
        }
    }
    assert_eq!(err_code, 401);
    assert_eq!(realm, "quickrelay.test");
    assert!(!nonce.is_empty());

    // 2. Authenticated Allocate -> 200 with XOR-RELAYED-ADDRESS
    let key = long_term_key_md5("alice", &realm, "pass123");
    let tx2 = TransactionId::random();
    let req2 = build_response(
        0x0003,
        &tx2,
        &[
            Attribute::RequestedTransport("UDP".into()),
            Attribute::Username("alice".into()),
            Attribute::Realm(realm.clone()),
            Attribute::Nonce(nonce.clone()),
        ],
        Some((&key, IntegrityAlgorithm::Sha1)),
        false,
    )
    .unwrap();
    client.send_to(&req2, server_addr).unwrap();
    let (n, _) = client.recv_from(&mut buf).unwrap();
    let resp2 = parse(&buf[..n]).unwrap();
    let relay_addr = resp2
        .attributes
        .iter()
        .find_map(|a| match a {
            Attribute::XorRelayedAddress(m) => Some(from_mapped(m)),
            _ => None,
        })
        .expect("XOR-RELAYED-ADDRESS");
    assert!((52000..=52050).contains(&relay_addr.port()));

    // 3. CreatePermission for peer
    let tx3 = TransactionId::random();
    let req3 = build_response(
        0x0008,
        &tx3,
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
    client.send_to(&req3, server_addr).unwrap();
    let (n, _) = client.recv_from(&mut buf).unwrap();
    let resp3 = parse(&buf[..n]).unwrap();
    assert_eq!(resp3.header.msg_type.method(), Method::CreatePermission);
    assert_eq!(resp3.header.msg_type.class(), Class::SuccessResponse);

    // 4. Send Indication (client -> peer) and Peer -> Client (Data Indication)
    let tx4 = TransactionId::random();
    let send_ind = build_response(
        0x0016,
        &tx4,
        &[
            Attribute::XorPeerAddress(to_mapped(peer_addr)),
            Attribute::Data(b"hello-via-send-indication".to_vec()),
        ],
        None,
        false,
    )
    .unwrap();
    client.send_to(&send_ind, server_addr).unwrap();
    let (n, from_relay) = peer.recv_from(&mut buf).unwrap();
    assert_eq!(from_relay, relay_addr);
    assert_eq!(&buf[..n], b"hello-via-send-indication");

    peer.send_to(b"reply-via-data-indication", relay_addr).unwrap();
    let (n, _) = client.recv_from(&mut buf).unwrap();
    let data_ind = parse(&buf[..n]).unwrap();
    let received_data = data_ind
        .attributes
        .iter()
        .find_map(|a| match a {
            Attribute::Data(d) => Some(d.as_slice()),
            _ => None,
        })
        .expect("DATA attr");
    assert_eq!(received_data, b"reply-via-data-indication");

    // 5. ChannelBind (0x4001) -> ChannelData fast path both ways
    let tx5 = TransactionId::random();
    let req5 = build_response(
        0x0009,
        &tx5,
        &[
            Attribute::ChannelNumber(0x4001),
            Attribute::XorPeerAddress(to_mapped(peer_addr)),
            Attribute::Username("alice".into()),
            Attribute::Realm(realm.clone()),
            Attribute::Nonce(nonce.clone()),
        ],
        Some((&key, IntegrityAlgorithm::Sha1)),
        false,
    )
    .unwrap();
    client.send_to(&req5, server_addr).unwrap();
    let (n, _) = client.recv_from(&mut buf).unwrap();
    let resp5 = parse(&buf[..n]).unwrap();
    assert_eq!(resp5.header.msg_type.method(), Method::ChannelBind);
    assert_eq!(resp5.header.msg_type.class(), Class::SuccessResponse);

    let mut ch_buf = [0u8; 128];
    let ch_len = encode_channel_data(0x4001, b"rtp-channel-packet", false, &mut ch_buf).unwrap();
    client.send_to(&ch_buf[..ch_len], server_addr).unwrap();
    let (n, _) = peer.recv_from(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"rtp-channel-packet");

    peer.send_to(b"peer-channel-reply", relay_addr).unwrap();
    let (n, _) = client.recv_from(&mut buf).unwrap();
    assert_eq!(
        decode_channel_data(&buf[..n]),
        Some((0x4001, &b"peer-channel-reply"[..]))
    );

    // 6. Refresh(0) -> teardown
    let tx6 = TransactionId::random();
    let req6 = build_response(
        0x0004,
        &tx6,
        &[
            Attribute::Lifetime(0),
            Attribute::Username("alice".into()),
            Attribute::Realm(realm),
            Attribute::Nonce(nonce),
        ],
        Some((&key, IntegrityAlgorithm::Sha1)),
        false,
    )
    .unwrap();
    client.send_to(&req6, server_addr).unwrap();
    let (n, _) = client.recv_from(&mut buf).unwrap();
    let resp6 = parse(&buf[..n]).unwrap();
    assert_eq!(resp6.header.msg_type.method(), Method::Refresh);
    assert_eq!(resp6.header.msg_type.class(), Class::SuccessResponse);

    control.stop();
    handle.join().unwrap();
}
