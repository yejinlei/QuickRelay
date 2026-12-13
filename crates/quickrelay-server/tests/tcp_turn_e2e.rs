//! End-to-end TCP framing -> TurnEngine -> TCP reply path.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

use quickrelay_auth::{AuthConfig, StaticCredentialStore};
use quickrelay_core::ShardConfig;
use quickrelay_server::tcp_frontend::spawn_tcp_listener;
use quickrelay_server::turn_engine::TurnEngine;

fn read_exact(stream: &mut TcpStream, n: usize) -> Vec<u8> {
    let mut out = vec![0u8; n];
    stream.read_exact(&mut out).unwrap();
    out
}

/// Read one complete STUN/TURN message (self-delimiting, RFC 8489 §6.2.2):
/// read the 20-byte fixed header, then `length` bytes of body.
fn read_stun_message(stream: &mut TcpStream) -> Vec<u8> {
    let head = read_exact(stream, 20);
    let msg_len = u16::from_be_bytes([head[2], head[3]]) as usize;
    let mut body = read_exact(stream, msg_len);
    let mut msg = head;
    msg.append(&mut body);
    msg
}

#[test]
fn tcp_binding_and_allocate_error_bare_stun() {
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let udp_addr: SocketAddr = udp.local_addr().unwrap();
    drop(udp);

    let auth = Arc::new(StaticCredentialStore::new(AuthConfig {
        realm: "test".into(),
        ..AuthConfig::default()
    }));
    let shard_cfg = ShardConfig {
        relay_ip: "127.0.0.1".parse().unwrap(),
        relay_port_min: 49400,
        relay_port_max: 49499,
        ..ShardConfig::default()
    };
    let (mut engine, control, bridge) =
        TurnEngine::bind_with_tcp(udp_addr, shard_cfg, auth).unwrap();
    std::thread::spawn(move || {
        let _ = engine.run();
    });

    // Bind an ephemeral TCP port; UDP port 0 would differ, so use port 0 for
    // TCP too and let the helper report it.
    let tcp_addr = spawn_tcp_listener(
        "127.0.0.1:0".parse().unwrap(),
        bridge,
        udp_addr,
    )
    .unwrap();

    let mut stream = TcpStream::connect(tcp_addr).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();

    // Binding request, bare STUN (no length prefix, RFC 8489 §6.2.2).
    let txid = [7u8; 12];
    let mut msg = Vec::new();
    msg.extend_from_slice(&0x0001u16.to_be_bytes());
    msg.extend_from_slice(&0u16.to_be_bytes());
    msg.extend_from_slice(&0x2112_A442u32.to_be_bytes());
    msg.extend_from_slice(&txid);
    stream.write_all(&msg).unwrap();

    let resp = read_stun_message(&mut stream);
    assert_eq!(u16::from_be_bytes([resp[0], resp[1]]), 0x0101);
    assert_eq!(&resp[8..20], &txid);

    // Allocate without credentials -> 401 ERROR-CODE.
    let txid2 = [9u8; 12];
    let mut body = Vec::new();
    body.extend_from_slice(&0x0019u16.to_be_bytes());
    body.extend_from_slice(&4u16.to_be_bytes());
    body.extend_from_slice(&[17, 0, 0, 0]);
    let mut alloc = Vec::new();
    alloc.extend_from_slice(&0x0003u16.to_be_bytes());
    alloc.extend_from_slice(&(body.len() as u16).to_be_bytes());
    alloc.extend_from_slice(&0x2112_A442u32.to_be_bytes());
    alloc.extend_from_slice(&txid2);
    alloc.extend_from_slice(&body);
    stream.write_all(&alloc).unwrap();

    let resp = read_stun_message(&mut stream);
    assert_eq!(u16::from_be_bytes([resp[0], resp[1]]), 0x0113);
    // ERROR-CODE attribute 0x0009: reserved(2) + class + number = 401.
    let mut code = None;
    let msg_len = u16::from_be_bytes([resp[2], resp[3]]) as usize;
    let mut i = 20;
    while i + 4 <= 20 + msg_len {
        let atype = u16::from_be_bytes([resp[i], resp[i + 1]]);
        let alen = u16::from_be_bytes([resp[i + 2], resp[i + 3]]) as usize;
        if atype == 0x0009 && alen >= 4 {
            code = Some(resp[i + 6] as u16 * 100 + resp[i + 7] as u16);
        }
        i += 4 + alen + (4 - alen % 4) % 4;
    }
    assert_eq!(code, Some(401));

    control.stop();
}
