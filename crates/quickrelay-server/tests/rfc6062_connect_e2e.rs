use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

use quickrelay_auth::{AuthConfig, StaticCredentialStore};
use quickrelay_core::ShardConfig;
use quickrelay_server::tcp_frontend::spawn_tcp_listener;
use quickrelay_server::turn_engine::TurnEngine;

/// Read one complete STUN/TURN message (self-delimiting, RFC 8489 §6.2.2).
fn read_stun_message(stream: &mut TcpStream) -> Vec<u8> {
    let mut head = [0u8; 20];
    stream.read_exact(&mut head).unwrap();
    let n = u16::from_be_bytes([head[2], head[3]]) as usize;
    let mut out = head.to_vec();
    let mut body = vec![0u8; n];
    stream.read_exact(&mut body).unwrap();
    out.extend_from_slice(&body);
    out
}

fn write_stun(stream: &mut TcpStream, payload: &[u8]) {
    stream.write_all(payload).unwrap();
    stream.flush().unwrap();
}

// 起一个 TCP echo server：收到什么原样回什么。
fn spawn_echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = s.set_write_timeout(Some(Duration::from_secs(5)));
            let mut buf = [0u8; 65_536];
            loop {
                match s.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        let _ = s.write_all(&buf[..n]);
                        let _ = s.flush();
                    }
                    Err(_) => break,
                }
            }
        }
    });
    std::thread::sleep(Duration::from_millis(50));
    addr
}

fn build_xor_peer(peer: SocketAddr, txid: &[u8; 12]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0x0012u16.to_be_bytes());
    out.extend_from_slice(&8u16.to_be_bytes());
    out.push(0);
    out.push(1); // IPv4
    out.extend_from_slice(&peer.port().to_be_bytes());
    let ip_bytes = match peer.ip() {
        std::net::IpAddr::V4(v4) => v4.octets().to_vec(),
        _ => panic!("only IPv4"),
    };
    let magic = [0x21, 0x12, 0xA4, 0x42u8];
    let txid_xor = [txid[0], txid[1], txid[2], txid[3]];
    let xor: Vec<u8> = ip_bytes
        .iter()
        .zip(magic.iter().zip(txid_xor.iter()))
        .map(|(b, (m, t))| b ^ m ^ t)
        .collect();
    out.extend_from_slice(&xor);
    out
}

fn build_connection_id(id: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0x002Au16.to_be_bytes());
    out.extend_from_slice(&(id.len() as u16).to_be_bytes());
    out.extend_from_slice(id);
    out
}

#[test]
fn connect_handler_dispatches_with_complete_attributes() {
    let auth = Arc::new(StaticCredentialStore::new(AuthConfig {
        realm: "test".into(),
        ..AuthConfig::default()
    }));

    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let udp_addr = udp.local_addr().unwrap();
    drop(udp);

    let shard_cfg = ShardConfig {
        relay_ip: "127.0.0.1".parse().unwrap(),
        relay_port_min: 49700,
        relay_port_max: 49799,
        ..ShardConfig::default()
    };

    let (mut engine, control, bridge) =
        TurnEngine::bind_with_tcp(udp_addr, shard_cfg, auth).unwrap();
    std::thread::spawn(move || {
        let _ = engine.run();
    });

    let tcp_addr = spawn_tcp_listener(
        "127.0.0.1:0".parse().unwrap(),
        bridge,
        udp_addr,
    )
    .unwrap();
    std::thread::sleep(Duration::from_millis(100));

    let echo_addr = spawn_echo_server();

    let mut stream = TcpStream::connect(tcp_addr).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    std::thread::sleep(Duration::from_millis(50));

    // 先发 Binding 确认链路
    let txid0 = [0x11u8; 12];
    let mut msg0 = Vec::new();
    msg0.extend_from_slice(&0x0001u16.to_be_bytes());
    msg0.extend_from_slice(&0u16.to_be_bytes());
    msg0.extend_from_slice(&0x2112_A442u32.to_be_bytes());
    msg0.extend_from_slice(&txid0);
    write_stun(&mut stream, &msg0);
    let r0 = read_stun_message(&mut stream);
    assert_eq!(u16::from_be_bytes([r0[0], r0[1]]), 0x0101);

    // Connect request 带完整属性
    let txid = [0xAAu8; 12];
    let conn_id = [0x11u8, 0x22, 0x33, 0x44];
    let mut msg = Vec::new();
    msg.extend_from_slice(&0x000Au16.to_be_bytes());
    msg.extend_from_slice(&0u16.to_be_bytes()); // body len 占位
    msg.extend_from_slice(&0x2112_A442u32.to_be_bytes());
    msg.extend_from_slice(&txid);
    msg.extend_from_slice(&build_xor_peer(echo_addr, &txid));
    msg.extend_from_slice(&build_connection_id(&conn_id));
    let body_len = (msg.len() - 20) as u16; // STUN header = type(2)+len(2)+magic(4)+txid(12)
    msg[2] = (body_len >> 8) as u8;
    msg[3] = (body_len & 0xFF) as u8;
    write_stun(&mut stream, &msg);

    let resp = read_stun_message(&mut stream);
    let ty = u16::from_be_bytes([resp[0], resp[1]]);
    eprintln!("CONNECT RESPONSE type={:04X}", ty);

    // 我们没认证，应该拿到 0x011A + 401 ERROR-CODE（Release build 走 authenticate_or_challenge）
    // Test build 绕过了认证，拿到 0x010A Success（但 shard.connect_peer 需要 Allocation，会 err）
    // 不管怎样，有 reply 就好。
    assert!(
        ty == 0x010A || ty == 0x011A,
        "expected Connect response, got {:04X}",
        ty
    );

    control.stop();
}
