//! Performance verification (Allocate P99 latency + ChannelData throughput)
//! and real `ffmpeg` H.264 RTP media stream relay test through QuickRelay TURN.

use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use quickrelay_auth::{long_term_key_md5, AuthConfig, StaticCredentialStore};
use quickrelay_core::{encode_channel_data, ShardConfig};
use quickrelay_protocol::address::MappedAddress;
use quickrelay_protocol::attribute::Attribute;
use quickrelay_protocol::integrity::IntegrityAlgorithm;
use quickrelay_protocol::message::{build_response, parse};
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

fn setup_allocation(
    client: &UdpSocket,
    server_addr: SocketAddr,
    user: &str,
    pass: &str,
) -> (SocketAddr, String, String, [u8; 16]) {
    let mut buf = [0u8; 2048];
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
    let (n, _) = client.recv_from(&mut buf).unwrap();
    let resp1 = parse(&buf[..n]).unwrap();
    let mut nonce = String::new();
    let mut realm = String::new();
    for a in &resp1.attributes {
        match a {
            Attribute::Nonce(v) => nonce = v.clone(),
            Attribute::Realm(v) => realm = v.clone(),
            _ => {}
        }
    }

    let key = long_term_key_md5(user, &realm, pass);
    let tx2 = TransactionId::random();
    let req2 = build_response(
        0x0003,
        &tx2,
        &[
            Attribute::RequestedTransport("UDP".into()),
            Attribute::Username(user.into()),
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
    (relay_addr, realm, nonce, key)
}

#[test]
fn allocate_refresh_p99_latency_and_channel_throughput() {
    let auth = Arc::new(StaticCredentialStore::new(AuthConfig {
        realm: "perf.quickrelay".into(),
        instance_id: "relay-perf-1".into(),
        ..AuthConfig::default()
    }));
    auth.add_static_user("perf", "perfpass");

    let (mut engine, control) = TurnEngine::bind(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        ShardConfig {
            relay_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            relay_port_min: 54000,
            relay_port_max: 54500,
            max_allocations: 5000,
            ..ShardConfig::default()
        },
        auth,
    )
    .unwrap();
    let server_addr = engine.local_addr();
    let handle = thread::spawn(move || {
        let _ = engine.run();
    });

    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let peer_addr = peer.local_addr().unwrap();

    // 1. Measure 200 Allocate + Refresh(0) cycles for P99 latency
    let mut latencies_us = Vec::with_capacity(200);
    let mut buf = [0u8; 2048];
    let (_relay, realm, nonce, key) = setup_allocation(&client, server_addr, "perf", "perfpass");
    // Teardown initial allocation
    let tx_stop = TransactionId::random();
    let stop_req = build_response(
        0x0004,
        &tx_stop,
        &[
            Attribute::Lifetime(0),
            Attribute::Username("perf".into()),
            Attribute::Realm(realm.clone()),
            Attribute::Nonce(nonce.clone()),
        ],
        Some((&key, IntegrityAlgorithm::Sha1)),
        false,
    )
    .unwrap();
    client.send_to(&stop_req, server_addr).unwrap();
    let _ = client.recv_from(&mut buf).unwrap();

    for _ in 0..200 {
        let tx = TransactionId::random();
        let req = build_response(
            0x0003,
            &tx,
            &[
                Attribute::RequestedTransport("UDP".into()),
                Attribute::Username("perf".into()),
                Attribute::Realm(realm.clone()),
                Attribute::Nonce(nonce.clone()),
            ],
            Some((&key, IntegrityAlgorithm::Sha1)),
            false,
        )
        .unwrap();
        let t0 = Instant::now();
        client.send_to(&req, server_addr).unwrap();
        let _ = client.recv_from(&mut buf).unwrap();
        latencies_us.push(t0.elapsed().as_micros() as u64);

        let tx_d = TransactionId::random();
        let del = build_response(
            0x0004,
            &tx_d,
            &[
                Attribute::Lifetime(0),
                Attribute::Username("perf".into()),
                Attribute::Realm(realm.clone()),
                Attribute::Nonce(nonce.clone()),
            ],
            Some((&key, IntegrityAlgorithm::Sha1)),
            false,
        )
        .unwrap();
        client.send_to(&del, server_addr).unwrap();
        let _ = client.recv_from(&mut buf).unwrap();
    }
    latencies_us.sort_unstable();
    let p50 = latencies_us[latencies_us.len() / 2];
    let p99 = latencies_us[(latencies_us.len() * 99) / 100];
    println!("[PERF] Allocate UDP latency (N=200): P50={p50}us, P99={p99}us");
    // In release mode P99 must be < 1000us (1 ms); in debug mode allow generous headroom.
    #[cfg(not(debug_assertions))]
    assert!(p99 < 1000, "Allocate P99 {p99}us exceeded 1 ms target");

    // 2. Measure ChannelData throughput (2,000 x 1,200B packets)
    let (_relay2, realm2, nonce2, key2) = setup_allocation(&client, server_addr, "perf", "perfpass");
    let tx_cb = TransactionId::random();
    let cb_req = build_response(
        0x0009,
        &tx_cb,
        &[
            Attribute::ChannelNumber(0x4001),
            Attribute::XorPeerAddress(to_mapped(peer_addr)),
            Attribute::Username("perf".into()),
            Attribute::Realm(realm2),
            Attribute::Nonce(nonce2),
        ],
        Some((&key2, IntegrityAlgorithm::Sha1)),
        false,
    )
    .unwrap();
    client.send_to(&cb_req, server_addr).unwrap();
    let _ = client.recv_from(&mut buf).unwrap();

    let payload = [0xABu8; 1200];
    let mut ch_pkt = [0u8; 1280];
    let ch_len = encode_channel_data(0x4001, &payload, false, &mut ch_pkt).unwrap();

    let t_start = Instant::now();
    let mut received = 0usize;
    for _ in 0..2000 {
        client.send_to(&ch_pkt[..ch_len], server_addr).unwrap();
        let (n, _) = peer.recv_from(&mut buf).unwrap();
        assert_eq!(n, 1200);
        received += 1;
    }
    let elapsed = t_start.elapsed().as_secs_f64();
    let mbps = (received as f64 * 1200.0 * 8.0) / (elapsed * 1_000_000.0);
    println!("[PERF] ChannelData single-thread loopback: {received} pkts in {elapsed:.3}s ({mbps:.1} Mbps)");

    control.stop();
    handle.join().unwrap();
}

#[test]
fn ffmpeg_real_h264_rtp_stream_over_turn_channel_data() {
    // Check ffmpeg availability
    if Command::new("ffmpeg")
        .arg("-version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_err()
    {
        println!("[FFMPEG] ffmpeg not found in PATH; skipping");
        return;
    }

    let auth = Arc::new(StaticCredentialStore::new(AuthConfig {
        realm: "ffmpeg.quickrelay".into(),
        instance_id: "relay-ffmpeg-1".into(),
        ..AuthConfig::default()
    }));
    auth.add_static_user("media", "mediapass");

    let (mut engine, control) = TurnEngine::bind(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        ShardConfig {
            relay_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            relay_port_min: 53600,
            relay_port_max: 53700,
            ..ShardConfig::default()
        },
        auth,
    )
    .unwrap();
    let server_addr = engine.local_addr();
    let handle = thread::spawn(move || {
        let _ = engine.run();
    });

    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let peer_addr = peer.local_addr().unwrap();

    // Local UDP socket receiving RTP from ffmpeg, which client encapsulates into TURN ChannelData
    let ffmpeg_in = UdpSocket::bind("127.0.0.1:0").unwrap();
    ffmpeg_in
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let ffmpeg_in_port = ffmpeg_in.local_addr().unwrap().port();

    let (_relay, realm, nonce, key) = setup_allocation(&client, server_addr, "media", "mediapass");
    let tx_cb = TransactionId::random();
    let cb_req = build_response(
        0x0009,
        &tx_cb,
        &[
            Attribute::ChannelNumber(0x4002),
            Attribute::XorPeerAddress(to_mapped(peer_addr)),
            Attribute::Username("media".into()),
            Attribute::Realm(realm),
            Attribute::Nonce(nonce),
        ],
        Some((&key, IntegrityAlgorithm::Sha1)),
        false,
    )
    .unwrap();
    client.send_to(&cb_req, server_addr).unwrap();
    let mut buf = [0u8; 2048];
    let _ = client.recv_from(&mut buf).unwrap();

    // Spawn ffmpeg generating 1s of 640x360@30fps H.264 RTP packets
    let mut child = Command::new("ffmpeg")
        .args([
            "-hide_banner",
            "-loglevel",
            "error",
            "-f",
            "lavfi",
            "-i",
            "testsrc=duration=1:size=640x360:rate=30",
            "-c:v",
            "libx264",
            "-preset",
            "ultrafast",
            "-tune",
            "zerolatency",
            "-f",
            "rtp",
            &format!("rtp://127.0.0.1:{ffmpeg_in_port}"),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn ffmpeg");

    let mut ch_buf = [0u8; 2048];
    let mut peer_buf = [0u8; 2048];
    let mut relayed_rtp_packets = 0usize;
    let mut relayed_rtp_bytes = 0usize;

    while let Ok((n, _)) = ffmpeg_in.recv_from(&mut buf) {
        if relayed_rtp_packets == 0 {
            let _ = ffmpeg_in.set_read_timeout(Some(Duration::from_millis(400)));
        }
        // Verify RTP v2 header (first two bits == 2)
        assert!(n >= 12 && (buf[0] >> 6) == 2, "invalid RTP packet from ffmpeg");
        let ch_len = encode_channel_data(0x4002, &buf[..n], false, &mut ch_buf).unwrap();
        client.send_to(&ch_buf[..ch_len], server_addr).unwrap();
        let (pn, _) = peer.recv_from(&mut peer_buf).unwrap();
        assert_eq!(&peer_buf[..pn], &buf[..n], "RTP payload corrupted in TURN relay");
        relayed_rtp_packets += 1;
        relayed_rtp_bytes += pn;
    }

    let _ = child.wait();
    println!(
        "[FFMPEG] Relayed {relayed_rtp_packets} real H.264 RTP packets ({relayed_rtp_bytes} bytes) via QuickRelay TURN ChannelData with 0 corruption"
    );
    assert!(
        relayed_rtp_packets >= 10,
        "expected >= 10 real RTP packets from ffmpeg, got {relayed_rtp_packets}"
    );

    control.stop();
    handle.join().unwrap();
}
