//! `wg-turn-proxy`: Lightweight UDP-to-TURN ChannelData proxy for WireGuard NAT traversal.
//!
//! Usage:
//!   wg-turn-proxy --turn-server 192.168.0.10:3478 --username alice --password pass123 \
//!                 --listen 127.0.0.1:51821 --peer-relay 192.168.0.10:52001
//!
//! Point WireGuard's `Endpoint` to `127.0.0.1:51821` (recommended MTU = 1380).

use std::io;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use clap::Parser;
use quickrelay_auth::long_term_key_md5;
use quickrelay_core::{decode_channel_data, encode_channel_data};
use quickrelay_protocol::address::MappedAddress;
use quickrelay_protocol::attribute::Attribute;
use quickrelay_protocol::integrity::IntegrityAlgorithm;
use quickrelay_protocol::message::{build_response, parse};
use quickrelay_protocol::TransactionId;

#[derive(Debug, Parser)]
#[command(
    name = "wg-turn-proxy",
    about = "Lightweight WireGuard UDP-to-TURN ChannelData proxy for QuickRelay"
)]
struct Cli {
    /// QuickRelay TURN server UDP address (e.g. 192.168.0.10:3478).
    #[arg(long)]
    turn_server: SocketAddr,

    /// TURN username.
    #[arg(long)]
    username: String,

    /// TURN password (or Ephemeral HMAC credential).
    #[arg(long)]
    password: String,

    /// Local UDP address for WireGuard to send/receive packets (e.g. 127.0.0.1:51821).
    #[arg(long, default_value = "127.0.0.1:51821")]
    listen: SocketAddr,

    /// Remote peer's TURN relay (or direct) UDP address.
    #[arg(long)]
    peer_relay: SocketAddr,

    /// TURN ChannelData channel number (0x4000..=0x7FFF).
    #[arg(long, default_value_t = 0x4000)]
    channel: u16,
}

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
        SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::new(a, b, c, d)), m.port)
    } else {
        SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::from(m.ip)), m.port)
    }
}

fn main() -> Result<(), String> {
    let cli = Cli::parse();

    let turn_sock = UdpSocket::bind("0.0.0.0:0").map_err(|e| e.to_string())?;
    turn_sock
        .set_read_timeout(Some(Duration::from_secs(3)))
        .map_err(|e| e.to_string())?;

    // 1. Unauthenticated Allocate -> 401 REALM + NONCE
    let tx1 = TransactionId::random();
    let req1 = build_response(
        0x0003,
        &tx1,
        &[Attribute::RequestedTransport("UDP".into())],
        None,
        false,
    )
    .map_err(|e| format!("build allocate: {e}"))?;
    turn_sock
        .send_to(&req1, cli.turn_server)
        .map_err(|e| e.to_string())?;

    let mut buf = [0u8; 65_536];
    let (n, _) = turn_sock
        .recv_from(&mut buf)
        .map_err(|e| format!("turn challenge timeout: {e}"))?;
    let resp1 = parse(&buf[..n]).map_err(|e| format!("parse 401: {e}"))?;
    let mut realm = String::new();
    let mut nonce = String::new();
    for a in &resp1.attributes {
        match a {
            Attribute::Realm(r) => realm = r.clone(),
            Attribute::Nonce(v) => nonce = v.clone(),
            _ => {}
        }
    }
    if realm.is_empty() || nonce.is_empty() {
        return Err("TURN server did not return REALM/NONCE".into());
    }

    // 2. Authenticated Allocate
    let key = long_term_key_md5(&cli.username, &realm, &cli.password);
    let tx2 = TransactionId::random();
    let req2 = build_response(
        0x0003,
        &tx2,
        &[
            Attribute::RequestedTransport("UDP".into()),
            Attribute::Username(cli.username.clone()),
            Attribute::Realm(realm.clone()),
            Attribute::Nonce(nonce.clone()),
        ],
        Some((&key, IntegrityAlgorithm::Sha1)),
        false,
    )
    .map_err(|e| format!("build auth allocate: {e}"))?;
    turn_sock
        .send_to(&req2, cli.turn_server)
        .map_err(|e| e.to_string())?;
    let (n, _) = turn_sock
        .recv_from(&mut buf)
        .map_err(|e| format!("allocate response error: {e}"))?;
    let resp2 = parse(&buf[..n]).map_err(|e| format!("parse allocate: {e}"))?;
    let relay_addr = resp2
        .attributes
        .iter()
        .find_map(|a| match a {
            Attribute::XorRelayedAddress(m) => Some(from_mapped(m)),
            _ => None,
        })
        .ok_or_else(|| "Allocate failed: missing XOR-RELAYED-ADDRESS".to_string())?;

    // 3. ChannelBind to peer_relay
    let tx3 = TransactionId::random();
    let req3 = build_response(
        0x0009,
        &tx3,
        &[
            Attribute::ChannelNumber(cli.channel),
            Attribute::XorPeerAddress(to_mapped(cli.peer_relay)),
            Attribute::Username(cli.username.clone()),
            Attribute::Realm(realm.clone()),
            Attribute::Nonce(nonce.clone()),
        ],
        Some((&key, IntegrityAlgorithm::Sha1)),
        false,
    )
    .map_err(|e| format!("build channel_bind: {e}"))?;
    turn_sock
        .send_to(&req3, cli.turn_server)
        .map_err(|e| e.to_string())?;
    let _ = turn_sock
        .recv_from(&mut buf)
        .map_err(|e| format!("channel_bind error: {e}"))?;

    let local_sock = UdpSocket::bind(cli.listen).map_err(|e| e.to_string())?;
    local_sock.set_nonblocking(true).map_err(|e| e.to_string())?;
    turn_sock.set_nonblocking(true).map_err(|e| e.to_string())?;

    println!(
        "wg-turn-proxy ready | local_wg={} | allocated_relay={} | peer_relay={} | channel=0x{:04x}",
        cli.listen, relay_addr, cli.peer_relay, cli.channel
    );

    let mut wg_peer: Option<SocketAddr> = None;
    let mut ch_buf = [0u8; 65_536];
    let mut last_refresh = Instant::now();

    loop {
        let mut did_work = false;

        // WireGuard -> QuickRelay (ChannelData)
        match local_sock.recv_from(&mut buf) {
            Ok((n, src)) => {
                wg_peer = Some(src);
                if let Some(ch_len) = encode_channel_data(cli.channel, &buf[..n], false, &mut ch_buf)
                {
                    let _ = turn_sock.send_to(&ch_buf[..ch_len], cli.turn_server);
                }
                did_work = true;
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(_) => {}
        }

        // QuickRelay (ChannelData) -> WireGuard
        match turn_sock.recv_from(&mut buf) {
            Ok((n, _)) => {
                if let Some((ch, payload)) = decode_channel_data(&buf[..n]) {
                    if ch == cli.channel {
                        if let Some(dst) = wg_peer {
                            let _ = local_sock.send_to(payload, dst);
                        }
                    }
                }
                did_work = true;
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(_) => {}
        }

        // Keep allocation & channel alive every 240s
        if last_refresh.elapsed() >= Duration::from_secs(240) {
            let tx_r = TransactionId::random();
            if let Ok(req_r) = build_response(
                0x0004,
                &tx_r,
                &[
                    Attribute::Lifetime(600),
                    Attribute::Username(cli.username.clone()),
                    Attribute::Realm(realm.clone()),
                    Attribute::Nonce(nonce.clone()),
                ],
                Some((&key, IntegrityAlgorithm::Sha1)),
                false,
            ) {
                let _ = turn_sock.send_to(&req_r, cli.turn_server);
            }
            last_refresh = Instant::now();
        }

        if !did_work {
            std::thread::sleep(Duration::from_micros(200));
        }
    }
}
