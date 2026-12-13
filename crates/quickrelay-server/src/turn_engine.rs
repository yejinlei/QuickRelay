//! Single-threaded lock-free TURN UDP/ChannelData relay worker (`TurnEngine`).
//!
//! Combines `quickrelay-protocol`, `quickrelay-auth`, and `quickrelay-core`
//! inside a single `mio::Poll` loop. Relay sockets are registered directly on
//! the same `Poll` instance so client↔peer forwarding requires zero locks and
//! zero per-packet heap allocations on the ChannelData fast path.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mio::net::UdpSocket;
use mio::{Events, Interest, Poll, Token};

#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;

use quickrelay_auth::{AuthError, CredentialProvider};
use quickrelay_core::{
    decode_channel_data, encode_channel_data, is_channel_data, AllocShard, ClientTransport,
    FiveTuple, ShardConfig, TurnError, TRANSPORT_TCP, TRANSPORT_UDP,
};
use quickrelay_protocol::address::MappedAddress;
use quickrelay_protocol::attribute::{Attribute, ErrorCode};
use quickrelay_protocol::integrity::IntegrityAlgorithm;
use quickrelay_protocol::message::{build_response, parse};
use quickrelay_protocol::message_type::{Class, Method, MessageType};
use quickrelay_protocol::TransactionId;

use crate::peer_tcp::{self, PeerTcpCommand, PeerTcpEvent};
use crate::tcp_frontend::ClientWriterCmd;

#[inline]
fn to_mapped(addr: SocketAddr) -> MappedAddress {
    match addr.ip() {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            MappedAddress::from_ipv4(o[0], o[1], o[2], o[3], addr.port())
        }
        IpAddr::V6(v6) => MappedAddress::from_ipv6(v6.octets(), addr.port()),
    }
}

#[inline]
fn from_mapped(m: &MappedAddress) -> SocketAddr {
    if let Some((a, b, c, d)) = m.ipv4() {
        SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::new(a, b, c, d)), m.port)
    } else {
        SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::from(m.ip)), m.port)
    }
}

const LISTENER_TOKEN: Token = Token(0);
const FIRST_RELAY_TOKEN: usize = 1;

#[cfg(unix)]
fn bind_udp_reuse_port(addr: SocketAddr) -> io::Result<UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let sock = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_reuse_address(true)?;
    sock.set_reuse_port(true)?;
    sock.bind(&addr.into())?;
    sock.set_nonblocking(true)?;
    Ok(UdpSocket::from_std(sock.into()))
}

/// Events delivered by the Tokio-free TCP/TLS front-end to the single
/// data-plane thread that owns `AllocShard`.
#[derive(Debug)]
pub enum TcpEvent {
    /// A connection was accepted. `sink` receives writer commands; the
    /// writer thread handles RFC 4571 framing vs raw data.
    Connected {
        client_addr: SocketAddr,
        server_addr: SocketAddr,
        transport: ClientTransport,
        sink: mpsc::Sender<ClientWriterCmd>,
        mode: Arc<std::sync::atomic::AtomicU8>,
        /// Engine → reader verdict after ConnectionBind processing.
        mode_tx: mpsc::Sender<u8>,
    },
    /// One complete RFC 4571 frame (STUN/TURN message or ChannelData).
    Frame {
        client_addr: SocketAddr,
        server_addr: SocketAddr,
        transport: ClientTransport,
        payload: Vec<u8>,
    },
    /// Raw application bytes from a bound RFC 6062 data connection.
    Raw {
        client_addr: SocketAddr,
        server_addr: SocketAddr,
        transport: ClientTransport,
        payload: Vec<u8>,
    },
    /// The connection closed; the engine releases its allocation and sink.
    Closed {
        client_addr: SocketAddr,
        server_addr: SocketAddr,
        transport: ClientTransport,
    },
}

/// Cloneable bridge between TCP/TLS connection threads and the data plane.
#[derive(Clone)]
pub struct TcpBridge {
    tx: mpsc::Sender<TcpEvent>,
}

impl TcpBridge {
    pub fn send(&self, event: TcpEvent) -> Result<(), mpsc::SendError<TcpEvent>> {
        self.tx.send(event)
    }
}

/// Lock-free counters updated by [`TurnEngine`] and scraped by `quickrelay-metrics`.
#[derive(Debug, Default)]
pub struct TurnCounters {
    pub active_allocations: AtomicU64,
    pub allocate_requests: AtomicU64,
    pub allocate_errors: AtomicU64,
    pub relayed_packets_c2p: AtomicU64,
    pub relayed_packets_p2c: AtomicU64,
    pub relayed_bytes_c2p: AtomicU64,
    pub relayed_bytes_p2c: AtomicU64,
    pub dropped_packets: AtomicU64,
    /// TURN-specific control-plane request counters.
    pub permission_create_requests: AtomicU64,
    pub channel_bind_requests: AtomicU64,
    pub connect_requests: AtomicU64,
    pub connection_bind_requests: AtomicU64,
    /// Population gauges (scraped at tick time, set by iterating the shard).
    pub active_permissions: AtomicU64,
    pub active_channels: AtomicU64,
    pub active_tcp_pending: AtomicU64,
    /// Per-user cumulative relayed bytes, refreshed by the engine at each
    /// control-plane tick from `AllocShard::user_bytes_snapshot`. Read by the
    /// metrics registry to publish `relayed_bytes_per_user_total`.
    pub relayed_bytes_by_user: std::sync::Mutex<std::collections::HashMap<String, u64>>,
}

/// Handle to stop or drain a running [`TurnEngine`] from another thread.
#[derive(Clone)]
pub struct TurnControl {
    stop: Arc<AtomicBool>,
    drain: Arc<AtomicBool>,
    max_bps: Arc<AtomicU64>,
    counters: Arc<TurnCounters>,
}

impl TurnControl {
    pub fn stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
    }

    pub fn set_draining(&self, draining: bool) {
        self.drain.store(draining, Ordering::Relaxed);
    }

    pub fn is_draining(&self) -> bool {
        self.drain.load(Ordering::Relaxed)
    }

    /// Update the default bandwidth limit applied to future allocations.
    /// `0` means unlimited. Existing allocations keep their original limiter.
    pub fn set_max_bps(&self, bps: u64) {
        self.max_bps.store(bps, Ordering::Relaxed);
    }

    pub fn counters(&self) -> &Arc<TurnCounters> {
        &self.counters
    }
}

/// Lock-free TURN relay worker bound to one UDP listening socket.
pub struct TurnEngine {
    poll: Poll,
    listener: UdpSocket,
    server_addr: SocketAddr,
    auth: Arc<dyn CredentialProvider>,
    shard: AllocShard,
    next_token: usize,
    /// Token -> (relay_addr, socket)
    relays_by_token: HashMap<Token, (SocketAddr, UdpSocket)>,
    /// relay_addr -> Token
    token_by_relay: HashMap<SocketAddr, Token>,
    /// Pre-bound / recycled relay sockets (relay_addr -> (Token, UdpSocket)) to avoid
    /// per-Allocate bind() syscalls on the hot path.
    idle_relays: HashMap<SocketAddr, (Token, UdpSocket)>,
    stop: Arc<AtomicBool>,
    drain: Arc<AtomicBool>,
    max_bps: Arc<AtomicU64>,
    counters: Arc<TurnCounters>,
    tcp_rx: Option<mpsc::Receiver<TcpEvent>>,
    /// Client 5-tuple -> writer channel for TCP/TLS connections.
    tcp_sinks: HashMap<FiveTuple, mpsc::Sender<ClientWriterCmd>>,
    /// Client data connection -> reader mode flag.
    data_raw_flags: HashMap<FiveTuple, Arc<std::sync::atomic::AtomicU8>>,
    /// Client data connection -> reader verdict channel.
    data_mode_tx: HashMap<FiveTuple, mpsc::Sender<u8>>,
    /// Peer TCP (RFC 6062 §4) 事件通道。
    peer_rx: Option<mpsc::Receiver<PeerTcpEvent>>,
    /// 同一通道的发送端（spawn_connect 用）。
    peer_sender: Option<mpsc::Sender<PeerTcpEvent>>,
    /// peer SocketAddr -> writer channel（engine 写 peer TCP）。
    peer_writers: HashMap<SocketAddr, mpsc::Sender<PeerTcpCommand>>,
    /// CONNECTION-ID -> pending Connect request. Success is deferred until
    /// the peer TCP connection is actually established; failure returns 447.
    pending_connect_tx: HashMap<Vec<u8>, PendingConnect>,
    /// TCP allocation relay listeners (one per relay address).
    tcp_relay_listeners: HashMap<SocketAddr, tokio::task::JoinHandle<()>>,
}

#[derive(Debug, Clone)]
struct PendingConnect {
    control: FiveTuple,
    txid: [u8; 12],
    response_key: Vec<u8>,
    algorithm: IntegrityAlgorithm,
}

impl TurnEngine {
    /// Bind the TURN UDP listener and initialize the lock-free `AllocShard`.
    pub fn bind(
        listen_addr: SocketAddr,
        shard_config: ShardConfig,
        auth: Arc<dyn CredentialProvider>,
    ) -> io::Result<(Self, TurnControl)> {
        let (engine, control, _bridge) = Self::bind_inner(listen_addr, shard_config, auth, None)?;
        Ok((engine, control))
    }

    /// Like [`TurnEngine::bind`], but sets `SO_REUSEPORT` before bind so
    /// multiple worker processes/threads can share the same UDP port.
    #[cfg(unix)]
    pub fn bind_reuse_port(
        listen_addr: SocketAddr,
        shard_config: ShardConfig,
        auth: Arc<dyn CredentialProvider>,
    ) -> io::Result<(Self, TurnControl, TcpBridge)> {
        let (tx, rx) = mpsc::channel();
        let (engine, control, _) = Self::bind_inner_with(
            listen_addr,
            shard_config,
            auth,
            Some(rx),
            true,
        )?;
        Ok((engine, control, TcpBridge { tx }))
    }

    /// Bind UDP plus create the channel used by the TCP/TLS front-end.
    pub fn bind_with_tcp(
        listen_addr: SocketAddr,
        shard_config: ShardConfig,
        auth: Arc<dyn CredentialProvider>,
    ) -> io::Result<(Self, TurnControl, TcpBridge)> {
        let (tx, rx) = mpsc::channel();
        let (engine, control, _) =
            Self::bind_inner(listen_addr, shard_config, auth, Some(rx))?;
        Ok((engine, control, TcpBridge { tx }))
    }

    fn bind_inner(
        listen_addr: SocketAddr,
        shard_config: ShardConfig,
        auth: Arc<dyn CredentialProvider>,
        tcp_rx: Option<mpsc::Receiver<TcpEvent>>,
    ) -> io::Result<(Self, TurnControl, Option<TcpBridge>)> {
        Self::bind_inner_with(listen_addr, shard_config, auth, tcp_rx, false)
    }

    fn bind_inner_with(
        listen_addr: SocketAddr,
        shard_config: ShardConfig,
        auth: Arc<dyn CredentialProvider>,
        tcp_rx: Option<mpsc::Receiver<TcpEvent>>,
        reuse_port: bool,
    ) -> io::Result<(Self, TurnControl, Option<TcpBridge>)> {
        let poll = Poll::new()?;
        let mut listener = if reuse_port {
            #[cfg(unix)]
            {
                bind_udp_reuse_port(listen_addr)?
            }
            #[cfg(not(unix))]
            {
                let _ = reuse_port;
                UdpSocket::bind(listen_addr)?
            }
        } else {
            UdpSocket::bind(listen_addr)?
        };
        let server_addr = listener.local_addr()?;
        poll.registry()
            .register(&mut listener, LISTENER_TOKEN, Interest::READABLE)?;

        let initial_max_bps = shard_config.max_bps_per_alloc;
        let shard = AllocShard::new(shard_config)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;

        let stop = Arc::new(AtomicBool::new(false));
        let drain = Arc::new(AtomicBool::new(false));
        let max_bps = Arc::new(AtomicU64::new(initial_max_bps));
        let counters = Arc::new(TurnCounters::default());
        let control = TurnControl {
            stop: Arc::clone(&stop),
            drain: Arc::clone(&drain),
            max_bps: Arc::clone(&max_bps),
            counters: Arc::clone(&counters),
        };

        Ok((
            Self {
                poll,
                listener,
                server_addr,
                auth,
                shard,
                next_token: FIRST_RELAY_TOKEN,
                relays_by_token: HashMap::new(),
                token_by_relay: HashMap::new(),
                idle_relays: HashMap::new(),
                stop,
                drain,
                max_bps,
                counters,
                tcp_rx,
                tcp_sinks: HashMap::new(),
                data_raw_flags: HashMap::new(),
                data_mode_tx: HashMap::new(),
                peer_rx: None,
                peer_sender: None,
                peer_writers: HashMap::new(),
                pending_connect_tx: HashMap::new(),
                tcp_relay_listeners: HashMap::new(),
            },
            control,
            None,
        ))
    }

    /// 像 [`bind_with_tcp`] 一样同时打开 RFC 6062 peer TCP 事件通道。
    pub fn bind_with_peer_tcp(
        listen_addr: SocketAddr,
        shard_config: ShardConfig,
        auth: Arc<dyn CredentialProvider>,
    ) -> io::Result<(Self, TurnControl, TcpBridge)> {
        let (tcp_tx, tcp_rx) = mpsc::channel();
        let (peer_tx, peer_rx) = mpsc::channel();
        let (mut engine, control, _) =
            Self::bind_inner(listen_addr, shard_config, auth, Some(tcp_rx))?;
        engine.peer_rx = Some(peer_rx);
        engine.peer_sender = Some(peer_tx);
        Ok((engine, control, TcpBridge { tx: tcp_tx }))
    }

    /// Ensure the process-wide Tokio runtime for peer TCP tasks exists and
    /// return its handle. Called once from `main` and from tests. The runtime
    /// is intentionally leaked so it lives for the whole process and remains
    /// usable from synchronous data-plane threads.
    pub fn ensure_peer_runtime() -> io::Result<tokio::runtime::Handle> {
        use std::sync::OnceLock;
        static PEER_RT: OnceLock<tokio::runtime::Handle> = OnceLock::new();
        if let Some(h) = PEER_RT.get() {
            return Ok(h.clone());
        }
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?;
        let handle = rt.handle().clone();
        let _ = PEER_RT.set(handle.clone());
        std::mem::forget(rt);
        Ok(handle)
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.server_addr
    }

    /// Run the event loop until `TurnControl::stop()` is called.
    pub fn run(&mut self) -> io::Result<()> {
        let mut events = Events::with_capacity(1024);
        // Reusable stack buffers: zero per-packet heap allocation on the hot path.
        let mut recv_buf = [0u8; 65_536];
        let mut send_buf = [0u8; 65_536];

        while !self.stop.load(Ordering::Relaxed) {
            self.shard.set_draining(self.drain.load(Ordering::Relaxed));
            self.shard
                .set_default_max_bps(self.max_bps.load(Ordering::Relaxed));

            if let Err(e) = self.poll.poll(&mut events, Some(Duration::from_millis(20))) {
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(e);
            }

            let now = unix_now_secs();
            self.drain_tcp_events(now);
            self.drain_peer_events(now);
            for event in events.iter() {
                if event.token() == LISTENER_TOKEN {
                    #[cfg(target_os = "linux")]
                    {
                        // One `recvmmsg` per readiness burst: a client under
                        // load can queue many datagrams behind a single event.
                        use quickrelay_transport::batch;
                        let fd = self.listener.as_raw_fd();
                        if let Ok(pkts) =
                            batch::recv_batch_fd(fd, batch::MAX_BATCH_SIZE, recv_buf.len())
                        {
                            for p in pkts {
                                self.handle_client_datagram(&p.data, p.src, now);
                            }
                            continue;
                        }
                    }
                    #[cfg(not(target_os = "linux"))]
                    loop {
                        match self.listener.recv_from(&mut recv_buf) {
                            Ok((n, src)) => {
                                self.handle_client_datagram(&recv_buf[..n], src, now);
                            }
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                            Err(_) => break,
                        }
                    }
                } else {
                    let tok = event.token();
                    self.handle_relay_readable(tok, &mut recv_buf, &mut send_buf, now);
                }
            }

            // Non-O(N) expiry sweep on every tick.
            let freed = self.shard.sweep_expired(now);
            for relay_addr in freed {
                self.close_relay_socket(relay_addr);
            }
            let stale_peers = self.shard.sweep_pending_tcp(now);
            for (relay_addr, peer_addr) in stale_peers {
                self.close_peer_writer(&peer_addr);
                let stale_ids: Vec<Vec<u8>> = self
                    .pending_connect_tx
                    .keys()
                    .filter(|id| {
                        self.shard
                            .connection_by_id(id)
                            .map(|(_, r, p, _)| r == relay_addr && p == peer_addr)
                            .unwrap_or(false)
                    })
                    .cloned()
                    .collect();
                for id in stale_ids {
                    self.pending_connect_tx.remove(&id);
                }
            }

            // Recompute population gauges cheaply (one pass over active allocs).
            let (perms, chans, pending_tcp) = self.shard.population_counts();
            self.counters.active_permissions.store(perms as u64, Ordering::Relaxed);
            self.counters.active_channels.store(chans as u64, Ordering::Relaxed);
            self.counters.active_tcp_pending.store(pending_tcp as u64, Ordering::Relaxed);
            self.counters
                .active_allocations
                .store(self.shard.active_allocations() as u64, Ordering::Relaxed);
            // Refresh per-user byte totals (one O(N) pass; fine at tick rate).
            *self.counters.relayed_bytes_by_user.lock().unwrap() =
                self.shard.user_bytes_snapshot();
        }
        Ok(())
    }

    fn drain_tcp_events(&mut self, now: u64) {
        let Some(rx) = self.tcp_rx.take() else {
            return;
        };
        loop {
            match rx.try_recv() {
                Ok(TcpEvent::Connected {
                    client_addr,
                    server_addr,
                    transport,
                    sink,
                    mode,
                    mode_tx,
                }) => {
                    let tuple = FiveTuple {
                        client_addr,
                        server_addr,
                        transport,
                    };
                    self.tcp_sinks.insert(tuple, sink);
                    self.data_raw_flags.insert(tuple, mode);
                    self.data_mode_tx.insert(tuple, mode_tx);
                }
                Ok(TcpEvent::Frame {
                    client_addr,
                    server_addr,
                    transport,
                    payload,
                }) => {
                    let tuple = FiveTuple {
                        client_addr,
                        server_addr,
                        transport,
                    };
                    self.handle_client_payload(&payload, tuple, now);
                }
                Ok(TcpEvent::Raw {
                    client_addr,
                    server_addr,
                    transport,
                    payload,
                }) => {
                    let tuple = FiveTuple {
                        client_addr,
                        server_addr,
                        transport,
                    };
                    self.handle_client_raw(tuple, &payload, now);
                }
                Ok(TcpEvent::Closed {
                    client_addr,
                    server_addr,
                    transport,
                }) => {
                    let tuple = FiveTuple {
                        client_addr,
                        server_addr,
                        transport,
                    };
                    self.tcp_sinks.remove(&tuple);
                    self.data_raw_flags.remove(&tuple);
                    self.data_mode_tx.remove(&tuple);

                    // A bound client data connection only tears down its own
                    // peer connection; the control allocation stays alive.
                    if let Some((relay_addr, peer_addr)) =
                        self.shard.remove_data_connection(&tuple)
                    {
                        self.close_peer_writer(&peer_addr);
                        let _ = self.shard.remove_tcp_peer(relay_addr, peer_addr);
                        continue;
                    }

                    // Control connection closed: release the whole allocation
                    // immediately (RFC 6062 §6.2 / RFC 8656).
                    if let Some(username) = self
                        .shard
                        .allocation_username(&tuple)
                        .map(|s| s.to_owned())
                    {
                        let peers: Vec<SocketAddr> = self
                            .shard
                            .tcp_peers_for_control(&tuple)
                            .into_iter()
                            .collect();
                        for peer in peers {
                            self.close_peer_writer(&peer);
                        }
                        if let Ok((_lifetime, Some(addr))) =
                            self.shard.refresh(tuple, &username, Some(0), now)
                        {
                            self.close_relay_socket(addr);
                        }
                    }
                }
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => break,
            }
        }
        self.tcp_rx = Some(rx);
    }

    /// 排空 RFC 6062 peer TCP 事件通道。
    fn drain_peer_events(&mut self, now: u64) {
        let Some(rx) = self.peer_rx.take() else {
            return;
        };
        loop {
            match rx.try_recv() {
                Ok(PeerTcpEvent::Connected {
                    relay_addr,
                    peer_addr,
                    conn_id,
                    writer,
                }) => {
                    self.peer_writers.insert(peer_addr, writer);
                    if let Some(pending) = self.pending_connect_tx.remove(&conn_id) {
                        let attrs = [Attribute::ConnectionId(conn_id.clone())];
                        if let Ok(wire) = build_response(
                            0x010A,
                            &TransactionId::from_bytes(pending.txid),
                            &attrs,
                            Some((&pending.response_key, pending.algorithm)),
                            false,
                        ) {
                            let _ = self.send_to_client(pending.control, &wire);
                        }
                    }
                    let _ = relay_addr;
                }
                Ok(PeerTcpEvent::Frame {
                    relay_addr,
                    peer_addr,
                    payload,
                }) => {
                    self.forward_peer_tcp_to_client(relay_addr, peer_addr, &payload, now);
                }
                Ok(PeerTcpEvent::Closed {
                    relay_addr,
                    peer_addr,
                }) => {
                    self.peer_writers.remove(&peer_addr);
                    if let Some(peer) = self.shard.remove_tcp_peer(relay_addr, peer_addr) {
                        if let Some(data_tuple) = peer.client_data {
                            self.close_client_data(&data_tuple);
                        }
                    }
                }
                Ok(PeerTcpEvent::ConnectFailed {
                    relay_addr,
                    peer_addr,
                    conn_id,
                    reason: _,
                }) => {
                    self.peer_writers.remove(&peer_addr);
                    self.shard.remove_tcp_peer(relay_addr, peer_addr);
                    if let Some(pending) = self.pending_connect_tx.remove(&conn_id) {
                        self.send_turn_error(
                            0x011A,
                            &TransactionId::from_bytes(pending.txid),
                            pending.control,
                            &TurnError::ConnectionFailure,
                            Some((&pending.response_key, pending.algorithm)),
                        );
                    }
                }
                Ok(PeerTcpEvent::Incoming {
                    relay_addr,
                    peer_addr,
                    stream,
                }) => {
                    let conn_id = new_connection_id();
                    match self.shard.accept_peer_tcp(
                        relay_addr,
                        peer_addr,
                        conn_id.clone(),
                        now,
                    ) {
                        Ok((control, _)) => {
                            if let Some(events) = self.peer_sender.clone() {
                                let _ = peer_tcp::spawn_accepted(
                                    events,
                                    relay_addr,
                                    peer_addr,
                                    conn_id.clone(),
                                    stream,
                                );
                            }
                            let txid = TransactionId::random();
                            let attrs = [
                                Attribute::ConnectionId(conn_id),
                                Attribute::XorPeerAddress(to_mapped(peer_addr)),
                            ];
                            // ConnectionAttempt has no MESSAGE-INTEGRITY: it is
                            // an indication sent on the authenticated control
                            // connection (RFC 6062 §5.3).
                            if let Ok(wire) = build_response(0x001C, &txid, &attrs, None, false) {
                                let _ = self.send_to_client(control, &wire);
                            }
                        }
                        Err(_) => {
                            // No permission / duplicate / unknown relay: drop.
                            drop(stream);
                            self.counters.dropped_packets.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => break,
            }
        }
        self.peer_rx = Some(rx);
    }

    /// Peer TCP → client。已 ConnectionBind 的数据连接收到原始字节；
    /// 未绑定的 pending 连接在绑定前不转发任何应用数据（RFC 6062 §4.5）。
    fn forward_peer_tcp_to_client(
        &mut self,
        relay_addr: SocketAddr,
        peer_addr: SocketAddr,
        payload: &[u8],
        now: u64,
    ) {
        let Some((control_tuple, _relay, _peer, bound)) = self
            .shard
            .connection_by_id_for_peer(relay_addr, peer_addr)
        else {
            return;
        };
        let Some(data_tuple) = self.shard.data_tuple_for_peer(relay_addr, peer_addr) else {
            let _ = (control_tuple, bound, now);
            return;
        };
        if !bound {
            return;
        }
        // Rate limit per allocation, but do not create permissions or wrap
        // bytes: TCP data connections are raw octet streams.
        if !self.shard.allow_tcp_payload(relay_addr, payload.len(), now) {
            self.counters.dropped_packets.fetch_add(1, Ordering::Relaxed);
            return;
        }
        if let Some(sink) = self.tcp_sinks.get(&data_tuple) {
            if sink.send(ClientWriterCmd::Raw(payload.to_vec())).is_ok() {
                self.counters.relayed_packets_p2c.fetch_add(1, Ordering::Relaxed);
                self.counters
                    .relayed_bytes_p2c
                    .fetch_add(payload.len() as u64, Ordering::Relaxed);
                self.shard.note_relayed(relay_addr, payload.len());
            }
        }
    }

    /// Raw bytes from a bound client data connection → peer TCP.
    fn handle_client_raw(&mut self, data_tuple: FiveTuple, payload: &[u8], now: u64) {
        let Some((relay_addr, peer_addr)) = self.shard.data_connection_peer(&data_tuple) else {
            self.counters.dropped_packets.fetch_add(1, Ordering::Relaxed);
            return;
        };
        if !self.shard.allow_tcp_payload(relay_addr, payload.len(), now) {
            self.counters.dropped_packets.fetch_add(1, Ordering::Relaxed);
            return;
        }
        if let Some(writer) = self.peer_writers.get(&peer_addr) {
            if writer.send(PeerTcpCommand::Data(payload.to_vec())).is_ok() {
                self.counters.relayed_packets_c2p.fetch_add(1, Ordering::Relaxed);
                self.counters
                    .relayed_bytes_c2p
                    .fetch_add(payload.len() as u64, Ordering::Relaxed);
                self.shard.note_relayed(relay_addr, payload.len());
            }
        }
    }

    fn close_peer_writer(&mut self, peer_addr: &SocketAddr) {
        if let Some(writer) = self.peer_writers.remove(peer_addr) {
            let _ = writer.send(PeerTcpCommand::Close);
        }
    }

    fn close_client_data(&mut self, tuple: &FiveTuple) {
        if let Some(sink) = self.tcp_sinks.remove(tuple) {
            let _ = sink.send(ClientWriterCmd::Close);
        }
        self.data_raw_flags.remove(tuple);
    }

    /// Send a STUN/TURN/ChannelData payload back to the client. UDP uses the
    /// listener socket; TCP/TLS is handed to that connection's writer thread.
    fn send_to_client(&self, tuple: FiveTuple, payload: &[u8]) -> io::Result<()> {
        match tuple.transport {
            ClientTransport::Udp => self.listener.send_to(payload, tuple.client_addr).map(|_| ()),
            ClientTransport::Tcp | ClientTransport::Tls => self
                .tcp_sinks
                .get(&tuple)
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "TCP connection gone"))?
                .send(ClientWriterCmd::Frame(payload.to_vec()))
                .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "TCP writer gone")),
        }
    }

    fn handle_client_datagram(&mut self, data: &[u8], client_addr: SocketAddr, now: u64) {
        let five_tuple = FiveTuple {
            client_addr,
            server_addr: self.server_addr,
            transport: ClientTransport::Udp,
        };
        self.handle_client_payload(data, five_tuple, now);
    }

    fn handle_client_payload(&mut self, data: &[u8], five_tuple: FiveTuple, now: u64) {
        let client_addr = five_tuple.client_addr;

        // On TCP/TLS, ChannelData is padded to a 4-byte boundary and the
        // length field excludes padding (RFC 8656 §11.5). `decode_channel_data`
        // already returns exactly the declared payload slice.
        // Fast path: ChannelData (0x4000..=0x7FFF), zero heap allocations.
        if is_channel_data(data) {
            if let Some((ch, payload)) = decode_channel_data(data) {
                match self
                    .shard
                    .authorize_channel_to_peer(five_tuple, ch, payload.len(), now)
                {
                    Ok((relay_addr, peer_addr)) => {
                        // RFC 6062 TCP allocations use dedicated raw data
                        // connections, never Send Indications. UDP relay only.
                        if let Some(&tok) = self.token_by_relay.get(&relay_addr) {
                            if let Some((_, sock)) = self.relays_by_token.get(&tok) {
                                let sent = sock
                                    .send_to(payload, peer_addr)
                                    .map(|_| true)
                                    .unwrap_or(false);
                                if sent {
                                    self.counters.relayed_packets_c2p.fetch_add(1, Ordering::Relaxed);
                                    self.counters.relayed_bytes_c2p.fetch_add(payload.len() as u64, Ordering::Relaxed);
                                    return;
                                }
                            }
                        }
                    }
                    Err(_) => {
                        self.counters.dropped_packets.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
            return;
        }

        // STUN/TURN control or Send Indication.
        let Ok(msg) = parse(data) else {
            self.counters.dropped_packets.fetch_add(1, Ordering::Relaxed);
            return;
        };

        let txid = msg.header.transaction_id();
        match (msg.header.msg_type.method(), msg.header.msg_type.class()) {
            (Method::Binding, Class::Request) => {
                // Graceful drain: a Binding request is an unauthenticated
                // liveness probe, so it cannot go through the TURN
                // challenge. When this instance is draining, answer it with
                // the same 300 Try Alternate the TURN path sends, so a
                // load balancer steering on Binding responses moves new
                // clients to the alternate instance instead of learning
                // this one is still up.
                if self.drain.load(Ordering::Relaxed) {
                    // STUN Binding error type: `0x0111` (BINDING_ERROR).
                    if let Some(alt) = self.shard.alternate_server() {
                        self.send_turn_error(
                            MessageType::BINDING_ERROR.bits(),
                            &txid,
                            five_tuple,
                            &TurnError::TryAlternate(alt),
                            None,
                        );
                    } else {
                        // No peer to hand the client to: say this instance
                        // is unavailable rather than claim it is up.
                        self.send_turn_error(
                            MessageType::BINDING_ERROR.bits(),
                            &txid,
                            five_tuple,
                            &TurnError::InsufficientCapacity("instance is draining"),
                            None,
                        );
                    }
                    return;
                }
                let attrs = [Attribute::XorMappedAddress(to_mapped(client_addr))];
                if let Ok(wire) = build_response(0x0101, &txid, &attrs, None, false) {
                    let _ = self.send_to_client(five_tuple, &wire);
                }
            }
            (Method::Send, Class::Indication) => {
                let mut peer_addr = None;
                let mut payload: Option<&[u8]> = None;
                for attr in &msg.attributes {
                    match attr {
                        Attribute::XorPeerAddress(addr) => peer_addr = Some(from_mapped(addr)),
                        Attribute::Data(bytes) => payload = Some(bytes.as_slice()),
                        _ => {}
                    }
                }
                if let (Some(peer), Some(body)) = (peer_addr, payload) {
                    match self
                        .shard
                        .authorize_client_to_peer(five_tuple, peer, body.len(), now)
                    {
                        Ok(relay_addr) => {
                            // UDP allocations relay via their UDP socket.
                            // TCP allocations must use a bound data connection.
                            if let Some(&tok) = self.token_by_relay.get(&relay_addr) {
                                if let Some((_, sock)) = self.relays_by_token.get(&tok) {
                                    if sock.send_to(body, peer).is_ok() {
                                        self.counters.relayed_packets_c2p.fetch_add(1, Ordering::Relaxed);
                                        self.counters.relayed_bytes_c2p.fetch_add(body.len() as u64, Ordering::Relaxed);
                                        self.shard.note_relayed(relay_addr, body.len());
                                    }
                                }
                            }
                        }
                        Err(_) => {
                            self.counters.dropped_packets.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            }
            (Method::Allocate, Class::Request) => {
                self.counters.allocate_requests.fetch_add(1, Ordering::Relaxed);
                let Some(ctx) = self.authenticate_or_challenge(data, &msg.attributes, 0x0113, &txid, five_tuple, now) else {
                    self.counters.allocate_errors.fetch_add(1, Ordering::Relaxed);
                    return;
                };
                let mut req_transport: Option<u8> = None;
                let mut req_lifetime = None;
                let mut req_mobility = false;
                for attr in &msg.attributes {
                    match attr {
                        Attribute::RequestedTransport(proto) => {
                            req_transport = Some(*proto);
                        }
                        Attribute::Lifetime(lt) => req_lifetime = Some(*lt),
                        Attribute::Mobility => req_mobility = true,
                        _ => {}
                    }
                }
                let proto = req_transport.unwrap_or(TRANSPORT_UDP);
                match self
                    .shard
                    .allocate(five_tuple, &ctx.username, proto, req_lifetime, now, req_mobility)
                {
                    Ok(res) => {
                        if !res.migrated {
                            let opened = if proto == TRANSPORT_TCP {
                                self.open_tcp_relay_listener(res.relay_addr)
                            } else {
                                self.open_relay_socket(res.relay_addr)
                            };
                            if opened.is_err() {
                                let _ = self.shard.refresh(five_tuple, &ctx.username, Some(0), now);
                                self.send_turn_error(
                                    0x0113,
                                    &txid,
                                    five_tuple,
                                    &TurnError::InsufficientCapacity("failed to bind relay socket"),
                                    Some((&ctx.response_key, ctx.algorithm)),
                                );
                                self.counters.allocate_errors.fetch_add(1, Ordering::Relaxed);
                                return;
                            }
                        }
                        let attrs = [
                            Attribute::XorRelayedAddress(to_mapped(res.advertised_addr)),
                            Attribute::XorMappedAddress(to_mapped(client_addr)),
                            Attribute::Lifetime(res.lifetime_secs),
                        ];
                        if let Ok(wire) = build_response(
                            0x0103,
                            &txid,
                            &attrs,
                            Some((&ctx.response_key, ctx.algorithm)),
                            false,
                        ) {
                            let _ = self.send_to_client(five_tuple, &wire);
                        }
                    }
                    Err(e) => {
                        self.counters.allocate_errors.fetch_add(1, Ordering::Relaxed);
                        self.send_turn_error(
                            0x0113,
                            &txid,
                            five_tuple,
                            &e,
                            Some((&ctx.response_key, ctx.algorithm)),
                        );
                    }
                }
            }
            (Method::Refresh, Class::Request) => {
                let Some(ctx) = self.authenticate_or_challenge(data, &msg.attributes, 0x0114, &txid, five_tuple, now) else {
                    return;
                };
                let req_lifetime = msg.attributes.iter().find_map(|a| match a {
                    Attribute::Lifetime(lt) => Some(*lt),
                    _ => None,
                });
                match self
                    .shard
                    .refresh(five_tuple, &ctx.username, req_lifetime, now)
                {
                    Ok((lifetime, freed)) => {
                        if let Some(addr) = freed {
                            self.close_relay_socket(addr);
                        }
                        let attrs = [Attribute::Lifetime(lifetime)];
                        if let Ok(wire) = build_response(
                            0x0104,
                            &txid,
                            &attrs,
                            Some((&ctx.response_key, ctx.algorithm)),
                            false,
                        ) {
                            let _ = self.send_to_client(five_tuple, &wire);
                        }
                    }
                    Err(e) => self.send_turn_error(
                        0x0114,
                        &txid,
                        five_tuple,
                        &e,
                        Some((&ctx.response_key, ctx.algorithm)),
                    ),
                }
            }
            (Method::CreatePermission, Class::Request) => {
                let Some(ctx) = self.authenticate_or_challenge(data, &msg.attributes, 0x0118, &txid, five_tuple, now) else {
                    return;
                };
                let peer_ips: Vec<IpAddr> = msg
                    .attributes
                    .iter()
                    .filter_map(|a| match a {
                        Attribute::XorPeerAddress(addr) => Some(from_mapped(addr).ip()),
                        _ => None,
                    })
                    .collect();
                match self
                    .shard
                    .create_permission(five_tuple, &ctx.username, &peer_ips, now)
                {
                    Ok(()) => {
                        self.counters.permission_create_requests.fetch_add(1, Ordering::Relaxed);
                        if let Ok(wire) = build_response(
                            0x0108,
                            &txid,
                            &[],
                            Some((&ctx.response_key, ctx.algorithm)),
                            false,
                        ) {
                            let _ = self.send_to_client(five_tuple, &wire);
                        }
                    }
                    Err(e) => self.send_turn_error(
                        0x0118,
                        &txid,
                        five_tuple,
                        &e,
                        Some((&ctx.response_key, ctx.algorithm)),
                    ),
                }
            }
            (Method::ChannelBind, Class::Request) => {
                let Some(ctx) = self.authenticate_or_challenge(data, &msg.attributes, 0x0119, &txid, five_tuple, now) else {
                    return;
                };
                let mut ch = None;
                let mut peer = None;
                for attr in &msg.attributes {
                    match attr {
                        Attribute::ChannelNumber(n) => ch = Some(*n),
                        Attribute::XorPeerAddress(addr) => peer = Some(from_mapped(addr)),
                        _ => {}
                    }
                }
                match (ch, peer) {
                    (Some(c), Some(p)) => match self
                        .shard
                        .channel_bind(five_tuple, &ctx.username, c, p, now)
                    {
                        Ok(()) => {
                            self.counters.channel_bind_requests.fetch_add(1, Ordering::Relaxed);
                            if let Ok(wire) = build_response(
                                0x0109,
                                &txid,
                                &[],
                                Some((&ctx.response_key, ctx.algorithm)),
                                false,
                            ) {
                                let _ = self.send_to_client(five_tuple, &wire);
                            }
                        }
                        Err(e) => self.send_turn_error(
                            0x0119,
                            &txid,
                            five_tuple,
                            &e,
                            Some((&ctx.response_key, ctx.algorithm)),
                        ),
                    },
                    _ => self.send_turn_error(
                        0x0119,
                        &txid,
                        five_tuple,
                        &TurnError::BadRequest("missing CHANNEL-NUMBER or XOR-PEER-ADDRESS"),
                        Some((&ctx.response_key, ctx.algorithm)),
                    ),
                }
            }
            // RFC 6062 §5.2 Connect。CONNECTION-ID 由服务端生成并在成功
            // 响应中返回；真正的 peer 连接结果异步到达，失败回 447。
            (Method::Connect, Class::Request) => {
                let Some(ctx) = self.authenticate_or_challenge(data, &msg.attributes, 0x011A, &txid, five_tuple, now) else {
                    return;
                };
                let mut peer_addr = None;
                for attr in &msg.attributes {
                    if let Attribute::XorPeerAddress(addr) = attr {
                        peer_addr = Some(from_mapped(addr));
                    }
                }
                let Some(peer) = peer_addr else {
                    self.send_turn_error(
                        0x011A,
                        &txid,
                        five_tuple,
                        &TurnError::BadRequest("missing XOR-PEER-ADDRESS"),
                        Some((&ctx.response_key, ctx.algorithm)),
                    );
                    return;
                };

                let conn_id = new_connection_id();
                match self.shard.connect_peer(
                    five_tuple,
                    &ctx.username,
                    peer,
                    conn_id.clone(),
                    now,
                ) {
                    Ok(relay_addr) => {
                        self.counters.connect_requests.fetch_add(1, Ordering::Relaxed);
                        let txid_bytes = *txid.as_bytes();
                        self.pending_connect_tx.insert(
                            conn_id.clone(),
                            PendingConnect {
                                control: five_tuple,
                                txid: txid_bytes,
                                response_key: ctx.response_key.clone(),
                                algorithm: ctx.algorithm,
                            },
                        );
                        if let Some(sender) = self.peer_sender.clone() {
                            if let Err(_e) = peer_tcp::spawn_connect(
                                sender,
                                relay_addr,
                                peer,
                                conn_id.clone(),
                                txid_bytes,
                            ) {
                                self.shard.remove_tcp_peer(relay_addr, peer);
                                self.pending_connect_tx.remove(&conn_id);
                                self.send_turn_error(
                                    0x011A,
                                    &txid,
                                    five_tuple,
                                    &TurnError::InsufficientCapacity("peer connector unavailable"),
                                    Some((&ctx.response_key, ctx.algorithm)),
                                );
                            }
                        }
                        // Success is sent by `drain_peer_events` only after
                        // the peer TCP handshake completes (RFC 6062 §5.2);
                        // failure is reported asynchronously as 447.
                    }
                    Err(e) => self.send_turn_error(
                        0x011A,
                        &txid,
                        five_tuple,
                        &e,
                        Some((&ctx.response_key, ctx.algorithm)),
                    ),
                }
            }
            // RFC 6062 §5.4：新客户端 TCP 数据连接用 CONNECTION-ID 绑定
            // 到 pending peer 连接；成功后该连接切换为裸字节流。
            (Method::ConnectionBind, Class::Request) => {
                let Some(ctx) = self.authenticate_or_challenge(data, &msg.attributes, 0x011B, &txid, five_tuple, now) else {
                    // The reader is waiting for a verdict after this frame;
                    // an auth challenge means it should keep framing.
                    if let Some(tx) = self.data_mode_tx.get(&five_tuple) {
                        let _ = tx.send(crate::tcp_frontend::CLIENT_MODE_FRAMED);
                    }
                    return;
                };
                let mut conn_id = None;
                for attr in &msg.attributes {
                    if let Attribute::ConnectionId(id) = attr {
                        conn_id = Some(id.clone());
                    }
                }
                let Some(conn_id) = conn_id else {
                    self.send_turn_error(
                        0x011B,
                        &txid,
                        five_tuple,
                        &TurnError::BadRequest("missing CONNECTION-ID"),
                        Some((&ctx.response_key, ctx.algorithm)),
                    );
                    if let Some(tx) = self.data_mode_tx.get(&five_tuple) {
                        let _ = tx.send(crate::tcp_frontend::CLIENT_MODE_FRAMED);
                    }
                    return;
                };
                match self.shard.bind_data_connection(
                    five_tuple,
                    &ctx.username,
                    &conn_id,
                    now,
                ) {
                    Ok((_relay_addr, peer_addr)) => {
                        self.counters.connection_bind_requests.fetch_add(1, Ordering::Relaxed);
                        let attrs = [Attribute::ConnectionId(conn_id)];
                        if let Ok(wire) = build_response(
                            0x010B,
                            &txid,
                            &attrs,
                            Some((&ctx.response_key, ctx.algorithm)),
                            false,
                        ) {
                            let _ = self.send_to_client(five_tuple, &wire);
                        }
                        // Release the reader thread into raw mode only after
                        // the success frame has been queued. It is blocked
                        // waiting for this verdict, so no data bytes can be
                        // misparsed meanwhile.
                        if let Some(tx) = self.data_mode_tx.get(&five_tuple) {
                            let _ = tx.send(crate::tcp_frontend::CLIENT_MODE_RAW);
                        }
                        let _ = peer_addr;
                    }
                    Err(e) => {
                        self.send_turn_error(
                            0x011B,
                            &txid,
                            five_tuple,
                            &e,
                            Some((&ctx.response_key, ctx.algorithm)),
                        );
                        if let Some(tx) = self.data_mode_tx.get(&five_tuple) {
                            let _ = tx.send(crate::tcp_frontend::CLIENT_MODE_FRAMED);
                        }
                    }
                }
            }
            _ => {
                // 未识别的 STUN/TURN method 静默丢弃，保持不破坏现有行为。
            }
        }
    }

    fn handle_relay_readable(
        &mut self,
        tok: Token,
        recv_buf: &mut [u8; 65_536],
        send_buf: &mut [u8; 65_536],
        now: u64,
    ) {
        let Some(&(relay_addr, _)) = self.relays_by_token.get(&tok) else {
            return;
        };
        // Linux: one `recvmmsg` per readiness burst (up to 64 datagrams) so the
        // syscall count is amortized; other platforms use the single-packet
        // loop below.
        #[cfg(target_os = "linux")]
        {
            use quickrelay_transport::batch;
            let Some((_, sock)) = self.relays_by_token.get(&tok) else {
                return;
            };
            match batch::recv_batch_fd(sock.as_raw_fd(), batch::MAX_BATCH_SIZE, recv_buf.len()) {
                Ok(pkts) => {
                    for p in pkts {
                        self.handle_relay_datagram(relay_addr, p.src, &p.data, now, send_buf);
                    }
                    return;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return,
                Err(_) => return,
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            while let Some((_, sock)) = self.relays_by_token.get(&tok) {
                match sock.recv_from(recv_buf) {
                    Ok((n, peer_addr)) => {
                        self.handle_relay_datagram(relay_addr, peer_addr, &recv_buf[..n], now, send_buf);
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(_) => break,
                }
            }
        }
    }

    /// Handle one peer datagram read off a relay socket: ChannelData or Data
    /// Indication back to the owning client.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn handle_relay_datagram(
        &mut self,
        relay_addr: SocketAddr,
        peer_addr: SocketAddr,
        data: &[u8],
        now: u64,
        send_buf: &mut [u8; 65_536],
    ) {
        let n = data.len();
        match self
            .shard
            .authorize_peer_to_client(relay_addr, peer_addr, n, now)
        {
            Ok((five_tuple, Some(ch))) => {
                // Zero-allocation ChannelData fast path (peer -> client).
                let pad = five_tuple.transport != ClientTransport::Udp;
                if let Some(written) = encode_channel_data(ch, data, pad, send_buf) {
                    if self.send_to_client(five_tuple, &send_buf[..written]).is_ok() {
                        self.counters
                            .relayed_packets_p2c
                            .fetch_add(1, Ordering::Relaxed);
                        self.counters
                            .relayed_bytes_p2c
                            .fetch_add(n as u64, Ordering::Relaxed);
                        self.shard.note_relayed(relay_addr, n);
                    }
                }
            }
            Ok((five_tuple, None)) => {
                // Data Indication (peer -> client).
                let txid = TransactionId::random();
                let attrs = [
                    Attribute::XorPeerAddress(to_mapped(peer_addr)),
                    Attribute::Data(data.to_vec()),
                ];
                if let Ok(wire) = build_response(0x0017, &txid, &attrs, None, false) {
                    if self.send_to_client(five_tuple, &wire).is_ok() {
                        self.counters
                            .relayed_packets_p2c
                            .fetch_add(1, Ordering::Relaxed);
                        self.counters
                            .relayed_bytes_p2c
                            .fetch_add(n as u64, Ordering::Relaxed);
                        self.shard.note_relayed(relay_addr, n);
                    }
                }
            }
            Err(_) => {
                self.counters.dropped_packets.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    fn authenticate_or_challenge(
        &self,
        datagram: &[u8],
        attrs: &[Attribute],
        error_msg_type: u16,
        txid: &TransactionId,
        five_tuple: FiveTuple,
        now: u64,
    ) -> Option<quickrelay_auth::AuthContext> {
        let mut username = None;
        let mut realm = None;
        let mut nonce = None;
        let mut alg = IntegrityAlgorithm::Sha1;
        for a in attrs {
            match a {
                Attribute::Username(u) => username = Some(u.as_str()),
                Attribute::Realm(r) => realm = Some(r.as_str()),
                Attribute::Nonce(n) => nonce = Some(n.as_str()),
                Attribute::MessageIntegritySha256(_) => alg = IntegrityAlgorithm::Sha256,
                _ => {}
            }
        }
        match self
            .auth
            .authenticate_request(datagram, username, realm, nonce, alg, now)
        {
            Ok(ctx) => Some(ctx),
            Err(err) => {
                self.send_auth_error(error_msg_type, txid, five_tuple, &err, now);
                None
            }
        }
    }

    fn send_auth_error(
        &self,
        error_msg_type: u16,
        txid: &TransactionId,
        five_tuple: FiveTuple,
        err: &AuthError,
        now: u64,
    ) {
        let fresh_nonce = self.auth.issue_nonce(now);
        let ec = ErrorCode::from_number(err.stun_error_code())
            .unwrap_or_else(|_| ErrorCode::from_number(401).unwrap());
        let attrs = [
            Attribute::ErrorCode(ec),
            Attribute::Realm(self.auth.realm().to_owned()),
            Attribute::Nonce(fresh_nonce),
        ];
        if let Ok(wire) = build_response(error_msg_type, txid, &attrs, None, false) {
            let _ = self.send_to_client(five_tuple, &wire);
        }
    }

    fn send_turn_error(
        &self,
        error_msg_type: u16,
        txid: &TransactionId,
        five_tuple: FiveTuple,
        err: &TurnError,
        integrity: Option<(&[u8], IntegrityAlgorithm)>,
    ) {
        let ec = ErrorCode::from_number(err.stun_error_code())
            .unwrap_or_else(|_| ErrorCode::from_number(500).unwrap());
        let mut attrs = vec![Attribute::ErrorCode(ec)];
        if let TurnError::TryAlternate(alt) = err {
            attrs.push(Attribute::AlternateServer(to_mapped(*alt)));
        }
        if let Ok(wire) = build_response(error_msg_type, txid, &attrs, integrity, false) {
            let _ = self.send_to_client(five_tuple, &wire);
        }
    }

    fn open_relay_socket(&mut self, relay_addr: SocketAddr) -> io::Result<()> {
        if let Some((tok, sock)) = self.idle_relays.remove(&relay_addr) {
            self.relays_by_token.insert(tok, (relay_addr, sock));
            self.token_by_relay.insert(relay_addr, tok);
            return Ok(());
        }
        let mut sock = UdpSocket::bind(relay_addr)?;
        let tok = Token(self.next_token);
        self.next_token += 1;
        self.poll
            .registry()
            .register(&mut sock, tok, Interest::READABLE)?;
        self.relays_by_token.insert(tok, (relay_addr, sock));
        self.token_by_relay.insert(relay_addr, tok);
        Ok(())
    }

    fn close_relay_socket(&mut self, relay_addr: SocketAddr) {
        if let Some(tok) = self.token_by_relay.remove(&relay_addr) {
            if let Some((_, mut sock)) = self.relays_by_token.remove(&tok) {
                if self.idle_relays.len() < 512 {
                    self.idle_relays.insert(relay_addr, (tok, sock));
                } else {
                    let _ = self.poll.registry().deregister(&mut sock);
                }
            }
        }
        if let Some(handle) = self.tcp_relay_listeners.remove(&relay_addr) {
            handle.abort();
        }
    }

    fn open_tcp_relay_listener(&mut self, relay_addr: SocketAddr) -> io::Result<()> {
        if self.tcp_relay_listeners.contains_key(&relay_addr) {
            return Ok(());
        }
        let Some(events) = self.peer_sender.clone() else {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "peer TCP event channel unavailable",
            ));
        };
        let handle = peer_tcp::spawn_relay_listener(events, relay_addr)?;
        self.tcp_relay_listeners.insert(relay_addr, handle);
        Ok(())
    }
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Generate an 8-octet CONNECTION-ID (legal lengths: 1/4/8/16).
fn new_connection_id() -> Vec<u8> {
    use std::hash::{BuildHasher, Hasher};
    let mut out = vec![0u8; 8];
    for chunk in out.chunks_mut(8) {
        let random = std::collections::hash_map::RandomState::new().build_hasher().finish();
        chunk.copy_from_slice(&random.to_le_bytes()[..chunk.len()]);
    }
    out
}
