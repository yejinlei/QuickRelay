//! Per-worker lock-free TURN Allocation shard (`AllocShard`) with non-O(N) expiry.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::net::{IpAddr, SocketAddr};

use crate::channel::{CHANNEL_MAX, CHANNEL_MIN};
use crate::error::TurnError;
use crate::port_pool::PortPool;
use crate::rate_limit::TokenBucket;

/// Default allocation lifetime in seconds (RFC 8656 §7.1).
pub const DEFAULT_LIFETIME_SECS: u32 = 600;
/// Maximum allowed allocation lifetime in seconds (RFC 8656 §7.1).
pub const MAX_LIFETIME_SECS: u32 = 3600;
/// Permission lifetime in seconds (RFC 8656 §9).
pub const PERMISSION_LIFETIME_SECS: u64 = 300;
/// Channel binding lifetime in seconds (RFC 8656 §12, default 5 minutes).
pub const CHANNEL_LIFETIME_SECS: u64 = 300;
/// UDP protocol number for REQUESTED-TRANSPORT (RFC 8656 §7.1).
pub const TRANSPORT_UDP: u8 = 17;
/// TCP protocol number for REQUESTED-TRANSPORT (RFC 6062 §4.1).
pub const TRANSPORT_TCP: u8 = 6;
/// Pending/unbound RFC 6062 data connection lifetime (seconds).
pub const TCP_CONNECT_PENDING_SECS: u64 = 60;

/// Transport protocol of the client-to-server leg.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ClientTransport {
    Udp,
    Tcp,
    Tls,
}

/// RFC 8656 5-tuple identifying a client's TURN allocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FiveTuple {
    pub client_addr: SocketAddr,
    pub server_addr: SocketAddr,
    pub transport: ClientTransport,
}

/// Configuration for one [`AllocShard`].
#[derive(Debug, Clone)]
pub struct ShardConfig {
    /// Local IP the relay sockets bind to.
    pub relay_ip: IpAddr,
    /// Public IP advertised in XOR-RELAYED-ADDRESS when behind 1:1 NAT/EIP.
    /// `None` means advertise `relay_ip` (usual bare-metal deployment).
    pub relay_advertise_ip: Option<IpAddr>,
    /// Optional IPv6 relay address for RFC 6156 dual-stack allocations.
    pub relay_ipv6: Option<std::net::Ipv6Addr>,
    pub relay_port_min: u16,
    pub relay_port_max: u16,
    pub max_allocations: usize,
    pub max_allocations_per_user: usize,
    /// Per-allocation bandwidth cap in bytes/sec (0 = unlimited).
    pub max_bps_per_alloc: u64,
    /// Per-user aggregate bandwidth cap in bytes/sec (0 = unlimited).
    /// Enforced on top of `max_bps_per_alloc` — a user with N allocations still
    /// cannot exceed this total even if every allocation has headroom.
    /// Critical for N:N mesh calls where one participant can consume the relay
    /// pool 50× faster than in a 1:1 call (N-1 downlink paths).
    pub max_bps_per_user_total: u64,
    /// Optional peer instance to redirect to (`300 Try Alternate`) when full or draining.
    pub alternate_server: Option<SocketAddr>,
    /// Block relaying to link-local / cloud metadata (`169.254.0.0/16`, `fe80::/10`) & multicast (SSRF guard).
    pub block_metadata_peers: bool,
    /// Block relaying to loopback (`127.0.0.0/8`, `::1`). Disabled by default for local tests; enable in prod.
    pub block_loopback_peers: bool,
}

impl Default for ShardConfig {
    fn default() -> Self {
        Self {
            relay_ip: IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            relay_advertise_ip: None,
            relay_ipv6: None,
            relay_port_min: 49152,
            relay_port_max: 65535,
            max_allocations: 5_000,
            max_allocations_per_user: 64,
            max_bps_per_alloc: 0,
            max_bps_per_user_total: 0,
            alternate_server: None,
            block_metadata_peers: true,
            block_loopback_peers: false,
        }
    }
}

/// SSRF guard: returns `true` if `ip` is forbidden as a TURN relay peer target.
#[inline]
pub fn is_peer_ip_denied(ip: IpAddr, block_metadata: bool, block_loopback: bool) -> bool {
    if ip.is_unspecified() || ip.is_multicast() {
        return true;
    }
    if block_loopback && ip.is_loopback() {
        return true;
    }
    if block_metadata {
        match ip {
            IpAddr::V4(v4) => {
                // 169.254.0.0/16 (AWS/GCP/Azure metadata & link-local)
                if v4.is_link_local() || v4.is_broadcast() {
                    return true;
                }
            }
            IpAddr::V6(v6) => {
                // fe80::/10 link-local
                if (v6.segments()[0] & 0xffc0) == 0xfe80 {
                    return true;
                }
            }
        }
    }
    false
}

/// RFC 6062 TCP relay connection state (one peer TCP connection per entry).
#[derive(Debug, Clone)]
pub struct TcpPeer {
    /// Server-generated CONNECTION-ID (8 random octets).
    pub conn_id: Vec<u8>,
    /// Peer transport address.
    pub peer_addr: SocketAddr,
    /// Client data connection 5-tuple once `ConnectionBind` succeeds.
    /// `None` means the peer socket is waiting for the client to bind it.
    pub client_data: Option<FiveTuple>,
    /// Seconds after which an unbound incoming/outgoing connection is closed.
    pub expires_at: u64,
}

/// Active TURN allocation state.
#[derive(Debug)]
pub struct Allocation {
    pub id: u64,
    pub five_tuple: FiveTuple,
    pub relay_addr: SocketAddr,
    pub username: String,
    pub expires_at: u64,
    /// REQUESTED-TRANSPORT: 17 (UDP) or 6 (TCP, RFC 6062).
    pub requested_transport: u8,
    /// RFC 6062 control connection (the 5-tuple that owns the allocation).
    pub control_tuple: FiveTuple,
    /// Peer IP -> expiry timestamp (seconds).
    pub permissions: HashMap<IpAddr, u64>,
    /// Channel number -> (peer SocketAddr, expiry timestamp).
    pub channels_by_num: HashMap<u16, (SocketAddr, u64)>,
    /// Peer SocketAddr -> channel number.
    pub channels_by_peer: HashMap<SocketAddr, u16>,
    /// Per-allocation bandwidth limiter (retained at creation rate per architecture.md §9.4).
    pub rate_limiter: TokenBucket,
    /// Cumulative relayed payload bytes (both directions) for this allocation.
    /// Used only by the control-plane tick to expose per-user bandwidth.
    pub bytes_transferred: u64,
    /// RFC 6062 peer TCP connections keyed by peer transport address.
    pub tcp_peers: HashMap<SocketAddr, TcpPeer>,
}

/// Min-heap entry for non-O(N) allocation expiry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct ExpiryEntry {
    expires_at: u64,
    alloc_id: u64,
}

/// Result of a successful `Allocate` operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AllocateResult {
    pub alloc_id: u64,
    /// Local relay socket address (used for bind/poll/routing).
    pub relay_addr: SocketAddr,
    /// Address advertised to clients in XOR-RELAYED-ADDRESS (public EIP).
    pub advertised_addr: SocketAddr,
    pub lifetime_secs: u32,
    /// `true` when this result reused an existing allocation via RFC 8656
    /// MOBILITY rather than binding a fresh relay socket.
    pub migrated: bool,
}

/// Per-worker lock-free TURN state shard.
#[derive(Debug)]
pub struct AllocShard {
    config: ShardConfig,
    draining: bool,
    next_id: u64,
    port_pool: PortPool,
    by_id: HashMap<u64, Allocation>,
    by_tuple: HashMap<FiveTuple, u64>,
    /// Bound RFC 6062 client data connections -> allocation id. Data tuples
    /// never own an allocation (only the control 5-tuple does).
    data_tuples: HashMap<FiveTuple, u64>,
    by_relay: HashMap<SocketAddr, u64>,
    user_counts: HashMap<String, usize>,
    /// Per-user aggregate token bucket keyed by username. Shared across all
    /// allocations of the same authenticated identity; caps total bandwidth
    /// consumed by one N:N mesh participant. 0-bps bucket auto-created on first
    /// use when per-user limit is disabled (`max_bps_per_user_total == 0`).
    user_buckets: HashMap<String, TokenBucket>,
    /// Incremental per-user cumulative relayed bytes (updated O(1) in `note_relayed`
    /// and adjusted on allocation removal so `user_bytes_snapshot` never scans all allocations).
    user_bytes: HashMap<String, u64>,
    expiry_heap: BinaryHeap<Reverse<ExpiryEntry>>,
}

impl AllocShard {
    pub fn new(config: ShardConfig) -> Result<Self, &'static str> {
        let port_pool = PortPool::new(config.relay_port_min, config.relay_port_max)?;
        Ok(Self {
            config,
            draining: false,
            next_id: 1,
            port_pool,
            by_id: HashMap::new(),
            by_tuple: HashMap::new(),
            data_tuples: HashMap::new(),
            by_relay: HashMap::new(),
            user_counts: HashMap::new(),
            user_buckets: HashMap::new(),
            user_bytes: HashMap::new(),
            expiry_heap: BinaryHeap::new(),
        })
    }

    /// Enter or leave graceful drain mode (rejects new Allocate with 300/508 while keeping active relays).
    pub fn set_draining(&mut self, draining: bool) {
        self.draining = draining;
    }

    pub fn is_draining(&self) -> bool {
        self.draining
    }

    /// The peer instance new allocations are redirected to when this shard is
    /// draining or full (`300 Try Alternate`), if one is configured.
    pub fn alternate_server(&self) -> Option<SocketAddr> {
        self.config.alternate_server
    }

    /// Get-or-create the per-user aggregate token bucket. Called on every relay
    /// byte transfer from the data plane. Cheap HashMap lookup; TokenBucket is
    /// Copy so no allocation on the hot path after creation.
    fn user_bucket_mut(&mut self, username: &str, now_secs: u64) -> &mut TokenBucket {
        let cap = self.config.max_bps_per_user_total;
        self.user_buckets
            .entry(username.to_owned())
            .or_insert_with(|| TokenBucket::new(cap, now_secs))
    }

    /// Combined per-allocation + per-user bandwidth check. Short-circuits
    /// to the per-allocation check when `max_bps_per_user_total == 0` (zero-op).
    /// When both limits are set, **both must pass** — two-tier enforcement.
    fn allow_relay_bytes(
        &mut self,
        alloc_id: u64,
        username: &str,
        bytes: u64,
        now_secs: u64,
    ) -> bool {
        let alloc = match self.by_id.get_mut(&alloc_id) {
            Some(a) => a,
            None => return false,
        };
        if !alloc.rate_limiter.allow(bytes, now_secs) {
            return false;
        }
        if self.config.max_bps_per_user_total > 0 {
            self.user_bucket_mut(username, now_secs).allow(bytes, now_secs)
        } else {
            true
        }
    }

    /// Username owning the allocation identified by `tuple`, if any.
    pub fn allocation_username(&self, tuple: &FiveTuple) -> Option<&str> {
        let id = *self.by_tuple.get(tuple)?;
        self.by_id.get(&id).map(|a| a.username.as_str())
    }

    /// Update the rate limit applied to *future* allocations (existing allocations keep their old limit).
    pub fn set_default_max_bps(&mut self, bytes_per_sec: u64) {
        self.config.max_bps_per_alloc = bytes_per_sec;
    }

    pub fn active_allocations(&self) -> usize {
        self.by_id.len()
    }

    pub fn max_allocations(&self) -> usize {
        self.config.max_allocations
    }

    /// Handle TURN `Allocate` request (RFC 8656 §7).
    ///
    /// When `mobility` is set (the `MOBILITY` attribute, RFC 8656 §14.8) and
    /// no allocation exists for `five_tuple` yet, the shard looks for an
    /// existing allocation owned by the same `username` whose 5-tuple has
    /// *changed* (the client moved networks) and migrates it to the new
    /// 5-tuple instead of refusing. This keeps the relay port and every
    /// permission / channel binding alive across a WiFi↔LTE handover, which
    /// is the whole point of RFC 8656 MOBILITY.
    pub fn allocate(
        &mut self,
        five_tuple: FiveTuple,
        username: &str,
        requested_transport: u8,
        requested_lifetime: Option<u32>,
        now_secs: u64,
        mobility: bool,
    ) -> Result<AllocateResult, TurnError> {
        if requested_transport != TRANSPORT_UDP && requested_transport != TRANSPORT_TCP {
            return Err(TurnError::UnsupportedTransport);
        }
        // TCP allocations can only be requested on a TCP/TLS control connection.
        if requested_transport == TRANSPORT_TCP && five_tuple.transport == ClientTransport::Udp {
            return Err(TurnError::UnsupportedTransport);
        }
        if self.by_tuple.contains_key(&five_tuple) {
            return Err(TurnError::AllocationMismatch(
                "allocation already exists for 5-tuple",
            ));
        }

        // RFC 8656 §14.8 MOBILITY: the client is asking to move an existing
        // allocation to a new 5-tuple (its address changed, e.g. WiFi→LTE).
        // We can only honour it when there is exactly one live allocation for
        // this username with a *different* 5-tuple and the same transport —
        // otherwise we'd be guessing which allocation to move.
        if mobility {
            let mut candidate: Option<u64> = None;
            for (id, alloc) in self.by_id.iter() {
                if alloc.username == username
                    && alloc.five_tuple != five_tuple
                    && alloc.requested_transport == requested_transport
                    && alloc.expires_at > now_secs
                {
                    // Ambiguous: more than one candidate, refuse rather than guess.
                    if candidate.is_some() {
                        return Err(TurnError::AllocationMismatch(
                            "mobility: multiple allocations for user",
                        ));
                    }
                    candidate = Some(*id);
                }
            }
            if let Some(id) = candidate {
                let old_tuple = self.by_id[&id].five_tuple;
                self.by_tuple.remove(&old_tuple);
                let alloc = self.by_id.get_mut(&id).unwrap();
                alloc.five_tuple = five_tuple;
                alloc.control_tuple = five_tuple;
                alloc.expires_at = now_secs.saturating_add(
                    requested_lifetime
                        .unwrap_or(DEFAULT_LIFETIME_SECS)
                        .clamp(1, MAX_LIFETIME_SECS) as u64,
                );
                let relay_addr = alloc.relay_addr;
                let advertised_addr = SocketAddr::new(
                    self.config.relay_advertise_ip.unwrap_or(self.config.relay_ip),
                    relay_addr.port(),
                );
                self.by_tuple.insert(five_tuple, id);
                let lifetime = alloc.expires_at.saturating_sub(now_secs) as u32;
                self.expiry_heap.push(Reverse(ExpiryEntry {
                    expires_at: alloc.expires_at,
                    alloc_id: id,
                }));
                return Ok(AllocateResult {
                    alloc_id: id,
                    relay_addr,
                    advertised_addr,
                    lifetime_secs: lifetime,
                    migrated: true,
                });
            }
        }
        if self.draining || self.by_id.len() >= self.config.max_allocations {
            if let Some(alt) = self.config.alternate_server {
                return Err(TurnError::TryAlternate(alt));
            }
            return Err(TurnError::InsufficientCapacity(
                if self.draining {
                    "instance draining"
                } else {
                    "max allocations reached"
                },
            ));
        }
        let user_count = self.user_counts.get(username).copied().unwrap_or(0);
        if self.config.max_allocations_per_user > 0
            && user_count >= self.config.max_allocations_per_user
        {
            if let Some(alt) = self.config.alternate_server {
                return Err(TurnError::TryAlternate(alt));
            }
            return Err(TurnError::AllocationQuotaReached);
        }

        let port = self.port_pool.allocate().ok_or({
            if let Some(alt) = self.config.alternate_server {
                TurnError::TryAlternate(alt)
            } else {
                TurnError::InsufficientCapacity("relay port pool exhausted")
            }
        })?;

        let lifetime = requested_lifetime
            .unwrap_or(DEFAULT_LIFETIME_SECS)
            .clamp(1, MAX_LIFETIME_SECS);
        let expires_at = now_secs.saturating_add(lifetime as u64);
        let relay_addr = SocketAddr::new(self.config.relay_ip, port);
        let advertised_addr = SocketAddr::new(
            self.config.relay_advertise_ip.unwrap_or(self.config.relay_ip),
            port,
        );
        let id = self.next_id;
        self.next_id += 1;

        let alloc = Allocation {
            id,
            five_tuple,
            relay_addr,
            username: username.to_owned(),
            expires_at,
            requested_transport,
            control_tuple: five_tuple,
            permissions: HashMap::new(),
            channels_by_num: HashMap::new(),
            channels_by_peer: HashMap::new(),
            rate_limiter: TokenBucket::new(self.config.max_bps_per_alloc, now_secs),
            bytes_transferred: 0,
            tcp_peers: HashMap::new(),
        };

        self.by_id.insert(id, alloc);
        self.by_tuple.insert(five_tuple, id);
        self.by_relay.insert(relay_addr, id);
        *self.user_counts.entry(username.to_owned()).or_insert(0) += 1;
        self.expiry_heap.push(Reverse(ExpiryEntry {
            expires_at,
            alloc_id: id,
        }));

        Ok(AllocateResult {
            alloc_id: id,
            relay_addr,
            advertised_addr,
            lifetime_secs: lifetime,
            migrated: false,
        })
    }

    /// Handle TURN `Refresh` request (RFC 8656 §8).
    /// Returns `(granted_lifetime, Option<freed_relay_addr>)`.
    pub fn refresh(
        &mut self,
        five_tuple: FiveTuple,
        username: &str,
        requested_lifetime: Option<u32>,
        now_secs: u64,
    ) -> Result<(u32, Option<SocketAddr>), TurnError> {
        let id = *self
            .by_tuple
            .get(&five_tuple)
            .ok_or(TurnError::AllocationMismatch("no allocation for 5-tuple"))?;
        let owner_ok = self
            .by_id
            .get(&id)
            .map(|a| a.username == username)
            .unwrap_or(false);
        if !owner_ok {
            return Err(TurnError::WrongCredentials);
        }

        let lifetime = requested_lifetime
            .unwrap_or(DEFAULT_LIFETIME_SECS)
            .min(MAX_LIFETIME_SECS);
        if lifetime == 0 {
            let freed = self.remove_allocation(id);
            return Ok((0, freed));
        }

        let new_expires = now_secs.saturating_add(lifetime as u64);
        if let Some(alloc) = self.by_id.get_mut(&id) {
            alloc.expires_at = new_expires;
        }
        self.expiry_heap.push(Reverse(ExpiryEntry {
            expires_at: new_expires,
            alloc_id: id,
        }));
        Ok((lifetime, None))
    }

    /// Handle TURN `CreatePermission` request (RFC 8656 §9).
    pub fn create_permission(
        &mut self,
        five_tuple: FiveTuple,
        username: &str,
        peer_ips: &[IpAddr],
        now_secs: u64,
    ) -> Result<(), TurnError> {
        if peer_ips.is_empty() {
            return Err(TurnError::BadRequest("missing XOR-PEER-ADDRESS"));
        }
        let id = *self
            .by_tuple
            .get(&five_tuple)
            .ok_or(TurnError::AllocationMismatch("no allocation for 5-tuple"))?;
        let alloc = self
            .by_id
            .get_mut(&id)
            .ok_or(TurnError::AllocationMismatch("allocation missing"))?;
        if alloc.username != username {
            return Err(TurnError::WrongCredentials);
        }
        if alloc.expires_at <= now_secs {
            return Err(TurnError::AllocationMismatch("allocation expired"));
        }
        let exp = now_secs.saturating_add(PERMISSION_LIFETIME_SECS);
        for &ip in peer_ips {
            if is_peer_ip_denied(
                ip,
                self.config.block_metadata_peers,
                self.config.block_loopback_peers,
            ) {
                return Err(TurnError::Forbidden("peer IP blocked by SSRF policy"));
            }
            alloc.permissions.insert(ip, exp);
        }
        Ok(())
    }

    /// Handle TURN `ChannelBind` request (RFC 8656 §12).
    pub fn channel_bind(
        &mut self,
        five_tuple: FiveTuple,
        username: &str,
        channel_number: u16,
        peer_addr: SocketAddr,
        now_secs: u64,
    ) -> Result<(), TurnError> {
        if !(CHANNEL_MIN..=CHANNEL_MAX).contains(&channel_number) {
            return Err(TurnError::BadRequest("channel number out of range"));
        }
        if is_peer_ip_denied(
            peer_addr.ip(),
            self.config.block_metadata_peers,
            self.config.block_loopback_peers,
        ) {
            return Err(TurnError::Forbidden("peer IP blocked by SSRF policy"));
        }
        let id = *self
            .by_tuple
            .get(&five_tuple)
            .ok_or(TurnError::AllocationMismatch("no allocation for 5-tuple"))?;
        let alloc = self
            .by_id
            .get_mut(&id)
            .ok_or(TurnError::AllocationMismatch("allocation missing"))?;
        if alloc.username != username {
            return Err(TurnError::WrongCredentials);
        }
        if alloc.expires_at <= now_secs {
            return Err(TurnError::AllocationMismatch("allocation expired"));
        }

        // Check conflicting channel -> different peer
        if let Some(&(existing_peer, exp)) = alloc.channels_by_num.get(&channel_number) {
            if exp > now_secs && existing_peer != peer_addr {
                return Err(TurnError::BadRequest("channel already bound to another peer"));
            }
        }
        // Check conflicting peer -> different channel
        if let Some(&existing_ch) = alloc.channels_by_peer.get(&peer_addr) {
            if existing_ch != channel_number {
                if let Some(&(_, exp)) = alloc.channels_by_num.get(&existing_ch) {
                    if exp > now_secs {
                        return Err(TurnError::BadRequest(
                            "peer already bound to another channel",
                        ));
                    }
                }
            }
        }

        let ch_exp = now_secs.saturating_add(CHANNEL_LIFETIME_SECS);
        let perm_exp = now_secs.saturating_add(PERMISSION_LIFETIME_SECS);
        alloc.channels_by_num.insert(channel_number, (peer_addr, ch_exp));
        alloc.channels_by_peer.insert(peer_addr, channel_number);
        alloc.permissions.insert(peer_addr.ip(), perm_exp);
        Ok(())
    }

    /// Authorize a `Send Indication` (client -> peer). Returns the relay address to send from.
    pub fn authorize_client_to_peer(
        &mut self,
        five_tuple: FiveTuple,
        peer_addr: SocketAddr,
        payload_len: usize,
        now_secs: u64,
    ) -> Result<SocketAddr, TurnError> {
        let id = *self
            .by_tuple
            .get(&five_tuple)
            .ok_or(TurnError::AllocationMismatch("no allocation"))?;
        let (username, expires_at, relay_addr, peer_ip) = {
            let alloc = self
                .by_id
                .get(&id)
                .ok_or(TurnError::AllocationMismatch("allocation missing"))?;
            (
                alloc.username.clone(),
                alloc.expires_at,
                alloc.relay_addr,
                peer_addr.ip(),
            )
        };
        if expires_at <= now_secs {
            return Err(TurnError::AllocationMismatch("allocation expired"));
        }
        let perm_ok = self
            .by_id
            .get(&id)
            .and_then(|a| a.permissions.get(&peer_ip))
            .map(|&exp| exp > now_secs)
            .unwrap_or(false);
        if !perm_ok {
            return Err(TurnError::Forbidden("no permission for peer"));
        }
        if !self.allow_relay_bytes(id, &username, payload_len as u64, now_secs) {
            return Err(TurnError::RateLimited);
        }
        Ok(relay_addr)
    }

    /// RFC 6062 §5.2: register an outgoing Connect attempt. The CONNECTION-ID
    /// is server-generated and the peer socket is pending until the client
    /// opens a data connection and sends ConnectionBind.
    pub fn connect_peer(
        &mut self,
        five_tuple: FiveTuple,
        username: &str,
        peer_addr: SocketAddr,
        conn_id: Vec<u8>,
        now_secs: u64,
    ) -> Result<SocketAddr, TurnError> {
        if is_peer_ip_denied(
            peer_addr.ip(),
            self.config.block_metadata_peers,
            self.config.block_loopback_peers,
        ) {
            return Err(TurnError::Forbidden("peer IP blocked by SSRF policy"));
        }
        let id = *self
            .by_tuple
            .get(&five_tuple)
            .ok_or(TurnError::AllocationMismatch("no allocation"))?;
        let alloc = self
            .by_id
            .get_mut(&id)
            .ok_or(TurnError::AllocationMismatch("allocation missing"))?;
        if alloc.username != username {
            return Err(TurnError::WrongCredentials);
        }
        if alloc.expires_at <= now_secs {
            return Err(TurnError::AllocationMismatch("allocation expired"));
        }
        if alloc.requested_transport != TRANSPORT_TCP {
            return Err(TurnError::UnsupportedTransport);
        }
        if alloc.tcp_peers.contains_key(&peer_addr) {
            return Err(TurnError::ConnectionAlreadyExists);
        }
        // Connect implicitly installs a permission for the peer IP (RFC 6062 §5.2).
        let perm_exp = now_secs.saturating_add(PERMISSION_LIFETIME_SECS);
        alloc.permissions.insert(peer_addr.ip(), perm_exp);
        alloc.tcp_peers.insert(
            peer_addr,
            TcpPeer {
                conn_id,
                peer_addr,
                client_data: None,
                expires_at: now_secs.saturating_add(TCP_CONNECT_PENDING_SECS),
            },
        );
        Ok(alloc.relay_addr)
    }

    /// RFC 6062 §5.3: register an inbound peer connection after permission
    /// checks. Returns the control 5-tuple that must receive the
    /// ConnectionAttempt indication plus the generated CONNECTION-ID.
    pub fn accept_peer_tcp(
        &mut self,
        relay_addr: SocketAddr,
        peer_addr: SocketAddr,
        conn_id: Vec<u8>,
        now_secs: u64,
    ) -> Result<(FiveTuple, Vec<u8>), TurnError> {
        if is_peer_ip_denied(
            peer_addr.ip(),
            self.config.block_metadata_peers,
            self.config.block_loopback_peers,
        ) {
            return Err(TurnError::Forbidden("peer IP blocked by SSRF policy"));
        }
        let id = *self
            .by_relay
            .get(&relay_addr)
            .ok_or(TurnError::AllocationMismatch("unknown relay address"))?;
        let alloc = self
            .by_id
            .get_mut(&id)
            .ok_or(TurnError::AllocationMismatch("allocation missing"))?;
        if alloc.expires_at <= now_secs {
            return Err(TurnError::AllocationMismatch("allocation expired"));
        }
        if alloc.requested_transport != TRANSPORT_TCP {
            return Err(TurnError::UnsupportedTransport);
        }
        let perm_ok = alloc
            .permissions
            .get(&peer_addr.ip())
            .map(|&exp| exp > now_secs)
            .unwrap_or(false);
        if !perm_ok {
            return Err(TurnError::Forbidden("no permission for peer"));
        }
        if alloc.tcp_peers.contains_key(&peer_addr) {
            return Err(TurnError::ConnectionAlreadyExists);
        }
        alloc.tcp_peers.insert(
            peer_addr,
            TcpPeer {
                conn_id: conn_id.clone(),
                peer_addr,
                client_data: None,
                expires_at: now_secs.saturating_add(TCP_CONNECT_PENDING_SECS),
            },
        );
        Ok((alloc.control_tuple, conn_id))
    }

    /// RFC 6062 §5.4: bind a new client data connection to a pending
    /// CONNECTION-ID. `username` must match the allocation owner.
    pub fn bind_data_connection(
        &mut self,
        data_tuple: FiveTuple,
        username: &str,
        conn_id: &[u8],
        now_secs: u64,
    ) -> Result<(SocketAddr, SocketAddr), TurnError> {
        let mut found: Option<(u64, SocketAddr, SocketAddr)> = None;
        for (&id, alloc) in &self.by_id {
            if alloc.username != username || alloc.expires_at <= now_secs {
                continue;
            }
            for (&peer_addr, peer) in &alloc.tcp_peers {
                if peer.conn_id == conn_id {
                    if peer.client_data.is_some() {
                        return Err(TurnError::ConnectionAlreadyExists);
                    }
                    found = Some((id, alloc.relay_addr, peer_addr));
                    break;
                }
            }
            if found.is_some() {
                break;
            }
        }
        let Some((id, relay_addr, peer_addr)) = found else {
            return Err(TurnError::AllocationMismatch("unknown CONNECTION-ID"));
        };
        let alloc = self
            .by_id
            .get_mut(&id)
            .ok_or(TurnError::AllocationMismatch("allocation missing"))?;
        let peer = alloc
            .tcp_peers
            .get_mut(&peer_addr)
            .ok_or(TurnError::AllocationMismatch("peer connection missing"))?;
        peer.client_data = Some(data_tuple);
        peer.expires_at = u64::MAX;
        self.data_tuples.insert(data_tuple, id);
        Ok((relay_addr, peer_addr))
    }

    /// Resolve a bound client data connection to `(relay, peer)`.
    pub fn data_connection_peer(
        &self,
        data_tuple: &FiveTuple,
    ) -> Option<(SocketAddr, SocketAddr)> {
        let id = *self.data_tuples.get(data_tuple)?;
        let alloc = self.by_id.get(&id)?;
        for (&peer_addr, peer) in &alloc.tcp_peers {
            if peer.client_data == Some(*data_tuple) {
                return Some((alloc.relay_addr, peer_addr));
            }
        }
        None
    }

    /// Whether this 5-tuple is a bound RFC 6062 data connection.
    pub fn is_data_connection(&self, data_tuple: &FiveTuple) -> bool {
        self.data_tuples.contains_key(data_tuple)
    }

    /// All peer addresses belonging to the allocation owned by `control`.
    pub fn tcp_peers_for_control(&self, control: &FiveTuple) -> Vec<SocketAddr> {
        let Some(&id) = self.by_tuple.get(control) else {
            return Vec::new();
        };
        self.by_id
            .get(&id)
            .map(|a| a.tcp_peers.keys().copied().collect())
            .unwrap_or_default()
    }

    /// Look up a specific relay/peer TCP connection.
    pub fn connection_by_id_for_peer(
        &self,
        relay_addr: SocketAddr,
        peer_addr: SocketAddr,
    ) -> Option<(FiveTuple, SocketAddr, SocketAddr, bool)> {
        let id = *self.by_relay.get(&relay_addr)?;
        let alloc = self.by_id.get(&id)?;
        let peer = alloc.tcp_peers.get(&peer_addr)?;
        Some((
            alloc.control_tuple,
            alloc.relay_addr,
            peer.peer_addr,
            peer.client_data.is_some(),
        ))
    }

    /// Client data tuple bound to a relay/peer connection.
    pub fn data_tuple_for_peer(
        &self,
        relay_addr: SocketAddr,
        peer_addr: SocketAddr,
    ) -> Option<FiveTuple> {
        let id = *self.by_relay.get(&relay_addr)?;
        self.by_id
            .get(&id)?
            .tcp_peers
            .get(&peer_addr)?
            .client_data
    }

    /// Apply combined per-allocation + per-user bandwidth limit to raw TCP payload.
    pub fn allow_tcp_payload(
        &mut self,
        relay_addr: SocketAddr,
        len: usize,
        now_secs: u64,
    ) -> bool {
        let Some(&id) = self.by_relay.get(&relay_addr) else {
            return false;
        };
        let Some(username) = self.by_id.get(&id).map(|a| a.username.clone()) else {
            return false;
        };
        self.allow_relay_bytes(id, &username, len as u64, now_secs)
    }

    /// Resolve the control 5-tuple and peer for a CONNECTION-ID.
    pub fn connection_by_id(
        &self,
        conn_id: &[u8],
    ) -> Option<(FiveTuple, SocketAddr, SocketAddr, bool)> {
        for alloc in self.by_id.values() {
            for (&peer_addr, peer) in &alloc.tcp_peers {
                if peer.conn_id == conn_id {
                    return Some((
                        alloc.control_tuple,
                        alloc.relay_addr,
                        peer_addr,
                        peer.client_data.is_some(),
                    ));
                }
            }
        }
        None
    }

    /// Remove a peer TCP connection and return its bound client data tuple,
    /// if any.
    pub fn remove_tcp_peer(
        &mut self,
        relay_addr: SocketAddr,
        peer_addr: SocketAddr,
    ) -> Option<TcpPeer> {
        let id = *self.by_relay.get(&relay_addr)?;
        let alloc = self.by_id.get_mut(&id)?;
        alloc.tcp_peers.remove(&peer_addr)
    }

    /// Remove the connection bound to a client data 5-tuple.
    pub fn remove_data_connection(
        &mut self,
        data_tuple: &FiveTuple,
    ) -> Option<(SocketAddr, SocketAddr)> {
        let id = self.data_tuples.remove(data_tuple)?;
        let alloc = self.by_id.get_mut(&id)?;
        let peer_addr = alloc
            .tcp_peers
            .iter()
            .find_map(|(&peer, conn)| (conn.client_data == Some(*data_tuple)).then_some(peer))?;
        let peer = alloc.tcp_peers.remove(&peer_addr)?;
        Some((alloc.relay_addr, peer.peer_addr))
    }

    /// Expire unbound peer connections. Returns `(relay, peer)` pairs whose
    /// sockets the engine must close.
    pub fn sweep_pending_tcp(&mut self, now_secs: u64) -> Vec<(SocketAddr, SocketAddr)> {
        let mut expired = Vec::new();
        for alloc in self.by_id.values_mut() {
            let stale: Vec<SocketAddr> = alloc
                .tcp_peers
                .iter()
                .filter(|(_, peer)| peer.client_data.is_none() && peer.expires_at <= now_secs)
                .map(|(&addr, _)| addr)
                .collect();
            for peer_addr in stale {
                alloc.tcp_peers.remove(&peer_addr);
                expired.push((alloc.relay_addr, peer_addr));
            }
        }
        expired
    }

    /// Query whether a peer TCP connection exists for the given relay/peer.
    pub fn has_tcp_peer(&self, relay_addr: SocketAddr, peer_addr: SocketAddr) -> bool {
        let Some(&id) = self.by_relay.get(&relay_addr) else {
            return false;
        };
        self.by_id
            .get(&id)
            .map(|a| a.tcp_peers.contains_key(&peer_addr))
            .unwrap_or(false)
    }

    /// Backwards-compatible lookup: control tuple, relay and peer by ID.
    pub fn find_allocation_by_conn_id(
        &self,
        conn_id: &[u8],
    ) -> Option<(SocketAddr, SocketAddr)> {
        self.connection_by_id(conn_id)
            .map(|(_, relay, peer, _)| (relay, peer))
    }

    /// Authorize a `ChannelData` message (client -> peer). Returns `(relay_addr, peer_addr)`.
    pub fn authorize_channel_to_peer(
        &mut self,
        five_tuple: FiveTuple,
        channel_number: u16,
        payload_len: usize,
        now_secs: u64,
    ) -> Result<(SocketAddr, SocketAddr), TurnError> {
        let id = *self
            .by_tuple
            .get(&five_tuple)
            .ok_or(TurnError::AllocationMismatch("no allocation"))?;
        let alloc = self
            .by_id
            .get_mut(&id)
            .ok_or(TurnError::AllocationMismatch("allocation missing"))?;
        if alloc.expires_at <= now_secs {
            return Err(TurnError::AllocationMismatch("allocation expired"));
        }
        let &(peer_addr, ch_exp) = alloc
            .channels_by_num
            .get(&channel_number)
            .ok_or(TurnError::Forbidden("channel not bound"))?;
        if ch_exp <= now_secs {
            return Err(TurnError::Forbidden("channel binding expired"));
        }
        let perm_ok = alloc
            .permissions
            .get(&peer_addr.ip())
            .map(|&exp| exp > now_secs)
            .unwrap_or(false);
        if !perm_ok {
            return Err(TurnError::Forbidden("permission expired"));
        }
        if !alloc.rate_limiter.allow(payload_len as u64, now_secs) {
            return Err(TurnError::RateLimited);
        }
        Ok((alloc.relay_addr, peer_addr))
    }

    /// Authorize a peer packet arriving at `relay_addr`.
    /// Returns `(client_five_tuple, Option<bound_channel_number>)`.
    pub fn authorize_peer_to_client(
        &mut self,
        relay_addr: SocketAddr,
        peer_addr: SocketAddr,
        payload_len: usize,
        now_secs: u64,
    ) -> Result<(FiveTuple, Option<u16>), TurnError> {
        let id = *self
            .by_relay
            .get(&relay_addr)
            .ok_or(TurnError::AllocationMismatch("unknown relay address"))?;
        let alloc = self
            .by_id
            .get_mut(&id)
            .ok_or(TurnError::AllocationMismatch("allocation missing"))?;
        if alloc.expires_at <= now_secs {
            return Err(TurnError::AllocationMismatch("allocation expired"));
        }
        let perm_ok = alloc
            .permissions
            .get(&peer_addr.ip())
            .map(|&exp| exp > now_secs)
            .unwrap_or(false);
        if !perm_ok {
            return Err(TurnError::Forbidden("no permission for peer"));
        }
        if !alloc.rate_limiter.allow(payload_len as u64, now_secs) {
            return Err(TurnError::RateLimited);
        }
        let bound_ch = alloc.channels_by_peer.get(&peer_addr).copied().filter(|ch| {
            alloc
                .channels_by_num
                .get(ch)
                .map(|&(_, exp)| exp > now_secs)
                .unwrap_or(false)
        });
        Ok((alloc.five_tuple, bound_ch))
    }

    /// Non-O(N) expiry sweep: pops only expired entries from the min-heap (`O(k log N)`).
    /// Also actively cleans expired permissions (300 s) and channel bindings (300 s)
    /// across all active allocations so long-running instances do not leak memory.
    /// Returns the list of freed relay addresses so the transport worker can close their sockets.
    pub fn sweep_expired(&mut self, now_secs: u64) -> Vec<SocketAddr> {
        let mut freed = Vec::new();
        while let Some(&Reverse(top)) = self.expiry_heap.peek() {
            if top.expires_at > now_secs {
                break;
            }
            self.expiry_heap.pop();
            // Lazy deletion check: allocation may have been refreshed or already deleted.
            let should_remove = self
                .by_id
                .get(&top.alloc_id)
                .map(|a| a.expires_at <= now_secs)
                .unwrap_or(false);
            if should_remove {
                if let Some(addr) = self.remove_allocation(top.alloc_id) {
                    freed.push(addr);
                }
            }
        }

        // Passive-only permissions/channels accumulate on allocations that see
        // no traffic. One sweep every ~60 s is cheap and keeps memory bounded.
        for alloc in self.by_id.values_mut() {
            let expired_perms: Vec<IpAddr> = alloc
                .permissions
                .iter()
                .filter(|(_, &exp)| exp <= now_secs)
                .map(|(&ip, _)| ip)
                .collect();
            for ip in expired_perms {
                alloc.permissions.remove(&ip);
            }

            let expired_chs: Vec<u16> = alloc
                .channels_by_num
                .iter()
                .filter(|(_, &(_, exp))| exp <= now_secs)
                .map(|(&num, _)| num)
                .collect();
            for num in expired_chs {
                if let Some((peer, _)) = alloc.channels_by_num.remove(&num) {
                    alloc.channels_by_peer.remove(&peer);
                }
            }
        }

        freed
    }

    /// Rough resident memory estimate in bytes for capacity budgeting.
    pub fn memory_estimate_bytes(&self) -> usize {
        let per_alloc = std::mem::size_of::<Allocation>() + 128;
        self.by_id.len() * per_alloc
            + self.by_tuple.capacity() * (std::mem::size_of::<FiveTuple>() + 8)
            + self.by_relay.capacity() * (std::mem::size_of::<SocketAddr>() + 8)
            + self.expiry_heap.capacity() * std::mem::size_of::<ExpiryEntry>()
    }

    /// One-pass count of active permissions, channels, and unbound TCP peer
    /// connections across all current allocations. Called once per engine tick
    /// (~10 ms) so O(N) is fine — N tops out at `max_allocations` (5 000).
    pub fn population_counts(&self) -> (usize, usize, usize) {
        let mut perms = 0usize;
        let mut chans = 0usize;
        let mut pending = 0usize;
        for alloc in self.by_id.values() {
            perms += alloc.permissions.len();
            chans += alloc.channels_by_num.len();
            for peer in alloc.tcp_peers.values() {
                if peer.client_data.is_none() {
                    pending += 1;
                }
            }
        }
        (perms, chans, pending)
    }

    /// Accumulate `bytes` of relayed payload onto the allocation owned by
    /// `relay_addr`. Called on the send fast path; O(1).
    pub fn note_relayed(&mut self, relay_addr: SocketAddr, bytes: usize) {
        if bytes == 0 {
            return;
        }
        if let Some(&id) = self.by_relay.get(&relay_addr) {
            if let Some(alloc) = self.by_id.get_mut(&id) {
                let delta = bytes as u64;
                alloc.bytes_transferred = alloc.bytes_transferred.saturating_add(delta);
                if let Some(total) = self.user_bytes.get_mut(&alloc.username) {
                    *total = total.saturating_add(delta);
                } else {
                    self.user_bytes.insert(alloc.username.clone(), delta);
                }
            }
        }
    }

    /// Per-user cumulative relayed bytes for active allocations.
    /// O(active_users) clone from the incrementally maintained map (no O(N) scan over all allocations).
    pub fn user_bytes_snapshot(&self) -> HashMap<String, u64> {
        self.user_bytes.clone()
    }

    fn remove_allocation(&mut self, id: u64) -> Option<SocketAddr> {
        let alloc = self.by_id.remove(&id)?;
        self.by_tuple.remove(&alloc.five_tuple);
        for peer in alloc.tcp_peers.values() {
            if let Some(data_tuple) = peer.client_data {
                self.data_tuples.remove(&data_tuple);
            }
        }
        self.by_relay.remove(&alloc.relay_addr);
        self.port_pool.release(alloc.relay_addr.port());
        if alloc.bytes_transferred > 0 {
            if let Some(total) = self.user_bytes.get_mut(&alloc.username) {
                *total = total.saturating_sub(alloc.bytes_transferred);
                if *total == 0 {
                    self.user_bytes.remove(&alloc.username);
                }
            }
        }
        if let Some(cnt) = self.user_counts.get_mut(&alloc.username) {
            *cnt = cnt.saturating_sub(1);
            if *cnt == 0 {
                self.user_counts.remove(&alloc.username);
                // Release the per-user token bucket too so long-expired users
                // don't accumulate empty HashMap entries. TokenBucket is Copy
                // so this is a cheap HashMap::remove.
                self.user_buckets.remove(&alloc.username);
            }
        }
        Some(alloc.relay_addr)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddrV4};

    fn tuple(port: u16) -> FiveTuple {
        FiveTuple {
            client_addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), port)),
            server_addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 3478)),
            transport: ClientTransport::Udp,
        }
    }

    #[test]
    fn alternate_server_getter_reflects_config() {
        let alt = "203.0.113.9:3479".parse().unwrap();
        let shard = AllocShard::new(ShardConfig {
            relay_port_min: 50000,
            relay_port_max: 50010,
            max_allocations: 10,
            alternate_server: Some(alt),
            ..ShardConfig::default()
        })
        .unwrap();
        assert_eq!(shard.alternate_server(), Some(alt));

        let no_alt = AllocShard::new(ShardConfig {
            relay_port_min: 50000,
            relay_port_max: 50010,
            max_allocations: 10,
            ..ShardConfig::default()
        })
        .unwrap();
        assert_eq!(no_alt.alternate_server(), None);
    }

    #[test]
    fn table_driven_state_transitions() {
        let mut shard = AllocShard::new(ShardConfig {
            relay_port_min: 50000,
            relay_port_max: 50010,
            max_allocations: 10,
            ..ShardConfig::default()
        })
        .unwrap();

        let t1 = tuple(10001);
        let peer = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 50), 9000));

        // 1. Unsupported transport -> 442
        assert_eq!(
            shard.allocate(t1, "alice", 6, Some(600), 100, false),
            Err(TurnError::UnsupportedTransport)
        );

        // 2. Valid Allocate -> succeeds
        let res = shard.allocate(t1, "alice", TRANSPORT_UDP, Some(600), 100, false).unwrap();
        assert_eq!(res.relay_addr.port(), 50000);
        assert_eq!(res.lifetime_secs, 600);

        // 3. Duplicate Allocate on same 5-tuple -> 437
        assert_eq!(
            shard.allocate(t1, "alice", TRANSPORT_UDP, Some(600), 101, false).unwrap_err().stun_error_code(),
            437
        );

        // 4. Refresh with wrong user -> 441
        assert_eq!(
            shard.refresh(t1, "bob", Some(600), 102),
            Err(TurnError::WrongCredentials)
        );

        // 5. Send without permission -> 403
        assert_eq!(
            shard.authorize_client_to_peer(t1, peer, 100, 105).unwrap_err().stun_error_code(),
            403
        );

        // 6. CreatePermission -> Send & Peer-to-Client succeed
        shard.create_permission(t1, "alice", &[peer.ip()], 105).unwrap();
        assert_eq!(shard.authorize_client_to_peer(t1, peer, 100, 106), Ok(res.relay_addr));
        assert_eq!(shard.authorize_peer_to_client(res.relay_addr, peer, 100, 106), Ok((t1, None)));

        // 7. ChannelBind invalid channel -> 400
        assert_eq!(
            shard.channel_bind(t1, "alice", 0x3FFF, peer, 110).unwrap_err().stun_error_code(),
            400
        );

        // 8. ChannelBind valid -> ChannelData & peer-to-client return channel 0x4000
        shard.channel_bind(t1, "alice", 0x4000, peer, 110).unwrap();
        assert_eq!(
            shard.authorize_channel_to_peer(t1, 0x4000, 100, 111),
            Ok((res.relay_addr, peer))
        );
        assert_eq!(
            shard.authorize_peer_to_client(res.relay_addr, peer, 100, 111),
            Ok((t1, Some(0x4000)))
        );

        // 9. Refresh(0) -> deletes allocation, subsequent forward rejected
        let (lt, freed) = shard.refresh(t1, "alice", Some(0), 120).unwrap();
        assert_eq!(lt, 0);
        assert_eq!(freed, Some(res.relay_addr));
        assert_eq!(
            shard.authorize_client_to_peer(t1, peer, 100, 121).unwrap_err().stun_error_code(),
            437
        );
    }

    #[test]
    fn try_alternate_on_overload_and_drain() {
        let alt = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 168, 0, 11), 3478));
        let mut shard = AllocShard::new(ShardConfig {
            relay_port_min: 50000,
            relay_port_max: 50005,
            max_allocations: 1,
            alternate_server: Some(alt),
            ..ShardConfig::default()
        })
        .unwrap();

        shard.allocate(tuple(10001), "alice", TRANSPORT_UDP, Some(600), 100, false).unwrap();
        assert_eq!(
            shard.allocate(tuple(10002), "bob", TRANSPORT_UDP, Some(600), 101, false),
            Err(TurnError::TryAlternate(alt))
        );

        // Free slot, then enable draining -> still redirects to alternate
        shard.refresh(tuple(10001), "alice", Some(0), 102).unwrap();
        shard.set_draining(true);
        assert_eq!(
            shard.allocate(tuple(10003), "carol", TRANSPORT_UDP, Some(600), 103, false),
            Err(TurnError::TryAlternate(alt))
        );
    }

    #[test]
    fn try_alternate_on_per_user_quota() {
        let alt = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 168, 0, 11), 3478));
        let mut shard = AllocShard::new(ShardConfig {
            relay_port_min: 50000,
            relay_port_max: 50010,
            max_allocations_per_user: 2,
            alternate_server: Some(alt),
            ..ShardConfig::default()
        })
        .unwrap();

        // One user takes 2 allocations from different 5-tuples
        shard.allocate(tuple(10001), "alice", TRANSPORT_UDP, Some(600), 100, false).unwrap();
        shard.allocate(tuple(10002), "alice", TRANSPORT_UDP, Some(600), 101, false).unwrap();

        // Third allocation from same user → quota hit → TryAlternate
        assert_eq!(
            shard.allocate(tuple(10003), "alice", TRANSPORT_UDP, Some(600), 102, false),
            Err(TurnError::TryAlternate(alt))
        );

        // Different user is fine
        shard.allocate(tuple(10004), "bob", TRANSPORT_UDP, Some(600), 103, false).unwrap();

        // Without alternate_server, quota hit returns AllocationQuotaReached
        let mut shard_no_alt = AllocShard::new(ShardConfig {
            relay_port_min: 50020,
            relay_port_max: 50030,
            max_allocations_per_user: 1,
            alternate_server: None,
            ..ShardConfig::default()
        })
        .unwrap();
        shard_no_alt.allocate(tuple(10010), "eve", TRANSPORT_UDP, Some(600), 100, false).unwrap();
        assert_eq!(
            shard_no_alt.allocate(tuple(10011), "eve", TRANSPORT_UDP, Some(600), 101, false),
            Err(TurnError::AllocationQuotaReached)
        );
    }

    #[test]
    fn non_on_expiry_sweep_and_5000_alloc_memory_budget() {
        let mut shard = AllocShard::new(ShardConfig {
            relay_port_min: 49152,
            relay_port_max: 60000,
            max_allocations: 5_000,
            max_allocations_per_user: 5_000,
            ..ShardConfig::default()
        })
        .unwrap();

        for i in 0..5_000u16 {
            let t = FiveTuple {
                client_addr: SocketAddr::V4(SocketAddrV4::new(
                    Ipv4Addr::new(10, (i >> 8) as u8, (i & 0xFF) as u8, 1),
                    20000 + (i % 10000),
                )),
                server_addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 3478)),
                transport: ClientTransport::Udp,
            };
            shard.allocate(t, "bench", TRANSPORT_UDP, Some(60), 1000, false).unwrap();
        }
        assert_eq!(shard.active_allocations(), 5_000);
        // Architecture budget: ~16 MB for 5,000 allocations
        let mem = shard.memory_estimate_bytes();
        assert!(mem < 16 * 1024 * 1024, "memory {mem} exceeded 16 MB budget");

        // Nothing expired at t=1059
        assert!(shard.sweep_expired(1059).is_empty());
        // All 5,000 expire at t=1060
        let freed = shard.sweep_expired(1060);
        assert_eq!(freed.len(), 5_000);
        assert_eq!(shard.active_allocations(), 0);
    }

    #[test]
    fn note_relayed_accumulates_per_user_bytes() {
        let mut shard = AllocShard::new(ShardConfig {
            relay_port_min: 51000,
            relay_port_max: 51010,
            ..ShardConfig::default()
        })
        .unwrap();
        let t1 = tuple(10001);
        let t2 = tuple(10002);
        let a1 = shard.allocate(t1, "alice", TRANSPORT_UDP, Some(600), 100, false).unwrap();
        let a2 = shard.allocate(t2, "bob", TRANSPORT_UDP, Some(600), 100, false).unwrap();

        // alice relays 100+50 bytes, bob relays 200.
        shard.note_relayed(a1.relay_addr, 100);
        shard.note_relayed(a1.relay_addr, 50);
        shard.note_relayed(a2.relay_addr, 200);

        let snap = shard.user_bytes_snapshot();
        assert_eq!(snap.get("alice"), Some(&150));
        assert_eq!(snap.get("bob"), Some(&200));
        // Unknown relay address is a no-op.
        shard.note_relayed("10.9.9.9:9".parse().unwrap(), 10);
        assert_eq!(shard.user_bytes_snapshot().get("alice"), Some(&150));
    }

    #[test]
    fn mobility_migrates_allocation_to_new_five_tuple() {
        let mut shard = AllocShard::new(ShardConfig {
            relay_port_min: 50000,
            relay_port_max: 50010,
            ..ShardConfig::default()
        })
        .unwrap();
        let t1 = tuple(10001);
        let t1_moved = tuple(20001); // same client IP, new source port (WiFi→LTE)
        let res = shard.allocate(t1, "alice", TRANSPORT_UDP, Some(600), 100, false).unwrap();
        assert_eq!(res.relay_addr.port(), 50000);
        assert!(!res.migrated);

        // Re-Allocating the *same* 5-tuple without mobility -> 437 (RFC 8656).
        assert_eq!(
            shard.allocate(t1, "alice", TRANSPORT_UDP, Some(600), 101, false).unwrap_err().stun_error_code(),
            437
        );

        // New Allocate WITH mobility on a different 5-tuple -> migrates, same relay port
        let res2 = shard.allocate(t1_moved, "alice", TRANSPORT_UDP, Some(600), 102, true).unwrap();
        assert!(res2.migrated, "must be a mobility migration");
        assert_eq!(res2.relay_addr.port(), 50000, "relay port preserved across handover");
        assert_eq!(res2.alloc_id, res.alloc_id, "same allocation identity");

        // Old 5-tuple is no longer routable.
        assert_eq!(
            shard.refresh(t1, "alice", Some(0), 103),
            Err(TurnError::AllocationMismatch("no allocation for 5-tuple"))
        );
        // New 5-tuple refreshes fine.
        assert!(shard.refresh(t1_moved, "alice", Some(600), 103).is_ok());
    }

    #[test]
    fn mobility_without_candidate_creates_fresh_allocation() {
        let mut shard = AllocShard::new(ShardConfig {
            relay_port_min: 50020,
            relay_port_max: 50030,
            ..ShardConfig::default()
        })
        .unwrap();
        // No existing allocation for "alice": mobility flag degrades to a
        // normal Allocate (new relay socket).
        let res = shard
            .allocate(tuple(10001), "alice", TRANSPORT_UDP, Some(600), 100, true)
            .unwrap();
        assert!(!res.migrated);
        assert_eq!(res.relay_addr.port(), 50020);
    }

    #[test]
    fn ssrf_blocks_cloud_metadata_and_multicast() {
        let mut shard = AllocShard::new(ShardConfig {
            relay_port_min: 51000,
            relay_port_max: 51010,
            block_metadata_peers: true,
            block_loopback_peers: true,
            ..ShardConfig::default()
        })
        .unwrap();
        let t1 = tuple(10001);
        shard.allocate(t1, "alice", TRANSPORT_UDP, Some(600), 100, false).unwrap();
        // 169.254.169.254 cloud metadata -> 403 Forbidden
        let err = shard
            .create_permission(t1, "alice", &[IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))], 101)
            .unwrap_err();
        assert_eq!(err.stun_error_code(), 403);
        // 127.0.0.1 loopback when block_loopback_peers = true -> 403 Forbidden
        let err2 = shard
            .create_permission(t1, "alice", &[IpAddr::V4(Ipv4Addr::LOCALHOST)], 101)
            .unwrap_err();
        assert_eq!(err2.stun_error_code(), 403);
    }
}
