//! # quickrelay-core
//!
//! Per-worker lock-free TURN allocation state machine, disjoint `--relay-range`
//! port pool, token-bucket rate limiter, ChannelData framing, and non-O(N) expiry.

pub mod channel;
pub mod error;
pub mod port_pool;
pub mod rate_limit;
pub mod shard;

pub use channel::{
    decode_channel_data, encode_channel_data, is_channel_data, CHANNEL_HEADER_LEN, CHANNEL_MAX,
    CHANNEL_MIN,
};
pub use error::TurnError;
pub use port_pool::PortPool;
pub use rate_limit::TokenBucket;
pub use shard::{
    AllocShard, AllocateResult, Allocation, ClientTransport, FiveTuple, ShardConfig, TcpPeer,
    CHANNEL_LIFETIME_SECS, DEFAULT_LIFETIME_SECS, MAX_LIFETIME_SECS, PERMISSION_LIFETIME_SECS,
    TCP_CONNECT_PENDING_SECS, TRANSPORT_TCP, TRANSPORT_UDP,
};
