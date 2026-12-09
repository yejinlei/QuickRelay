//! TURN over TLS support (YEJ-148):
//! - RFC 7635 (UDP-over-TLS): WebRTC primary TLS path (`stun.turn` ALPN)
//! - RFC 8326 (TLS over TCP): TURN over TCP + TLS
//! - RFC 6061 (obsoleted by RFC 9263): receive-compat detection without crashing

use std::sync::{Arc, RwLock};

use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::ServerConfig;

/// Lock-free-friendly atomic/RwLock holder for hot-reloading TLS certificates
/// without dropping existing TURN-over-TLS sessions.
pub struct TlsReloader {
    current: RwLock<Arc<ServerConfig>>,
    generation: std::sync::atomic::AtomicU64,
}

impl TlsReloader {
    pub fn new(initial: Arc<ServerConfig>) -> Self {
        Self {
            current: RwLock::new(initial),
            generation: std::sync::atomic::AtomicU64::new(1),
        }
    }

    /// Snapshot the active `ServerConfig` for a new incoming TLS handshake.
    pub fn current(&self) -> Arc<ServerConfig> {
        Arc::clone(&self.current.read().unwrap())
    }

    /// Atomically swap in a new `ServerConfig` (e.g. on SIGHUP or cert renewal).
    pub fn reload(&self, next: Arc<ServerConfig>) -> u64 {
        *self.current.write().unwrap() = next;
        self.generation
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            + 1
    }

    pub fn generation(&self) -> u64 {
        self.generation.load(std::sync::atomic::Ordering::Relaxed)
    }
}

/// Minimum TLS protocol version allowed by `--tls-min-version`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsMinVersion {
    Tls12,
    Tls13,
}

impl TlsMinVersion {
    pub fn parse(s: &str) -> Result<Self, &'static str> {
        match s {
            "1.2" => Ok(TlsMinVersion::Tls12),
            "1.3" => Ok(TlsMinVersion::Tls13),
            _ => Err("tls_min_version must be \"1.2\" or \"1.3\""),
        }
    }
}

const TLS13_ONLY: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];
const TLS12_AND_13: &[&rustls::SupportedProtocolVersion] =
    &[&rustls::version::TLS13, &rustls::version::TLS12];

/// Build a `rustls::ServerConfig` enforcing `min_version` and advertising
/// ALPN `stun.turn` (RFC 7443 / RFC 7635 / RFC 8326).
pub fn build_tls_server_config(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    min_version: TlsMinVersion,
) -> Result<Arc<ServerConfig>, rustls::Error> {
    let versions = match min_version {
        TlsMinVersion::Tls13 => TLS13_ONLY,
        TlsMinVersion::Tls12 => TLS12_AND_13,
    };
    let mut cfg = ServerConfig::builder_with_protocol_versions(versions)
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    cfg.alpn_protocols = vec![b"stun.turn".to_vec(), b"stun.nat-discovery".to_vec()];
    Ok(Arc::new(cfg))
}

/// Detect whether an incoming TCP or UDP datagram begins with a TLS record header
/// (ContentType 0x16 Handshake or 0x17 ApplicationData, legacy version 0x0301..=0x0304).
/// Used for:
/// 1. Same-port plaintext vs TLS-over-TCP demux (RFC 8326)
/// 2. RFC 6061 receive-compat detection on UDP (logs/drops safely without crashing)
#[inline]
pub fn looks_like_tls_record(buf: &[u8]) -> bool {
    if buf.len() < 5 {
        return false;
    }
    let content_type = buf[0];
    let major = buf[1];
    let minor = buf[2];
    matches!(content_type, 0x14..=0x17) && major == 0x03 && minor <= 0x04
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tls_min_version_parsing() {
        assert_eq!(TlsMinVersion::parse("1.3"), Ok(TlsMinVersion::Tls13));
        assert_eq!(TlsMinVersion::parse("1.2"), Ok(TlsMinVersion::Tls12));
        assert!(TlsMinVersion::parse("1.1").is_err());
        assert!(TlsMinVersion::parse("1.0").is_err());
    }

    #[test]
    fn rfc6061_and_rfc8326_tls_record_detection() {
        // TLS ClientHello record header
        assert!(looks_like_tls_record(&[0x16, 0x03, 0x01, 0x00, 0x50, 0x01]));
        // TLS ApplicationData record header
        assert!(looks_like_tls_record(&[0x17, 0x03, 0x03, 0x00, 0x20, 0xAA]));
        // Plain STUN Binding Request (0x00 0x01 ...)
        assert!(!looks_like_tls_record(&[0x00, 0x01, 0x00, 0x00, 0x21, 0x12]));
        // ChannelData (0x40 0x00 ...)
        assert!(!looks_like_tls_record(&[0x40, 0x00, 0x00, 0x10, 0x00]));
    }
}
