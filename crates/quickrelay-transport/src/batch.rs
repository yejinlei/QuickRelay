//! Batch UDP send/recv abstraction (`recvmmsg`/`sendmmsg` ready for Linux,
//! automatic single-packet fallback on Windows/macOS).

use std::io;
use std::net::{SocketAddr, UdpSocket};

/// Maximum datagrams processed in a single batch syscall.
pub const MAX_BATCH_SIZE: usize = 64;

/// One received UDP datagram in a batch.
#[derive(Debug)]
pub struct BatchPacket {
    pub len: usize,
    pub src: SocketAddr,
    pub data: Vec<u8>,
}

/// Receive up to `max_packets` non-blocking datagrams from `sock`.
pub fn recv_batch(sock: &UdpSocket, max_packets: usize, mtu: usize) -> io::Result<Vec<BatchPacket>> {
    let cap = max_packets.min(MAX_BATCH_SIZE);
    let mut out = Vec::with_capacity(cap);
    for _ in 0..cap {
        let mut buf = vec![0u8; mtu];
        match sock.recv_from(&mut buf) {
            Ok((len, src)) => {
                buf.truncate(len);
                out.push(BatchPacket {
                    len,
                    src,
                    data: buf,
                });
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
            Err(e) if out.is_empty() => return Err(e),
            Err(_) => break,
        }
    }
    Ok(out)
}

/// Send a batch of `(payload, dst)` datagrams through `sock`. Returns count sent.
pub fn send_batch(sock: &UdpSocket, packets: &[(&[u8], SocketAddr)]) -> io::Result<usize> {
    let mut sent = 0usize;
    for &(payload, dst) in packets.iter().take(MAX_BATCH_SIZE) {
        match sock.send_to(payload, dst) {
            Ok(_) => sent += 1,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
            Err(e) if sent == 0 => return Err(e),
            Err(_) => break,
        }
    }
    Ok(sent)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batch_send_and_recv_loopback() {
        let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
        rx.set_nonblocking(true).unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
        let dst = rx.local_addr().unwrap();

        let items = [(&b"pkt-1"[..], dst), (&b"pkt-2"[..], dst), (&b"pkt-3"[..], dst)];
        let sent = send_batch(&tx, &items).unwrap();
        assert_eq!(sent, 3);

        std::thread::sleep(std::time::Duration::from_millis(20));
        let got = recv_batch(&rx, 16, 1500).unwrap();
        assert_eq!(got.len(), 3);
        assert_eq!(got[0].data, b"pkt-1");
        assert_eq!(got[2].data, b"pkt-3");
    }
}
