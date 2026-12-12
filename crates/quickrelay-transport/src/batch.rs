//! Batch UDP send/recv: native `recvmmsg`/`sendmmsg` on Linux, automatic
//! single-packet fallback on Windows/macOS.
//!
//! One syscall moves up to [`MAX_BATCH_SIZE`] datagrams, which is what keeps
//! syscall overhead off the per-packet hot path at high throughput. Non-Linux
//! targets keep the equivalent loop over `recv_from`/`send_to` so the same call
//! sites work everywhere.
//!
//! The data plane (`quickrelay-server`) drives the Linux path through the
//! raw-fd entry points [`recv_batch_fd`] / [`send_batch_fd`], which accept any
//! socket the caller holds (a `mio::net::UdpSocket` or a `std::net::UdpSocket`,
//! both `AsRawFd` on Unix). The std-socket [`recv_batch`] / [`send_batch`] are
//! thin wrappers kept for tests and generic callers.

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

/// Linux implementation on top of `recvmmsg`/`sendmmsg`.
#[cfg(target_os = "linux")]
mod linux {
    use super::{BatchPacket, MAX_BATCH_SIZE};
    use std::io;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

    /// Decode a `sockaddr_storage` filled by the kernel into a [`SocketAddr`].
    fn storage_to_addr(storage: &libc::sockaddr_storage) -> Option<SocketAddr> {
        // `ss_family` is the first field; `sockaddr_storage` is zeroed apart
        // from what the kernel writes, so matching on it is sound.
        let family = unsafe { (*storage).ss_family };
        match family {
            libc::AF_INET => {
                let sa =
                    unsafe { &*(storage as *const libc::sockaddr_storage as *const libc::sockaddr_in) };
                let ip = Ipv4Addr::from(u32::from_be(sa.sin_addr.s_addr));
                Some(SocketAddr::V4(SocketAddrV4::new(ip, u16::from_be(sa.sin_port))))
            }
            libc::AF_INET6 => {
                let sa = unsafe {
                    &*(storage as *const libc::sockaddr_storage as *const libc::sockaddr_in6)
                };
                let ip = Ipv6Addr::from(unsafe { sa.sin6_addr }.octets());
                Some(SocketAddr::V6(SocketAddrV6::new(
                    ip,
                    u16::from_be(sa.sin6_port),
                    sa.sin6_flowinfo,
                    sa.sin6_scope_id,
                )))
            }
            _ => None,
        }
    }

    /// Encode a [`SocketAddr`] into a zeroed `sockaddr_storage`.
    fn addr_to_storage(addr: SocketAddr) -> libc::sockaddr_storage {
        let mut storage = unsafe { std::mem::zeroed::<libc::sockaddr_storage>() };
        let family = unsafe { &mut (*storage).ss_family };
        match addr {
            SocketAddr::V4(v4) => {
                let sa = unsafe {
                    &mut *(storage as *mut libc::sockaddr_storage as *mut libc::sockaddr_in)
                };
                *family = libc::AF_INET;
                sa.sin_addr.s_addr = v4.ip().to_bits().to_be();
                sa.sin_port = v4.port().to_be();
            }
            SocketAddr::V6(v6) => {
                let sa = unsafe {
                    &mut *(storage as *mut libc::sockaddr_storage as *mut libc::sockaddr_in6)
                };
                *family = libc::AF_INET6;
                (unsafe { sa.sin6_addr }) = v6.ip().into();
                sa.sin6_port = v6.port().to_be();
                sa.sin6_flowinfo = v6.flowinfo();
                sa.sin6_scope_id = v6.scope_id();
            }
        }
        storage
    }

    /// Build `cap` `mmsghdr` entries pointing at caller-owned buffers/addrs.
    fn build_msgs<'a>(
        addrs: &'a mut [libc::sockaddr_storage],
        iovecs: &'a mut [libc::iovec],
        msgs: &'a mut [libc::mmsghdr],
    ) {
        for i in 0..msgs.len() {
            msgs[i].msg_hdr.msg_name = addrs[i].as_mut_ptr() as *mut libc::c_void;
            msgs[i].msg_hdr.msg_namelen =
                std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            msgs[i].msg_hdr.msg_iov = iovecs[i].as_mut_ptr();
            msgs[i].msg_hdr.msg_iovlen = 1;
        }
    }

    pub fn recv_batch(
        fd: libc::c_int,
        max_packets: usize,
        mtu: usize,
    ) -> io::Result<Vec<BatchPacket>> {
        let cap = max_packets.min(MAX_BATCH_SIZE);
        if cap == 0 {
            return Ok(Vec::new());
        }
        let mut bufs: Vec<Vec<u8>> = (0..cap).map(|_| vec![0u8; mtu]).collect();
        let mut addrs: Vec<libc::sockaddr_storage> =
            (0..cap).map(|_| unsafe { std::mem::zeroed() }).collect();
        // iovecs are built from raw pointers so `bufs` stays mutable afterwards.
        let mut iovecs: Vec<libc::iovec> = bufs
            .iter_mut()
            .map(|b| libc::iovec {
                iov_base: b.as_mut_ptr() as *mut libc::c_void,
                iov_len: mtu,
            })
            .collect();
        let mut msgs: Vec<libc::mmsghdr> = (0..cap).map(|_| std::mem::zeroed()).collect();
        build_msgs(&mut addrs, &mut iovecs, &mut msgs);

        let n = unsafe { libc::recvmmsg(fd, msgs.as_mut_ptr(), cap as libc::c_uint, 0) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::WouldBlock {
                return Ok(Vec::new());
            }
            return Err(err);
        }

        let mut out = Vec::with_capacity(n as usize);
        for i in 0..n as usize {
            // The kernel writes the received length back into `iov_len`.
            let len = iovecs[i].iov_len as usize;
            if len == 0 {
                continue;
            }
            let src = match storage_to_addr(&addrs[i]) {
                Some(s) => s,
                None => continue,
            };
            bufs[i].truncate(len);
            out.push(BatchPacket {
                len,
                src,
                data: std::mem::take(&mut bufs[i]),
            });
        }
        Ok(out)
    }

    pub fn send_batch(fd: libc::c_int, packets: &[(&[u8], SocketAddr)]) -> io::Result<usize> {
        let cap = packets.len().min(MAX_BATCH_SIZE);
        if cap == 0 {
            return Ok(0);
        }
        let mut iovecs: Vec<libc::iovec> = packets[..cap]
            .iter()
            .map(|(payload, _)| libc::iovec {
                iov_base: payload.as_ptr() as *mut libc::c_void,
                iov_len: payload.len(),
            })
            .collect();
        let mut addrs: Vec<libc::sockaddr_storage> =
            packets[..cap].iter().map(|(_, dst)| addr_to_storage(*dst)).collect();
        let mut msgs: Vec<libc::mmsghdr> = (0..cap).map(|_| std::mem::zeroed()).collect();
        build_msgs(&mut addrs, &mut iovecs, &mut msgs);

        let n = unsafe { libc::sendmmsg(fd, msgs.as_mut_ptr(), cap as libc::c_uint, 0) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::WouldBlock {
                // Partial sends are not reported by the kernel; returning 0
                // makes the caller retry the whole batch.
                return Ok(0);
            }
            return Err(err);
        }
        Ok(n as usize)
    }
}

/// Fallback for targets without `recvmmsg`/`sendmmsg`: one syscall per packet.
fn recv_batch_fallback(
    sock: &UdpSocket,
    max_packets: usize,
    mtu: usize,
) -> io::Result<Vec<BatchPacket>> {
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

fn send_batch_fallback(sock: &UdpSocket, packets: &[(&[u8], SocketAddr)]) -> io::Result<usize> {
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

/// Linux batch receive from a raw socket fd. `WouldBlock` (no datagram ready)
/// yields an empty vector; real errors are returned for the caller to handle.
#[cfg(target_os = "linux")]
pub fn recv_batch_fd(fd: libc::c_int, max_packets: usize, mtu: usize) -> io::Result<Vec<BatchPacket>> {
    linux::recv_batch(fd, max_packets, mtu)
}

/// Linux batch send through a raw socket fd. Returns the number of datagrams
/// submitted; `WouldBlock` yields 0 (caller may retry).
#[cfg(target_os = "linux")]
pub fn send_batch_fd(fd: libc::c_int, packets: &[(&[u8], SocketAddr)]) -> io::Result<usize> {
    linux::send_batch(fd, packets)
}

#[cfg(target_os = "linux")]
pub fn recv_batch(sock: &UdpSocket, max_packets: usize, mtu: usize) -> io::Result<Vec<BatchPacket>> {
    linux::recv_batch(sock.as_raw_fd(), max_packets, mtu)
}

#[cfg(not(target_os = "linux"))]
pub fn recv_batch(sock: &UdpSocket, max_packets: usize, mtu: usize) -> io::Result<Vec<BatchPacket>> {
    recv_batch_fallback(sock, max_packets, mtu)
}

#[cfg(target_os = "linux")]
pub fn send_batch(sock: &UdpSocket, packets: &[(&[u8], SocketAddr)]) -> io::Result<usize> {
    linux::send_batch(sock.as_raw_fd(), packets)
}

#[cfg(not(target_os = "linux"))]
pub fn send_batch(sock: &UdpSocket, packets: &[(&[u8], SocketAddr)]) -> io::Result<usize> {
    send_batch_fallback(sock, packets)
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

    #[test]
    fn batch_empty_send_and_recv() {
        let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
        rx.set_nonblocking(true).unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();

        assert_eq!(send_batch(&tx, &[]).unwrap(), 0);
        assert!(recv_batch(&rx, 16, 1500).unwrap().is_empty());
    }

    #[test]
    fn batch_ipv6_loopback() {
        let rx = UdpSocket::bind("[::1]:0").unwrap();
        rx.set_nonblocking(true).unwrap();
        let tx = UdpSocket::bind("[::1]:0").unwrap();
        let dst = rx.local_addr().unwrap();
        assert!(dst.is_ipv6());

        let items = [(&b"v6-a"[..], dst), (&b"v6-b"[..], dst)];
        let sent = send_batch(&tx, &items).unwrap();
        assert_eq!(sent, 2);

        std::thread::sleep(std::time::Duration::from_millis(20));
        let got = recv_batch(&rx, 16, 1500).unwrap();
        assert_eq!(got.len(), 2);
        assert!(got[0].src.is_ipv6());
        assert_eq!(got[0].data, b"v6-a");
    }
}