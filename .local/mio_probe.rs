use std::net::UdpSocket;
use mio::net::UdpSocket as MioUdp;
use mio::{Events, Interest, Poll};
use socket2::{Domain, Socket, Type};

fn mk_udp(addr: std::net::SocketAddr) -> std::io::Result<UdpSocket> {
    let s = Socket::new(Domain::for_address(addr), Type::DGRAM, None)?;
    s.set_reuse_address(true)?;
    #[cfg(unix)]
    s.set_reuse_port(true)?;
    s.bind(&socket2::SockAddr::from(addr))?;
    Ok(s.into())
}

fn main() -> std::io::Result<()> {
    let listen: std::net::SocketAddr = "127.0.0.1:34801".parse().unwrap();
    let listener = mk_udp(listen)?;
    let mut mio_listen = MioUdp::from_std(listener)?;
    let poll = Poll::new()?;
    poll.registry().register(&mut mio_listen, 0, Interest::READABLE)?;

    // sender bound to the same address
    let sender = mk_udp(listen)?;
    let client = UdpSocket::bind("127.0.0.1:0")?;
    client.set_read_timeout(Some(std::time::Duration::from_secs(3))).unwrap();
    let payload = vec![0u8; 40];
    sender.send_to(&payload, client.local_addr()?)?;

    let mut events = Events::with_capacity(16);
    let n = poll.poll(&mut events, Some(std::time::Duration::from_secs(3)))?;
    println!("poll returned {n} events");
    let (got, addr) = mio_listen.recv_from(&mut [0u8; 200])?;
    println!("mio listener drained {got} bytes from {addr}");
    Ok(())
}
