//! TCP/TLS front-end for TURN over TCP (RFC 6062 / RFC 4571 / RFC 7443 ALPN).
//!
//! Each accepted connection gets a reader thread and a writer thread. Frames
//! are handed to the single `TurnEngine` thread through [`TcpBridge`]; replies
//! flow back over a per-connection channel and are written as bare STUN/TURN
//! messages (RFC 8489 §6.2.2: no framing on the STUN-only well-known port).
//! This keeps `AllocShard` single-threaded and leaves the UDP hot path untouched.

use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;

use quickrelay_core::ClientTransport;

use crate::turn_engine::{TcpBridge, TcpEvent};
use crate::turn_tcp::{is_tcp_channel_data, read_frame};

/// RFC 4571 framed STUN/TURN traffic (normal control connection).
pub const CLIENT_MODE_FRAMED: u8 = 0;
/// Bound RFC 6062 data connection: raw octet stream.
pub const CLIENT_MODE_RAW: u8 = 1;
/// ConnectionBind was rejected; resume framed parsing and allow retry.
pub const CLIENT_MODE_BIND_REJECTED: u8 = 2;

/// Spawn the plaintext TCP acceptor. Returns immediately; the acceptor runs
/// until the listener is closed by process exit.
pub fn spawn_tcp_listener(
    addr: std::net::SocketAddr,
    bridge: TcpBridge,
    server_addr: std::net::SocketAddr,
) -> io::Result<std::net::SocketAddr> {
    let listener = TcpListener::bind(addr)?;
    let local_addr = listener.local_addr()?;
    thread::Builder::new()
        .name("quickrelay-tcp-accept".into())
        .spawn(move || accept_loop(listener, bridge, server_addr, ClientTransport::Tcp))?;
    Ok(local_addr)
}

/// Commands from the engine to a client TCP/TLS connection writer.
#[derive(Debug)]
pub enum ClientWriterCmd {
    /// A complete STUN/TURN/ChannelData payload; add RFC 4571 framing.
    Frame(Vec<u8>),
    /// Raw application bytes on a bound RFC 6062 data connection; no framing.
    Raw(Vec<u8>),
    /// Close the connection (peer half closed / allocation released).
    Close,
    /// Switch the reader to raw bytes after a successful ConnectionBind.
    SetRaw,
    /// ConnectionBind failed; keep the connection framed for a retry.
    BindRejected,
}

fn accept_loop(
    listener: TcpListener,
    bridge: TcpBridge,
    server_addr: std::net::SocketAddr,
    transport: ClientTransport,
) {
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                let _ = stream.set_nodelay(true);
                spawn_connection(stream, bridge.clone(), server_addr, transport);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
}

fn spawn_connection(
    stream: TcpStream,
    bridge: TcpBridge,
    server_addr: std::net::SocketAddr,
    transport: ClientTransport,
) {
    let Ok(client_addr) = stream.peer_addr() else {
        return;
    };
    let Ok(mut reader) = stream.try_clone() else {
        return;
    };
    let mut writer = stream;

    let (tx, rx) = mpsc::channel::<ClientWriterCmd>();
    let mode = Arc::new(AtomicU8::new(CLIENT_MODE_FRAMED));
    let (mode_tx, mode_rx) = mpsc::channel::<u8>();
    let _ = bridge.send(TcpEvent::Connected {
        client_addr,
        server_addr,
        transport,
        sink: tx,
        mode: Arc::clone(&mode),
        mode_tx,
    });

    // Writer thread: engine commands -> RFC 4571 frames or raw bytes.
    let mode_for_writer = Arc::clone(&mode);
    thread::Builder::new()
        .name(format!("qr-tcp-write-{}", client_addr.port()))
        .spawn(move || {
            while let Ok(cmd) = rx.recv() {
                match cmd {
                    ClientWriterCmd::Frame(payload) => {
                        // RFC 8489 §6.2.2: STUN-only connection, no framing.
                        if writer.write_all(&payload).is_err() || writer.flush().is_err() {
                            break;
                        }
                    }
                    ClientWriterCmd::Raw(payload) => {
                        if writer.write_all(&payload).is_err() || writer.flush().is_err() {
                            break;
                        }
                    }
                    ClientWriterCmd::SetRaw => {
                        mode_for_writer.store(CLIENT_MODE_RAW, Ordering::Release);
                    }
                    ClientWriterCmd::BindRejected => {
                        mode_for_writer.store(CLIENT_MODE_FRAMED, Ordering::Release);
                    }
                    ClientWriterCmd::Close => break,
                }
            }
        })
        .ok();

    // Reader thread. Before ConnectionBind the connection speaks RFC 4571
    // frames. A ConnectionBind frame is delivered to the engine and the
    // reader waits for its verdict on `mode_rx` before touching the socket
    // again — this prevents raw application bytes from being misparsed as a
    // length prefix while the engine is still processing the bind.
    thread::Builder::new()
        .name(format!("qr-tcp-read-{}", client_addr.port()))
        .spawn(move || {
            let mut raw_buf = [0u8; 65_536];
            loop {
                match mode.load(Ordering::Acquire) {
                    CLIENT_MODE_RAW => match reader.read(&mut raw_buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if bridge
                                .send(TcpEvent::Raw {
                                    client_addr,
                                    server_addr,
                                    transport,
                                    payload: raw_buf[..n].to_vec(),
                                })
                                .is_err()
                            {
                                break;
                            }
                        }
                    },
                    _ => {
                        // RFC 8489 §6.2.2: STUN/TURN messages are self-delimiting
                        // (STUN header length field; ChannelData 4-byte header).
                        // Read one complete frame without a length prefix.
                        let payload = match read_frame(&mut reader) {
                            Ok(frame) => frame,
                            Err(e) => {
                                if e.kind() == io::ErrorKind::UnexpectedEof {
                                    break;
                                }
                                break;
                            }
                        };
                        let is_bind = payload.len() >= 2
                            && u16::from_be_bytes([payload[0], payload[1]]) == 0x000B;
                        if bridge
                            .send(TcpEvent::Frame {
                                client_addr,
                                server_addr,
                                transport,
                                payload,
                            })
                            .is_err()
                        {
                            break;
                        }
                        if is_bind {
                            // Wait for the engine's SetRaw/BindRejected verdict.
                            // The channel is disconnected when the engine drops
                            // the connection, in which case we stop.
                            let Ok(next) = mode_rx.recv() else { break };
                            mode.store(next, Ordering::Release);
                        }
                    }
                }
            }
            let _ = bridge.send(TcpEvent::Closed {
                client_addr,
                server_addr,
                transport,
            });
        })
        .ok();
}

/// Load a PEM certificate chain and the first private key from disk.
pub fn load_tls_material(
    cert_path: &str,
    key_path: &str,
) -> io::Result<(
    Vec<rustls::pki_types::CertificateDer<'static>>,
    rustls::pki_types::PrivateKeyDer<'static>,
)> {
    use std::fs::File;
    use std::io::BufReader;

    let cert_file = File::open(cert_path)?;
    let mut cert_reader = BufReader::new(cert_file);
    let certs: Vec<_> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<_, _>>()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    if certs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "no certificates in cert file",
        ));
    }

    let key_file = File::open(key_path)?;
    let mut key_reader = BufReader::new(key_file);
    let key = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no private key in key file"))?;
    Ok((certs, key))
}

/// Spawn the Tokio TLS acceptor for TURN over TLS (ALPN `stun.turn`).
///
/// Each connection is handed to a task that performs the Rustls handshake,
/// reads RFC 4571 frames and forwards them to the engine. Replies arrive over
/// a per-connection std mpsc channel; a blocking writer task turns them into
/// length-prefixed TLS writes through a Tokio mpsc channel.
pub fn spawn_tls_listener(
    addr: std::net::SocketAddr,
    acceptor: tokio_rustls::TlsAcceptor,
    bridge: TcpBridge,
    server_addr: std::net::SocketAddr,
) -> io::Result<tokio::task::JoinHandle<()>> {
    let std_listener = TcpListener::bind(addr)?;
    std_listener.set_nonblocking(true)?;
    let listener = tokio::net::TcpListener::from_std(std_listener)?;

    Ok(tokio::spawn(async move {
        loop {
            let Ok((stream, peer)) = listener.accept().await else {
                continue;
            };
            let acceptor = acceptor.clone();
            let bridge = bridge.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(stream).await else {
                    return;
                };
                let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<ClientWriterCmd>();

                // Register the connection with the engine. The sink side is a
                // std sender whose commands are forwarded into this task.
                let (std_tx, std_rx) = mpsc::channel::<ClientWriterCmd>();
                let mode = Arc::new(AtomicU8::new(CLIENT_MODE_FRAMED));
                let (std_mode_tx, std_mode_rx) = mpsc::channel::<u8>();
                let (mode_async_tx, mut mode_tx_rx) = tokio::sync::mpsc::unbounded_channel::<u8>();
                let _ = bridge.send(TcpEvent::Connected {
                    client_addr: peer,
                    server_addr,
                    transport: ClientTransport::Tls,
                    sink: std_tx,
                    mode: Arc::clone(&mode),
                    mode_tx: std_mode_tx,
                });
                tokio::task::spawn_blocking(move || {
                    while let Ok(cmd) = std_rx.recv() {
                        if tx.send(cmd).is_err() {
                            break;
                        }
                    }
                });
                tokio::task::spawn_blocking(move || {
                    while let Ok(next) = std_mode_rx.recv() {
                        if mode_async_tx.send(next).is_err() {
                            break;
                        }
                    }
                });

                let mut read_buf = [0u8; 65_536];
                let mut frame_buf: Vec<u8> = Vec::new();
                let mut write_buf: Vec<u8> = Vec::new();
                // After delivering a ConnectionBind frame, suspend frame
                // parsing until the engine sends its verdict on mode_tx_rx.
                let mut awaiting_bind_verdict = false;
                loop {
                    tokio::select! {
                        maybe = rx.recv(), if !awaiting_bind_verdict => {
                            let Some(cmd) = maybe else { break };
                            use tokio::io::AsyncWriteExt;
                            match cmd {
                                ClientWriterCmd::Frame(payload) => {
                                    if payload.len() > u16::MAX as usize { break; }
                                    write_buf.clear();
                                    write_buf.extend_from_slice(&payload);
                                    if tls.write_all(&write_buf).await.is_err() || tls.flush().await.is_err() {
                                        break;
                                    }
                                }
                                ClientWriterCmd::Raw(payload) => {
                                    if tls.write_all(&payload).await.is_err() || tls.flush().await.is_err() {
                                        break;
                                    }
                                }
                                ClientWriterCmd::SetRaw => {
                                    mode.store(CLIENT_MODE_RAW, Ordering::Release);
                                }
                                ClientWriterCmd::BindRejected => {
                                    mode.store(CLIENT_MODE_FRAMED, Ordering::Release);
                                }
                                ClientWriterCmd::Close => break,
                            }
                        }
                        maybe = mode_tx_rx.recv(), if awaiting_bind_verdict => {
                            let Some(next) = maybe else { break };
                            mode.store(next, Ordering::Release);
                            awaiting_bind_verdict = false;
                        }
                        read = {
                            use tokio::io::AsyncReadExt;
                            tls.read(&mut read_buf)
                        }, if !awaiting_bind_verdict => {
                            let n = match read {
                                Ok(0) | Err(_) => break,
                                Ok(n) => n,
                            };
                            if mode.load(Ordering::Acquire) == CLIENT_MODE_RAW {
                                let event = TcpEvent::Raw {
                                    client_addr: peer,
                                    server_addr,
                                    transport: ClientTransport::Tls,
                                    payload: read_buf[..n].to_vec(),
                                };
                                let bridge = bridge.clone();
                                let _ = tokio::task::spawn_blocking(move || bridge.send(event)).await;
                                continue;
                            }
                            frame_buf.extend_from_slice(&read_buf[..n]);
                            // Consume complete self-delimiting STUN/TURN messages
                            // (RFC 8489 §6.2.2: no length prefix). Message size is
                            // from the STUN header length field (octets 2..4) or
                            // the ChannelData 4-byte header. Stop immediately after
                            // a ConnectionBind frame and wait for the verdict;
                            // any following bytes stay buffered untouched.
                            let mut consumed = 0;
                            loop {
                                if frame_buf.len() - consumed < 4 { break; }
                                let head = &frame_buf[consumed..consumed + 4];
                                let is_channel_data = is_tcp_channel_data(head);
                                let total = if is_channel_data {
                                    let data_len = u16::from_be_bytes([head[2], head[3]]) as usize;
                                    let padded = (data_len + 3) & !3;
                                    4 + padded
                                } else {
                                    if frame_buf.len() - consumed < 20 { break; }
                                    let msg_len = u16::from_be_bytes([head[2], head[3]]) as usize;
                                    20 + msg_len
                                };
                                if frame_buf.len() - consumed < total { break; }
                                let payload = frame_buf[consumed..consumed + total].to_vec();
                                consumed += total;
                                let is_bind = payload.len() >= 2
                                    && u16::from_be_bytes([payload[0], payload[1]]) == 0x000B;
                                let bridge = bridge.clone();
                                let event = TcpEvent::Frame {
                                    client_addr: peer,
                                    server_addr,
                                    transport: ClientTransport::Tls,
                                    payload,
                                };
                                let _ = tokio::task::spawn_blocking(move || bridge.send(event)).await;
                                if is_bind {
                                    awaiting_bind_verdict = true;
                                    break;
                                }
                            }
                            if consumed > 0 { frame_buf.drain(..consumed); }
                        }
                    }
                }
                let _ = bridge.send(TcpEvent::Closed {
                    client_addr: peer,
                    server_addr,
                    transport: ClientTransport::Tls,
                });
            });
        }
    }))
}
