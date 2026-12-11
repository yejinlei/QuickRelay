//! RFC 6062 §4 peer TCP connector + reader.
//!
//! 每个通过 `Connect` 请求建立的 peer TCP 连接都由 Tokio 异步任务持有。
//! 连接建立后拆成两个并行角色：
//!
//! * 一个纯 Tokio reader 循环负责 peer TCP → engine 的数据流；
//! * 一个 std writer 线程负责 engine → peer TCP 的数据流（因为 engine
//!   侧只有 std mpsc channel，用 spawn_blocking 比全 tokio 改造更轻量）。
//!
//! 任务只做三件事：
//!
//! 1. 连接建立时，通过 [`PeerTcpEvent::Connected`] 把 writer channel 和
//!    CONNECTION-ID 交还给 `TurnEngine`。
//! 2. 运行期从 peer TCP 读数据，通过 [`PeerTcpEvent::Frame`] 送回 engine。
//! 3. 断开时发 [`PeerTcpEvent::Closed`] 让 shard 清理元数据。
//!
//! 这种分离保持 `AllocShard` 单线程，peer TCP socket 永远不进入 mio poll。

use std::io;
use std::net::SocketAddr;
use std::sync::mpsc;

/// 由 peer TCP 任务桥接回 TurnEngine 的事件。
#[derive(Debug)]
pub enum PeerTcpEvent {
    /// connect(peer) 成功。`writer` 是 engine 往该 TCP 写数据的通道。
    Connected {
        relay_addr: SocketAddr,
        peer_addr: SocketAddr,
        conn_id: Vec<u8>,
        writer: mpsc::Sender<Vec<u8>>,
    },
    /// peer TCP 上读到的原始 payload（不含任何 framing，就是 peer 写过来的原始字节）。
    Frame {
        relay_addr: SocketAddr,
        peer_addr: SocketAddr,
        payload: Vec<u8>,
    },
    /// peer TCP 连接已关闭（主动或被动）。
    Closed {
        relay_addr: SocketAddr,
        peer_addr: SocketAddr,
    },
    /// connect(peer) 立即失败（refused / timeout 等）。
    ConnectFailed {
        relay_addr: SocketAddr,
        peer_addr: SocketAddr,
        reason: String,
    },
}

/// 启动一个异步任务去 connect(peer)，成功后进入读循环。
///
/// `events` 是 engine 监听的事件通道；任务完成后（成功或失败）会通过它发事件。
/// `conn_id` / `relay_addr` / `peer_addr` 都是 engine 分配好的元数据。
pub fn spawn_connect(
    events: mpsc::Sender<PeerTcpEvent>,
    relay_addr: SocketAddr,
    peer_addr: SocketAddr,
    conn_id: Vec<u8>,
) -> io::Result<tokio::task::JoinHandle<()>> {
    let handle = tokio::spawn(async move {
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            tokio::net::TcpStream::connect(peer_addr),
        )
        .await;

        let stream = match result {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                let _ = events.send(PeerTcpEvent::ConnectFailed {
                    relay_addr,
                    peer_addr,
                    reason: e.to_string(),
                });
                return;
            }
            Err(_) => {
                let _ = events.send(PeerTcpEvent::ConnectFailed {
                    relay_addr,
                    peer_addr,
                    reason: "timeout".to_string(),
                });
                return;
            }
        };

        let _ = stream.set_nodelay(true);
        let (reader, writer) = stream.into_split();

        // Engine → peer TCP writer（std mpsc + 阻塞线程，最简单安全）。
        let (writer_tx, writer_rx) = mpsc::channel::<Vec<u8>>();
        if events
            .send(PeerTcpEvent::Connected {
                relay_addr,
                peer_addr,
                conn_id,
                writer: writer_tx,
            })
            .is_err()
        {
            return; // engine 已停
        }

        // Writer thread（阻塞接收 std mpsc 并写入 TCP）。
        let peer_addr_for_writer = peer_addr;
        let relay_addr_for_writer = relay_addr;
        let events_for_writer = events.clone();
        std::thread::Builder::new()
            .name(format!("qr-peer-tcp-write-{peer_addr_for_writer}"))
            .spawn(move || {
                use tokio::io::AsyncWriteExt;
                let Ok(rt) = tokio::runtime::Handle::try_current() else {
                    return;
                };
                let mut writer = writer;
                while let Ok(payload) = writer_rx.recv() {
                    if rt.block_on(writer.write_all(&payload)).is_err()
                        || rt.block_on(writer.flush()).is_err()
                    {
                        break;
                    }
                }
                let _ = events_for_writer.send(PeerTcpEvent::Closed {
                    relay_addr: relay_addr_for_writer,
                    peer_addr: peer_addr_for_writer,
                });
            })
            .ok();

        // Reader 循环（async）。
        use tokio::io::AsyncReadExt;
        let mut reader = reader;
        let mut read_buf = [0u8; 65_536];
        loop {
            match reader.read(&mut read_buf).await {
                Ok(0) => break, // peer 关闭
                Ok(n) => {
                    if events
                        .send(PeerTcpEvent::Frame {
                            relay_addr,
                            peer_addr,
                            payload: read_buf[..n].to_vec(),
                        })
                        .is_err()
                    {
                        break; // engine 已停
                    }
                }
                Err(_) => break,
            }
        }
        let _ = events.send(PeerTcpEvent::Closed {
            relay_addr,
            peer_addr,
        });
    });
    Ok(handle)
}
