use std::io::{self, IsTerminal, Read};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use clap::Parser;
use mio::event::Events;
use quickrelay_transport::worker::{Worker, WorkerConfig, WorkerWake, EVENT_CAPACITY};

use quickrelay_binding as binding;
use quickrelay_server::binding_chain;

/// The control latch. The main thread raises it, every worker waits on it.
struct ShutdownLatch {
    cv: Condvar,
}

impl ShutdownLatch {
    fn new() -> (Arc<Self>, Arc<Mutex<bool>>) {
        (Arc::new(Self { cv: Condvar::new() }), Arc::new(Mutex::new(false)))
    }

    /// Wait until `stopped` is raised, or `until` elapses.
    fn wait(&self, stopped: &Arc<Mutex<bool>>, until: Option<Duration>) {
        let mut stopped = stopped.lock().unwrap();
        loop {
            if *stopped {
                return;
            }
            let Some(deadline) = until.map(|u| Instant::now() + u) else {
                stopped = self.cv.wait_while(stopped, |stopped| !*stopped).unwrap();
                continue;
            };
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return;
            }
            let (guard, outcome) =
                self.cv.wait_timeout_while(stopped, remaining, |stopped| !*stopped).unwrap();
            stopped = guard;
            if outcome.timed_out() {
                return;
            }
        }
    }

    /// Raise the latch and release every waiting worker.
    fn stop(&self, stopped: &Arc<Mutex<bool>>) {
        *stopped.lock().unwrap() = true;
        self.cv.notify_all();
    }
}

/// A worker thread, and the wake handle that ends it.
struct RunningWorker {
    handle: JoinHandle<()>,
    wake: WorkerWake,
}

/// Read one line from stdin — or detect that stdin is already closed — and
/// raise the latch. This is the zero-dependency control channel: Stage 4 swaps
/// it for a signal handler, which needs a crate this workspace does not vendor.
fn install_stdin_listener(latch: Arc<ShutdownLatch>, stopped: Arc<Mutex<bool>>) -> JoinHandle<()> {
    thread::spawn(move || {
        let mut line = String::new();
        match io::stdin().lock().read_to_string(&mut line) {
            Ok(_) if line.trim().is_empty() => tracing::info!("stdin closed; stopping"),
            Ok(_) => tracing::info!("control line on stdin: {}", line.trim()),
            Err(e) => tracing::warn!("stdin closed by an error: {e}"),
        }
        latch.stop(&stopped);
    })
}

/// QuickRelay: a high-performance STUN/TURN server for WebRTC.
#[derive(Debug, Parser)]
#[command(
    name = "quickrelay",
    version,
    long_about = "QuickRelay is a high-performance STUN/TURN server for WebRTC.

UDP datagrams are sharded across workers behind one SO_REUSEPORT listening
address. A TCP listener accepts TURN-over-TCP control connections on the same
port, using the 16-bit big-endian length prefix that ICE-TCP already speaks
(RFC 6062 Section 11.15, RFC 4571 Section 2).

Send EOF or any line on stdin to stop; every worker then closes its sockets
and exits. RUST_LOG controls log level."
)]
struct Cli {
    /// Listening addresses. Repeat to bind several addresses at once.
    #[arg(
        long,
        value_name = "ADDRESS",
        action = clap::ArgAction::Append,
        default_value = "0.0.0.0",
        value_parser = parse_address,
    )]
    listening_ip: Vec<IpAddr>,

    /// The port every listening address binds. 0 lets the system choose one.
    #[arg(long, value_name = "PORT", default_value_t = 3478)]
    listening_port: u16,

    /// How many workers to start, one per listening address.
    #[arg(long, value_name = "N", default_value_t = 1)]
    workers: usize,

    /// Per-worker UDP receive buffer in octets. 0 leaves the system default.
    #[arg(long, value_name = "OCTETS", default_value_t = 4 * 1024 * 1024)]
    udp_rbuf_size: usize,

    /// Stop after this many seconds. For smoke tests and load harnesses.
    #[arg(long, value_name = "SECONDS")]
    shutdown_after: Option<u64>,

    /// Optional TOML configuration file (enables full TURN + /admin + /metrics + REST mode).
    #[arg(long, value_name = "PATH")]
    config: Option<String>,

    /// Always watch stdin for a stop request, even when stdin is not a
    /// terminal. Off by default: a scheduler that leaves stdin closed would
    /// otherwise stop the server the moment it starts.
    #[arg(long, default_value_t = false)]
    control_stdin: bool,
}

/// `0.0.0.0` and `[::]` are the two wildcards; anything else must already be
/// an address the resolver accepted.
fn parse_address(value: &str) -> Result<IpAddr, String> {
    value.parse().map_err(|e: std::net::AddrParseError| e.to_string())
}

/// The address list a CHANGE-REQUEST is resolved against: the configured
/// listeners, minus the placeholders the kernel replaces for us.
///
/// A wildcard IP and port `0` are not addresses any reply leaves from, so they
/// cannot satisfy or block a flag — the identities of the sockets they became
/// are added when the worker binds, through `set_udp` and `set_tcp_identity`.
fn listen_identities(listeners: &[SocketAddr]) -> Vec<binding::ServerIdentity> {
    let mut out: Vec<binding::ServerIdentity> = Vec::new();
    for address in listeners {
        if matches!(address.ip(), IpAddr::V4(v4) if v4.is_unspecified())
            || matches!(address.ip(), IpAddr::V6(v6) if v6.is_unspecified())
            || address.port() == 0
        {
            continue;
        }
        let identity = binding_chain::identity_of_socket(*address);
        if !out.contains(&identity) {
            out.push(identity);
        }
    }
    out
}

/// Whether stdin should be read as a stop request. A terminal implies an
/// operator who is watching; anything else needs an explicit opt-in.
fn stdin_control_is_live(control_stdin: bool) -> bool {
    control_stdin || std::io::stdin().is_terminal()
}

/// Start one worker: bind its sockets, give the handler a sender for replies,
/// and hand the worker to its own thread.
fn start_worker(
    index: usize,
    count: usize,
    listening: SocketAddr,
    listeners: &[SocketAddr],
    rcvbuf: usize,
) -> std::io::Result<Option<RunningWorker>> {
    let config = WorkerConfig {
        index,
        count,
        udp_addr: Some(listening),
        udp_rcvbuf: rcvbuf,
        tcp_addr: Some(listening),
        ..WorkerConfig::default()
    };
    let mut handler = binding_chain::BindingHandler::new();
    // The configured listen list, minus the placeholders the kernel
    // substitutes: a CHANGE-REQUEST is resolved against every address the
    // process binds, so a flag the one socket cannot honor is still answerable
    // when another listener can. The sockets the placeholders became join the
    // list when they are bound.
    let addresses = listen_identities(listeners);
    handler.set_addresses(addresses);
    let (mut worker, wake) = Worker::new(config, handler)?;

    // Bind the datagram socket, then give the handler a sender bound to the
    // address the socket actually landed on. With port 0 that is the only way
    // the reply leaves the same port the request came in on, which is what
    // MAPPED-ADDRESS has to claim.
    let udp_addr = if worker.new_udp(listening, rcvbuf).is_ok() {
        worker.udp_local_addr()
    } else {
        tracing::warn!("worker {index}: datagram socket did not bind {listening}");
        None
    };
    if let Some(udp) = udp_addr {
        match worker.clone_udp() {
            Ok(Some(sender)) => worker.handler_mut().set_udp(sender),
            Ok(None) => tracing::warn!(
                "worker {index}: no reply sender on {udp}; datagrams will be dropped"
            ),
            Err(e) => tracing::warn!(
                "worker {index}: no reply sender on {udp}: {e}; datagrams will be dropped"
            ),
        }
    }
    let tcp_addr = if worker.new_tcp(listening).is_ok() {
        let tcp = worker.listener_local_addr();
        if let Some(tcp) = tcp {
            // A control-connection reply leaves from the listener, not from
            // the datagram socket, so the identity must match that address.
            worker.handler_mut()
                .set_tcp_identity(binding_chain::identity_of_socket(tcp));
        }
        tcp
    } else {
        tracing::warn!("worker {index}: control listener did not bind {listening}; UDP only");
        None
    };

    if udp_addr.is_none() && tcp_addr.is_none() {
        // Both paths failed: the worker has nothing to serve.
        return Ok(None);
    }

    let handle = thread::Builder::new()
        .name(format!("quickrelay-worker-{index}"))
        .spawn(move || {
            let events = &mut Events::with_capacity(EVENT_CAPACITY);
            let stats = worker.run(events);
            tracing::info!(
                udp = %udp_addr.map(|a| a.to_string()).unwrap_or_default(),
                tcp = %tcp_addr.map(|a| a.to_string()).unwrap_or_default(),
                udp_packets = stats.udp_packets,
                accepts = stats.accepts,
                dropped = stats.dropped,
                tcp_packets = stats.tcp_packets,
                "worker {index} stopped"
            );
        })?;

    Ok(Some(RunningWorker { handle, wake }))
}

fn main() -> Result<(), String> {
    let cli = Cli::parse();
    let listeners = cli
        .listening_ip
        .iter()
        .map(|ip| SocketAddr::new(*ip, cli.listening_port))
        .collect::<Vec<_>>();

    if listeners.is_empty() || cli.workers == 0 {
        return Err(
            "at least one listening address and one worker are required".to_owned(),
        );
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_target(false)
        .init();

    // Unified production mode when `--config <PATH>` is provided:
    // loads QuickRelayConfig, starts TurnEngine + tokio/axum control plane (/admin, /metrics, /readyz, /api/v1/*),
    // and handles OS Ctrl+C with graceful drain.
    if let Some(config_path) = &cli.config {
        return run_configured_mode(config_path, cli.shutdown_after);
    }

    let mut running = Vec::new();
    for index in 0..cli.workers {
        let listening = listeners[index % listeners.len()];
        match start_worker(index, cli.workers, listening, &listeners, cli.udp_rbuf_size)
            .map_err(|e| format!("failed to start worker {index}: {e}"))?
        {
            Some(worker) => running.push(worker),
            None => tracing::warn!("worker {index} at {listening} bound nothing; skipped"),
        }
    }

    if running.is_empty() {
        return Err("no worker could bind a listening address".to_owned());
    }

    let (latch, stopped) = ShutdownLatch::new();
    let mut stdin: Option<JoinHandle<()>> = None;
    let listening = listeners
        .iter()
        .map(|a| a.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    if stdin_control_is_live(cli.control_stdin) {
        stdin = Some(install_stdin_listener(
            Arc::clone(&latch),
            Arc::clone(&stopped),
        ));
        tracing::info!(
            workers = running.len(),
            %listening,
            "quickrelay is up; send EOF or any line on stdin to stop"
        );
    } else {
        // Stdin is not a control channel here: it is not a terminal and
        // --control-stdin was not given. A scheduler leaves stdin closed,
        // which would otherwise end the process the instant it starts.
        tracing::info!(
            workers = running.len(),
            %listening,
            "quickrelay is up; stdin is not a control channel (not a terminal; \
             pass --control-stdin to enable it)"
        );
    }

    latch.wait(&stopped, cli.shutdown_after.map(Duration::from_secs));
    for worker in &running {
        worker.wake.wake();
    }

    // Join the workers so the process cannot exit while a worker still owns
    // sockets. Each worker logs its own stats; joining only reaps the thread.
    for worker in running {
        let _ = worker.handle.join();
    }
    if let Some(stdin) = stdin {
        let _ = stdin.join();
    }
    tracing::info!("quickrelay stopped");
    Ok(())
}

/// Bind one TURN worker. The primary worker always gets a TCP bridge; when
/// multiple workers share the UDP port on Unix, every socket sets
/// SO_REUSEPORT.
fn bind_turn_worker(
    listen_addr: SocketAddr,
    shard_cfg: quickrelay_core::ShardConfig,
    auth: Arc<dyn quickrelay_auth::CredentialProvider>,
    primary: bool,
    multi: bool,
) -> io::Result<(
    quickrelay_server::turn_engine::TurnEngine,
    quickrelay_server::turn_engine::TurnControl,
    quickrelay_server::turn_engine::TcpBridge,
)> {
    use quickrelay_server::turn_engine::TurnEngine;

    #[cfg(unix)]
    if multi {
        let _ = primary;
        return TurnEngine::bind_reuse_port(listen_addr, shard_cfg, auth);
    }

    #[cfg(not(unix))]
    let _ = (primary, multi);

    TurnEngine::bind_with_peer_tcp(listen_addr, shard_cfg, auth)
}

/// Applies drain/stop/max-bps to every worker and aggregates counters.
#[derive(Clone)]
struct AggregateTurnControl(Vec<quickrelay_server::turn_engine::TurnControl>);

impl AggregateTurnControl {
    fn set_draining(&self, draining: bool) {
        for c in &self.0 {
            c.set_draining(draining);
        }
    }

    fn stop(&self) {
        for c in &self.0 {
            c.stop();
        }
    }

    fn set_max_bps(&self, bps: u64) {
        for c in &self.0 {
            c.set_max_bps(bps);
        }
    }

    fn counters(&self) -> Vec<Arc<quickrelay_server::turn_engine::TurnCounters>> {
        self.0.iter().map(|c| Arc::clone(c.counters())).collect()
    }
}

/// Split an inclusive relay port range into `workers` disjoint shards.
/// Returns fewer ranges if there are fewer ports than workers.
fn split_relay_range(min: u16, max: u16, workers: usize) -> Vec<(u16, u16)> {
    if min > max || workers == 0 {
        return Vec::new();
    }
    let total = (max - min) as usize + 1;
    let count = workers.min(total).max(1);
    let base = total / count;
    let extra = total % count;
    let mut out = Vec::with_capacity(count);
    let mut start = min as usize;
    for i in 0..count {
        let size = base + usize::from(i < extra);
        let end = start + size - 1;
        out.push((start as u16, end as u16));
        start = end + 1;
    }
    out
}

/// Unified production startup mode driven by `--config <PATH>`.
fn run_configured_mode(config_path: &str, shutdown_after: Option<u64>) -> Result<(), String> {
    use quickrelay_auth::{AuthConfig, StaticCredentialStore};
    use quickrelay_config::{QuickRelayConfig, RuntimeConfigStore};
    use quickrelay_core::ShardConfig;
    use quickrelay_metrics::{build_router, ControlPlaneState, MetricsRegistry};

    let raw = std::fs::read_to_string(config_path)
        .map_err(|e| format!("failed to read config '{config_path}': {e}"))?;
    let cfg = QuickRelayConfig::from_toml_str(&raw)?;

    let auth = Arc::new(StaticCredentialStore::new(AuthConfig {
        realm: cfg.auth.realm.clone(),
        instance_id: cfg.server.instance_id.clone(),
        auth_namespace: cfg.auth.auth_namespace.clone(),
        nonce_ttl_secs: cfg.auth.nonce_ttl_secs,
        ephemeral_secret: cfg.auth.static_auth_secret.as_ref().map(|s| s.as_bytes().to_vec()),
        ..AuthConfig::default()
    }));
    for entry in &cfg.auth.users {
        if let Some((u, p)) = entry.split_once(':') {
            auth.add_static_user(u, p);
        }
    }

    let listen_ip = cfg.server.listening_ip[0];
    let listen_addr = SocketAddr::new(listen_ip, cfg.server.listening_port);

    // Resolve worker count. SO_REUSEPORT multi-worker is only safe where the
    // kernel consistently hashes a UDP 4-tuple (Unix). On other platforms we
    // deliberately run one engine rather than split state incorrectly.
    let configured_workers = if cfg.server.num_workers == 0 {
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
    } else {
        cfg.server.num_workers
    };
    #[cfg(unix)]
    let worker_count = configured_workers.max(1);
    #[cfg(not(unix))]
    let worker_count = {
        // Deliberate platform constraint, not a bug: SO_REUSEPORT on non-Unix
        // systems does not reliably hash a UDP 4-tuple to one socket, so
        // splitting state across workers would let one 5-tuple land on two
        // shards and corrupt an allocation. One engine is the safe choice.
        if cfg.server.num_workers > 1 {
            tracing::info!(
                requested = configured_workers,
                "multiple TURN workers require SO_REUSEPORT 4-tuple hashing, which is unreliable on this platform; using 1 worker"
            );
        }
        1usize
    };

    let ranges = split_relay_range(cfg.turn.min_port, cfg.turn.max_port, worker_count);
    if ranges.len() < worker_count {
        tracing::warn!(
            workers = worker_count,
            effective = ranges.len(),
            "relay port range has fewer ports than workers; reducing worker count"
        );
    }
    let worker_count = ranges.len().max(1);
    let max_alloc_per_worker = (cfg.turn.max_allocations / worker_count).max(1);
    // Per-user quota is enforced inside each shard. Divide it too so that N
    // workers do not multiply the configured cluster-wide-per-user limit by N.
    let max_user_per_worker =
        (cfg.turn.max_allocations_per_user / worker_count).max(1);

    let make_shard_cfg = |(pmin, pmax): (u16, u16)| ShardConfig {
        relay_ip: cfg.turn.relay_ip,
        relay_advertise_ip: cfg.turn.relay_advertise_ip,
        relay_port_min: pmin,
        relay_port_max: pmax,
        max_allocations: max_alloc_per_worker,
        max_allocations_per_user: max_user_per_worker,
        max_bps_per_alloc: cfg.turn.max_bps,
        // Per-user total cap is applied as-is (no split across workers —
        // the cap is meant to bound one human identity regardless of how many
        // workers their allocations land on).
        max_bps_per_user_total: cfg.turn.max_bps_per_user_total,
        alternate_server: cfg.turn.alternate_server,
        ..ShardConfig::default()
    };

    // Start every worker with its own disjoint relay sub-range. The first
    // worker also owns the TCP/TLS bridge; additional workers are UDP-only.
    let mut controls: Vec<quickrelay_server::turn_engine::TurnControl> = Vec::new();
    let mut worker_handles: Vec<JoinHandle<()>> = Vec::new();
    let mut tcp_bridge: Option<quickrelay_server::turn_engine::TcpBridge> = None;
    let mut bound_addr = listen_addr;

    for (index, range) in ranges.iter().copied().enumerate() {
        let (mut engine, control, bridge) = bind_turn_worker(
            listen_addr,
            make_shard_cfg(range),
            auth.clone(),
            index == 0,
            worker_count > 1,
        )
        .map_err(|e| format!("turn worker {index} failed: {e}"))?;
        if index == 0 {
            bound_addr = engine.local_addr();
            tcp_bridge = Some(bridge);
        }
        controls.push(control);
        worker_handles.push(
            thread::Builder::new()
                .name(format!("quickrelay-turn-{index}"))
                .spawn(move || {
                    if let Err(e) = engine.run() {
                        tracing::error!("turn worker {index} exited with error: {e}");
                    }
                })
                .map_err(|e| e.to_string())?,
        );
    }

    let tcp_bridge = tcp_bridge.expect("at least one TURN worker");
    let control = AggregateTurnControl(controls);

    let metrics_reg = MetricsRegistry::new(cfg.server.instance_id.clone(), cfg.turn.max_allocations as u64);
    let runtime_store = Arc::new(RuntimeConfigStore::from_config(&cfg));
    let runtime_for_stats = Arc::clone(&runtime_store);

    // Normalize the REST control plane: when `[rest] ephemeral_secret` is
    // unset but `[auth] static_auth_secret` is configured, reuse it so
    // `POST /api/v1/credentials` can mint TURN credentials with the same
    // secret the data plane verifies. Same for `realm`.
    let mut rest_cfg = cfg.rest.clone();
    if rest_cfg.ephemeral_secret.is_none() {
        rest_cfg.ephemeral_secret = cfg.auth.static_auth_secret.clone();
    }
    if rest_cfg.realm.is_none() {
        rest_cfg.realm = Some(cfg.auth.realm.clone());
    }

    let cp_state = ControlPlaneState::new(
        cfg.server.instance_id.clone(),
        Arc::clone(&metrics_reg),
        runtime_store,
        rest_cfg,
    );
    // Propagate REST/admin drain requests into the TURN data plane so new
    // Allocate requests are rejected/redirected, not just /readyz flipped.
    let drain_control = control.clone();
    cp_state.set_drain_hook(move |draining| drain_control.set_draining(draining));

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|e| format!("failed to build control-plane runtime: {e}"))?;

    rt.block_on(async {
        let app = build_router(cp_state);
        let cp_addr = if cfg.rest.enabled {
            cfg.rest.bind_addr
        } else {
            cfg.metrics.bind_addr
        };
        let listener = tokio::net::TcpListener::bind(cp_addr)
            .await
            .map_err(|e| format!("failed to bind control plane on {cp_addr}: {e}"))?;

        tracing::info!(
            instance_id = %cfg.server.instance_id,
            turn_udp = %bound_addr,
            control_http = %cp_addr,
            admin_ui = %format!("http://{cp_addr}/admin"),
            "quickrelay unified mode is up"
        );

        let serve = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        // Bridge lock-free data-plane counters into the Prometheus registry.
        // Without this /metrics reports zero for every TURN counter even
        // while media is flowing.
        let stats_control = control.clone();
        let stats_reg = Arc::clone(&metrics_reg);
        let stats_runtime = Arc::clone(&runtime_for_stats);
        let stats_task = tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(1));
            loop {
                tick.tick().await;
                let counters = stats_control.counters();
                macro_rules! sync_counter {
                    ($field:ident) => {{
                        let total: u64 = counters
                            .iter()
                            .map(|c| c.$field.load(Ordering::Relaxed))
                            .sum();
                        stats_reg.$field.store(total, Ordering::Relaxed)
                    }};
                }
                sync_counter!(active_allocations);
                sync_counter!(allocate_requests);
                sync_counter!(allocate_errors);
                sync_counter!(permission_create_requests);
                sync_counter!(channel_bind_requests);
                sync_counter!(connect_requests);
                sync_counter!(connection_bind_requests);
                sync_counter!(relayed_packets_c2p);
                sync_counter!(relayed_packets_p2c);
                sync_counter!(relayed_bytes_c2p);
                sync_counter!(relayed_bytes_p2c);
                sync_counter!(dropped_packets);
                // Population gauges are recomputed by iterating each shard,
                // aggregated below after the per-worker pass.

                // Apply runtime REST changes that the data plane can consume
                // without rebuilding sockets.
                let snapshot = stats_runtime.snapshot();
                stats_control.set_max_bps(snapshot.max_bps);

                // Project Atomic* snapshot into the prometheus Registry so
                // /metrics doesn't lag the data plane counters.
                stats_reg.flush();

                // Aggregate per-user relayed bytes across workers and publish.
                let mut per_user: std::collections::HashMap<String, u64> =
                    std::collections::HashMap::new();
                for c in counters.iter() {
                    let guard = c.relayed_bytes_by_user.lock().unwrap();
                    for (user, &bytes) in guard.iter() {
                        *per_user.entry(user.clone()).or_insert(0) += bytes;
                    }
                }
                stats_reg.flush_per_user(&per_user);
            }
        });

        // TCP listener for TURN over TCP / ICE-TCP (RFC 6062 / RFC 4571).
        // Runs on dedicated blocking threads; frames are bridged into the
        // single TurnEngine data-plane thread.
        let tcp_listener_handle = if cfg.turn.allow_tcp_relay {
            let tcp_addr = SocketAddr::new(listen_ip, cfg.server.listening_port);
            match quickrelay_server::tcp_frontend::spawn_tcp_listener(
                tcp_addr,
                tcp_bridge.clone(),
                bound_addr,
            ) {
                Ok(actual_addr) => {
                    tracing::info!(turn_tcp = %actual_addr, "TURN TCP listener ready");
                    true
                }
                Err(e) => {
                    tracing::warn!(%tcp_addr, "TCP listener skipped: {e}");
                    false
                }
            }
        } else {
            false
        };
        let _ = tcp_listener_handle;

        // TLS listener: load PEM material and terminate Rustls in the
        // control-plane Tokio runtime; decrypted frames use the same engine
        // bridge as plaintext TCP. ALPN follows RFC 7443 (`stun.turn`).
        let tls_task = if cfg.turn.allow_tcp_relay && cfg.tls.enabled {
            let cert_path = cfg.tls.cert_path.as_deref().unwrap_or_default();
            let key_path = cfg.tls.key_path.as_deref().unwrap_or_default();
            match quickrelay_server::tcp_frontend::load_tls_material(cert_path, key_path) {
                Ok((certs, key)) => {
                    let min_version = quickrelay_server::tls::TlsMinVersion::parse(
                        &cfg.tls.tls_min_version,
                    )
                    .map_err(|e| e.to_string())?;
                    match quickrelay_server::tls::build_tls_server_config(certs, key, min_version) {
                        Ok(server_config) => {
                            let acceptor = tokio_rustls::TlsAcceptor::from(server_config);
                            let tls_addr =
                                SocketAddr::new(listen_ip, cfg.tls.tls_listening_port);
                            match quickrelay_server::tcp_frontend::spawn_tls_listener(
                                tls_addr,
                                acceptor,
                                tcp_bridge.clone(),
                                bound_addr,
                            ) {
                                Ok(handle) => {
                                    tracing::info!(turn_tls = %tls_addr, "TURN TLS listener ready");
                                    Some(handle)
                                }
                                Err(e) => {
                                    tracing::warn!(%tls_addr, "TLS listener skipped: {e}");
                                    None
                                }
                            }
                        }
                        Err(e) => {
                            tracing::warn!("TLS config rejected: {e}");
                            None
                        }
                    }
                }
                Err(e) => {
                    tracing::warn!("failed to load TLS cert/key: {e}");
                    None
                }
            }
        } else {
            None
        };

        // Graceful shutdown: wait for Ctrl+C (SIGINT) or SIGTERM. A drain
        // window follows so in-flight media is flushed before the workers stop.
        async fn wait_for_shutdown(shutdown_after: Option<u64>) {
            #[cfg(unix)]
            {
                let mut sigterm =
                    match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                    {
                        Ok(s) => s,
                        Err(_) => {
                            // Signal stream unavailable: fall back to Ctrl+C only.
                            return wait_ctrl_c(shutdown_after).await;
                        }
                    };
                if let Some(secs) = shutdown_after {
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_secs(secs)) => {}
                        _ = tokio::signal::ctrl_c() => {}
                        _ = sigterm.recv() => {}
                    }
                } else {
                    tokio::select! {
                        _ = tokio::signal::ctrl_c() => {}
                        _ = sigterm.recv() => {}
                    }
                }
            }
            #[cfg(not(unix))]
            {
                wait_ctrl_c(shutdown_after).await;
            }
        }
        async fn wait_ctrl_c(shutdown_after: Option<u64>) {
            if let Some(secs) = shutdown_after {
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(secs)) => {}
                    _ = tokio::signal::ctrl_c() => {}
                }
            } else {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
        wait_for_shutdown(shutdown_after).await;

        // Graceful drain: flip /readyz to 503 and redirect new Allocate via 300 Try Alternate.
        tracing::info!("entering graceful drain before shutdown");
        metrics_reg.draining.store(true, std::sync::atomic::Ordering::Relaxed);
        control.set_draining(true);
        // Give in-flight media a window to flush before the workers stop. A
        // drain has no grace period today, so relayed packets can be cut off
        // mid-call on a restart; a short window lets ChannelData drain.
        tokio::time::sleep(Duration::from_millis(5000)).await;

        control.stop();
        serve.abort();
        stats_task.abort();
        if let Some(t) = tls_task {
            t.abort();
        }
        Ok::<(), String>(())
    })?;

    for handle in worker_handles {
        let _ = handle.join();
    }
    tracing::info!("quickrelay unified mode stopped cleanly");
    Ok(())
}

#[cfg(test)]
mod worker_split_tests {
    use super::split_relay_range;

    #[test]
    fn divides_range_without_overlap_or_gaps() {
        let ranges = split_relay_range(49152, 49161, 3);
        assert_eq!(ranges, vec![(49152, 49155), (49156, 49158), (49159, 49161)]);
        for pair in ranges.windows(2) {
            assert_eq!(pair[0].1 + 1, pair[1].0);
        }
    }

    #[test]
    fn never_creates_more_workers_than_ports() {
        assert_eq!(split_relay_range(50000, 50001, 8), vec![(50000, 50000), (50001, 50001)]);
        assert!(split_relay_range(50001, 50000, 4).is_empty());
    }
}
