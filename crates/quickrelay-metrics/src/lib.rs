//! # quickrelay-metrics
//!
//! Control-plane HTTP server (`axum` on `tokio`):
//! - `GET /metrics` (Prometheus text exposition with `instance` label, backed by
//!   the `prometheus` crate so TYPE/HELP are emitted automatically and histograms
//!   include `_sum` / `_count` / `_bucket`)
//! - `GET /healthz` (process liveness)
//! - `GET /readyz` (worker liveness + capacity + graceful drain check)
//! - `GET /api/v1/config`, `PATCH /api/v1/config/:key`, `DELETE /api/v1/config/:key`
//!   protected by dual authentication (Bearer token + HMAC-SHA256 request signing).

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse};
use axum::routing::{get, patch, post};
use axum::Router;

use prometheus::{
    CounterVec, Encoder, GaugeVec, HistogramOpts, HistogramVec, Opts, Registry, TextEncoder,
};

use quickrelay_auth::{constant_time_eq, hmac_sha256};
use quickrelay_config::{RestConfig, RuntimeConfigError, RuntimeConfigStore};

const INSTANCE_LABEL: &str = "instance";

// --------------------------------------------------------------------------
// MetricsRegistry
// --------------------------------------------------------------------------

/// Shared lock-free metrics snapshot.
///
/// Two-layer design:
/// 1. **Atomic* inputs** — written by TurnEngine (single-threaded mio, no lock
///    needed) and by the main.rs tick that aggregates per-worker counters.
/// 2. **prometheus Registry** — populated every ~1 second by [`MetricsRegistry::flush`],
///    called from the background tick task that runs alongside axum.
///
/// Gauges are set directly from current values. Counters are delta-flushed:
/// we remember the previous snapshot (`prev_counters`) and call `inc_by(delta)`.
/// Histograms have no tick input — the data plane calls [`MetricsRegistry::observe_relay_payload`]
/// at packet-transit time.
/// Drain-state change callback invoked when the server enters/exits graceful
/// drain mode. Kept behind a `Mutex` so it can be swapped at runtime.
type DrainHook = Box<dyn Fn(bool) + Send + Sync>;

pub struct MetricsRegistry {
    // --- gauge inputs (can go up or down) ---
    pub active_allocations: AtomicU64,
    pub max_allocations: AtomicU64,
    pub workers_healthy: AtomicBool,
    pub draining: AtomicBool,
    pub active_permissions: AtomicU64,
    pub active_channels: AtomicU64,
    pub active_tcp_pending: AtomicU64,

    // --- counter inputs (monotonically increasing) ---
    pub allocate_requests: AtomicU64,
    pub allocate_errors: AtomicU64,
    pub relayed_packets_c2p: AtomicU64,
    pub relayed_packets_p2c: AtomicU64,
    pub relayed_bytes_c2p: AtomicU64,
    pub relayed_bytes_p2c: AtomicU64,
    pub dropped_packets: AtomicU64,
    pub config_changes_total: AtomicU64,
    pub permission_create_requests: AtomicU64,
    pub channel_bind_requests: AtomicU64,
    pub connect_requests: AtomicU64,
    pub connection_bind_requests: AtomicU64,

    // --- prometheus side (fixed at construction) ---
    instance: String,
    registry: Registry,

    gauge_active_allocations: GaugeVec,
    gauge_active_permissions: GaugeVec,
    gauge_active_channels: GaugeVec,
    gauge_active_tcp_pending: GaugeVec,
    gauge_max_allocations: GaugeVec,
    gauge_workers_healthy: GaugeVec,
    gauge_draining: GaugeVec,

    counter_allocate_requests: CounterVec,
    counter_allocate_errors: CounterVec,
    counter_relayed_packets_c2p: CounterVec,
    counter_relayed_packets_p2c: CounterVec,
    counter_relayed_bytes_c2p: CounterVec,
    counter_relayed_bytes_p2c: CounterVec,
    counter_dropped_packets: CounterVec,
    counter_config_changes_total: CounterVec,
    counter_permission_create_requests: CounterVec,
    counter_channel_bind_requests: CounterVec,
    counter_connect_requests: CounterVec,
    counter_connection_bind_requests: CounterVec,
    /// Per-user cumulative relayed bytes. Labels: `instance`, `user`.
    counter_relayed_bytes_per_user: CounterVec,

    histogram_relay_payload_size: HistogramVec,

    // --- delta-flush bookkeeping ---
    // Order mirrors the `C_FIELDS` array below for a single loop.
    prev_counters: Mutex<Vec<u64>>,
    /// Previous absolute per-user totals, to compute restart-safe deltas in
    /// `flush_per_user`.
    prev_user_bytes: Mutex<std::collections::HashMap<String, u64>>,
}

// Counters that use delta-flush. Keeping this in one array means flush()
// stays O(N) not O(N²).
const C_FIELDS: &[&str] = &[
    "allocate_requests",
    "allocate_errors",
    "permission_create_requests",
    "channel_bind_requests",
    "connect_requests",
    "connection_bind_requests",
    "relayed_packets_c2p",
    "relayed_packets_p2c",
    "relayed_bytes_c2p",
    "relayed_bytes_p2c",
    "dropped_packets",
    "config_changes_total",
];

impl std::fmt::Debug for MetricsRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MetricsRegistry").finish_non_exhaustive()
    }
}

impl MetricsRegistry {
    pub fn new(instance_id: impl Into<String>, max_allocations: u64) -> Arc<Self> {
        let instance = instance_id.into();
        let registry = Registry::new();
        // GaugeVec::new(Opts, &[&str]) takes label names as the 2nd argument —
        // we don't need .variable_label() on Opts too (that's a separate API
        // that accepts Into<Vec<String>> and duplicates this work).
        let label_names: [&str; 1] = [INSTANCE_LABEL];

        macro_rules! g {
            ($name:literal, $help:expr) => {{
                let g = GaugeVec::new(Opts::new($name, $help), &label_names).expect("gauge");
                registry.register(Box::new(g.clone())).unwrap();
                g
            }};
        }
        macro_rules! c {
            ($name:literal, $help:expr) => {{
                let c = CounterVec::new(Opts::new($name, $help), &label_names).expect("counter");
                registry.register(Box::new(c.clone())).unwrap();
                c
            }};
        }

        let gauge_active_allocations = g!(
            "quickrelay_active_allocations",
            "Current number of live TURN allocations across all workers."
        );
        let gauge_active_permissions = g!(
            "quickrelay_active_permissions",
            "Total active CreatePermission entries across all allocations."
        );
        let gauge_active_channels = g!(
            "quickrelay_active_channels",
            "Total bound channel numbers (RFC 8656 §12) across all allocations."
        );
        let gauge_active_tcp_pending = g!(
            "quickrelay_active_tcp_pending",
            "RFC 6062 peer TCP connections that have not yet sent ConnectionBind."
        );
        let gauge_max_allocations = g!(
            "quickrelay_max_allocations",
            "Configured hard cap on simultaneous allocations per instance."
        );
        let gauge_workers_healthy = g!(
            "quickrelay_workers_healthy",
            "1 when all data-plane workers are alive, 0 otherwise."
        );
        let gauge_draining = g!(
            "quickrelay_draining",
            "1 when the instance is in graceful-drain mode (rejecting new Allocate)."
        );

        let counter_allocate_requests =
            c!("quickrelay_allocate_requests_total", "All incoming Allocate requests.");
        let counter_allocate_errors =
            c!("quickrelay_allocate_errors_total", "Allocate requests rejected by policy or capacity.");
        let counter_relayed_packets_c2p = c!(
            "quickrelay_relayed_packets_c2p_total",
            "Client→peer relayed packet count (UDP + RFC 6062 raw TCP)."
        );
        let counter_relayed_packets_p2c = c!(
            "quickrelay_relayed_packets_p2c_total",
            "Peer→client relayed packet count (UDP + RFC 6062 raw TCP)."
        );
        let counter_relayed_bytes_c2p =
            c!("quickrelay_relayed_bytes_c2p_total", "Client→peer relayed payload bytes.");
        let counter_relayed_bytes_p2c =
            c!("quickrelay_relayed_bytes_p2c_total", "Peer→client relayed payload bytes.");
        let counter_dropped_packets =
            c!("quickrelay_dropped_packets_total", "Packets dropped (rate limit, port pool, full socket).");
        let counter_config_changes_total = c!(
            "quickrelay_config_changes_total",
            "Runtime config PATCH/ACL/drain changes applied via REST."
        );
        let counter_permission_create_requests = c!(
            "quickrelay_permission_create_requests_total",
            "Successful CreatePermission requests."
        );
        let counter_channel_bind_requests =
            c!("quickrelay_channel_bind_requests_total", "Successful ChannelBind requests.");
        let counter_connect_requests =
            c!("quickrelay_connect_requests_total", "Successful RFC 6062 Connect requests.");
        let counter_connection_bind_requests = c!(
            "quickrelay_connection_bind_requests_total",
            "Successful RFC 6062 ConnectionBind requests."
        );
        let counter_relayed_bytes_per_user = CounterVec::new(
            Opts::new(
                "quickrelay_relayed_bytes_per_user_total",
                "Cumulative relayed payload bytes attributed to each authenticated user.",
            ),
            &[INSTANCE_LABEL, "user"],
        )
        .expect("counter");
        registry
            .register(Box::new(counter_relayed_bytes_per_user.clone()))
            .unwrap();

        let histogram_relay_payload_size = HistogramVec::new(
            HistogramOpts::new(
                "quickrelay_relay_payload_size_bytes",
                "Per-packet/payload size distribution on the relay path.",
            )
            .buckets(vec![
                64.0, 128.0, 256.0, 512.0, 1024.0, 2048.0, 4096.0, 8192.0, 16384.0, 32768.0, 65536.0,
            ]),
            &label_names,
        )
        .expect("histogram");
        registry.register(Box::new(histogram_relay_payload_size.clone())).unwrap();

        let prev = vec![0u64; C_FIELDS.len()];

        Arc::new(Self {
            active_allocations: AtomicU64::default(),
            max_allocations: AtomicU64::new(max_allocations),
            workers_healthy: AtomicBool::new(true),
            draining: AtomicBool::default(),
            active_permissions: AtomicU64::default(),
            active_channels: AtomicU64::default(),
            active_tcp_pending: AtomicU64::default(),
            allocate_requests: AtomicU64::default(),
            allocate_errors: AtomicU64::default(),
            relayed_packets_c2p: AtomicU64::default(),
            relayed_packets_p2c: AtomicU64::default(),
            relayed_bytes_c2p: AtomicU64::default(),
            relayed_bytes_p2c: AtomicU64::default(),
            dropped_packets: AtomicU64::default(),
            config_changes_total: AtomicU64::default(),
            permission_create_requests: AtomicU64::default(),
            channel_bind_requests: AtomicU64::default(),
            connect_requests: AtomicU64::default(),
            connection_bind_requests: AtomicU64::default(),
            instance,
            registry,
            gauge_active_allocations,
            gauge_active_permissions,
            gauge_active_channels,
            gauge_active_tcp_pending,
            gauge_max_allocations,
            gauge_workers_healthy,
            gauge_draining,
            counter_allocate_requests,
            counter_allocate_errors,
            counter_relayed_packets_c2p,
            counter_relayed_packets_p2c,
            counter_relayed_bytes_c2p,
            counter_relayed_bytes_p2c,
            counter_dropped_packets,
            counter_config_changes_total,
            counter_permission_create_requests,
            counter_channel_bind_requests,
            counter_connect_requests,
            counter_connection_bind_requests,
            counter_relayed_bytes_per_user,
            histogram_relay_payload_size,
            prev_counters: Mutex::new(prev),
            prev_user_bytes: Mutex::new(std::collections::HashMap::new()),
        })
    }

    // ---- flush helpers ----

    /// Label *values* slice (not `(key, value)` pairs) — prometheus's
    /// `get_metric_with_label_values` takes values only, ordered by the
    /// label names declared at metric construction time.
    fn label_values(&self) -> [&str; 1] {
        [self.instance.as_str()]
    }

    /// Set every gauge from its Atomic source.
    fn flush_gauges(&self) {
        let l = self.label_values();
        macro_rules! gset {
            ($g:expr, $v:expr) => {{
                if let Ok(g) = $g.get_metric_with_label_values(&l) {
                    g.set($v);
                }
            }};
        }
        gset!(self.gauge_active_allocations, self.active_allocations.load(Ordering::Relaxed) as f64);
        gset!(self.gauge_active_permissions, self.active_permissions.load(Ordering::Relaxed) as f64);
        gset!(self.gauge_active_channels, self.active_channels.load(Ordering::Relaxed) as f64);
        gset!(self.gauge_active_tcp_pending, self.active_tcp_pending.load(Ordering::Relaxed) as f64);
        gset!(self.gauge_max_allocations, self.max_allocations.load(Ordering::Relaxed) as f64);
        gset!(
            self.gauge_workers_healthy,
            if self.workers_healthy.load(Ordering::Relaxed) {
                1.0
            } else {
                0.0
            }
        );
        gset!(
            self.gauge_draining,
            if self.draining.load(Ordering::Relaxed) {
                1.0
            } else {
                0.0
            }
        );
    }

    /// Delta-flush all counters. We remember the last flushed total so that
    /// restart-safe (non-atomic) resets don't produce bogus negative deltas —
    /// `saturating_sub` handles the rare case where a worker's AtomicU64
    /// gets reset by a restart.
    fn flush_counters(&self) {
        let l = self.label_values();
        macro_rules! read {
            ($src:ident) => {
                self.$src.load(Ordering::Relaxed)
            };
        }
        // Counter source order must match C_FIELDS (both are 12 items).
        let totals: [u64; 12] = [
            read!(allocate_requests),
            read!(allocate_errors),
            read!(permission_create_requests),
            read!(channel_bind_requests),
            read!(connect_requests),
            read!(connection_bind_requests),
            read!(relayed_packets_c2p),
            read!(relayed_packets_p2c),
            read!(relayed_bytes_c2p),
            read!(relayed_bytes_p2c),
            read!(dropped_packets),
            read!(config_changes_total),
        ];
        macro_rules! c_vecs {
            () => {{
                [
                    &self.counter_allocate_requests,
                    &self.counter_allocate_errors,
                    &self.counter_permission_create_requests,
                    &self.counter_channel_bind_requests,
                    &self.counter_connect_requests,
                    &self.counter_connection_bind_requests,
                    &self.counter_relayed_packets_c2p,
                    &self.counter_relayed_packets_p2c,
                    &self.counter_relayed_bytes_c2p,
                    &self.counter_relayed_bytes_p2c,
                    &self.counter_dropped_packets,
                    &self.counter_config_changes_total,
                ]
            }};
        }

        let mut prev = self.prev_counters.lock().unwrap();
        let vecs = c_vecs!();
        for i in 0..totals.len() {
            let prev_total = prev[i];
            let delta = totals[i].saturating_sub(prev_total);
            if let Ok(c) = vecs[i].get_metric_with_label_values(&l) {
                if delta > 0 {
                    c.inc_by(delta as f64);
                }
            }
            prev[i] = totals[i];
        }
    }

    /// Called every ~1 s from the control-plane background tick.
    pub fn flush(&self) {
        self.flush_gauges();
        self.flush_counters();
    }

    /// Publish per-user cumulative relayed bytes. `snapshot` is the engine's
    /// `user_bytes_snapshot()` — absolute totals. We track the previous total
    /// per user so only the delta is added to the prometheus counter, which is
    /// restart-safe (a counter never decreases).
    pub fn flush_per_user(&self, snapshot: &std::collections::HashMap<String, u64>) {
        let instance = self.instance.clone();
        let mut prev = self.prev_user_bytes.lock().unwrap();
        for (user, &total) in snapshot {
            let prev_total = prev.get(user).copied().unwrap_or(0);
            let delta = total.saturating_sub(prev_total);
            let labels = [instance.as_str(), user.as_str()];
            if let Ok(c) = self.counter_relayed_bytes_per_user.get_metric_with_label_values(&labels) {
                if delta > 0 {
                    c.inc_by(delta as f64);
                }
            }
            prev.insert(user.clone(), total);
        }
        // Drop users that no longer have live allocations so their metric
        // series disappears (the counter value is already published).
        prev.retain(|user, _| snapshot.contains_key(user));
    }

    /// Called by the data plane whenever a relayed payload goes through.
    pub fn observe_relay_payload(&self, bytes: usize) {
        let l = self.label_values();
        if let Ok(h) = self.histogram_relay_payload_size.get_metric_with_label_values(&l) {
            h.observe(bytes as f64);
        }
    }

    /// Encode the prometheus Registry into text exposition format.
    pub fn render(&self) -> String {
        let encoder = TextEncoder::new();
        let metric_families = self.registry.gather();
        let mut buf = Vec::new();
        encoder.encode(&metric_families, &mut buf).unwrap();
        let mut s = String::from_utf8_lossy(&buf).into_owned();
        if !s.ends_with('\n') {
            s.push('\n');
        }
        s
    }
}

// --------------------------------------------------------------------------
// Control plane state & handlers
// --------------------------------------------------------------------------

/// Dynamic IP access control list (in-memory only, updated via `/api/v1/acl`).
#[derive(Debug, Clone, Default)]
pub struct AccessPolicy {
    pub allow: Vec<String>,
    pub deny: Vec<String>,
}

impl AccessPolicy {
    pub fn is_allowed(&self, client_ip: &str) -> bool {
        if self.deny.iter().any(|d| d == client_ip) {
            return false;
        }
        if !self.allow.is_empty() {
            return self.allow.iter().any(|a| a == client_ip);
        }
        true
    }
}

/// Shared state for the control-plane router.
pub struct ControlPlaneState {
    pub instance_id: String,
    pub metrics: Arc<MetricsRegistry>,
    pub runtime_config: Arc<RuntimeConfigStore>,
    pub rest_config: RestConfig,
    pub access_policy: RwLock<AccessPolicy>,
    seen_signatures: Mutex<HashMap<String, u64>>,
    drain_hook: Mutex<Option<DrainHook>>,
}

impl ControlPlaneState {
    pub fn new(
        instance_id: impl Into<String>,
        metrics: Arc<MetricsRegistry>,
        runtime_config: Arc<RuntimeConfigStore>,
        rest_config: RestConfig,
    ) -> Arc<Self> {
        Arc::new(Self {
            instance_id: instance_id.into(),
            metrics,
            runtime_config,
            rest_config,
            access_policy: RwLock::new(AccessPolicy::default()),
            seen_signatures: Mutex::new(HashMap::new()),
            drain_hook: Mutex::new(None),
        })
    }

    pub fn set_drain_hook<F>(&self, hook: F)
    where
        F: Fn(bool) + Send + Sync + 'static,
    {
        *self.drain_hook.lock().unwrap() = Some(Box::new(hook));
    }

    fn check_rest_auth(
        &self,
        headers: &HeaderMap,
        method: &str,
        path: &str,
        body: &str,
        now_secs: u64,
    ) -> Result<(), StatusCode> {
        if let Some(expected_token) = &self.rest_config.bearer_token {
            let auth_hdr = headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .ok_or(StatusCode::UNAUTHORIZED)?;
            let provided = auth_hdr
                .strip_prefix("Bearer ")
                .ok_or(StatusCode::UNAUTHORIZED)?;
            if !constant_time_eq(provided.as_bytes(), expected_token.as_bytes()) {
                return Err(StatusCode::FORBIDDEN);
            }
        }

        if let Some(secret) = &self.rest_config.hmac_secret {
            let ts_str = headers
                .get("x-qr-timestamp")
                .and_then(|v| v.to_str().ok())
                .ok_or(StatusCode::UNAUTHORIZED)?;
            let sig_hex = headers
                .get("x-qr-signature")
                .and_then(|v| v.to_str().ok())
                .ok_or(StatusCode::UNAUTHORIZED)?;

            let ts: u64 = ts_str.parse().map_err(|_| StatusCode::FORBIDDEN)?;
            let skew = now_secs.abs_diff(ts);
            if skew > self.rest_config.hmac_max_skew_secs {
                return Err(StatusCode::FORBIDDEN);
            }

            let signing_input = format!("{method}\n{path}\n{ts_str}\n{body}");
            let expected = hmac_sha256(secret.as_bytes(), signing_input.as_bytes());
            let expected_hex: String = expected.iter().map(|b| format!("{b:02x}")).collect();
            if !constant_time_eq(sig_hex.as_bytes(), expected_hex.as_bytes()) {
                return Err(StatusCode::FORBIDDEN);
            }

            let mut seen = self.seen_signatures.lock().unwrap();
            seen.retain(|_, exp| *exp >= now_secs);
            if seen.contains_key(sig_hex) {
                return Err(StatusCode::FORBIDDEN);
            }
            seen.insert(
                sig_hex.to_owned(),
                now_secs.saturating_add(self.rest_config.hmac_max_skew_secs * 2),
            );
        }

        Ok(())
    }
}

/// Build the `axum::Router` for `/metrics`, `/healthz`, `/readyz`, and `/api/v1/config`.
pub fn build_router(state: Arc<ControlPlaneState>) -> Router {
    let mut router = Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/metrics", get(metrics))
        .route("/admin", get(admin_page));

    if state.rest_config.enabled {
        router = router
            .route("/api/v1/config", get(get_config))
            .route("/api/v1/config/:key", patch(patch_config).delete(delete_config))
            .route("/api/v1/acl", get(get_acl).post(post_acl))
            .route("/api/v1/drain", post(post_drain))
            .route("/api/v1/credentials", post(post_credentials))
            .route("/api/v1/perf/run", post(post_perf_run))
            .route("/api/v1/status", get(get_status))
            .route("/mcp", post(post_mcp));
    }

    router.with_state(state)
}

async fn admin_page() -> impl IntoResponse {
    Html(include_str!("admin.html"))
}

async fn healthz() -> impl IntoResponse {
    (StatusCode::OK, "ok\n")
}

async fn readyz(State(st): State<Arc<ControlPlaneState>>) -> impl IntoResponse {
    let healthy = st.metrics.workers_healthy.load(Ordering::Relaxed);
    let draining = st.metrics.draining.load(Ordering::Relaxed);
    let active = st.metrics.active_allocations.load(Ordering::Relaxed);
    let max = st.metrics.max_allocations.load(Ordering::Relaxed);
    if !healthy || draining || (max > 0 && active >= max) {
        (StatusCode::SERVICE_UNAVAILABLE, "not ready\n")
    } else {
        (StatusCode::OK, "ready\n")
    }
}

async fn metrics(State(st): State<Arc<ControlPlaneState>>) -> impl IntoResponse {
    // Always flush before rendering so /metrics is consistent with Atomic
    // counters even if the background tick is a fraction behind.
    st.metrics.flush();
    let body = st.metrics.render();
    (
        StatusCode::OK,
        [("content-type", "text/plain; version=0.0.4; charset=utf-8")],
        body,
    )
}

async fn get_config(
    State(st): State<Arc<ControlPlaneState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if let Err(code) = st.check_rest_auth(&headers, "GET", "/api/v1/config", "", unix_now()) {
        return (code, "auth failed\n".to_owned());
    }
    let snap = st.runtime_config.snapshot();
    (
        StatusCode::OK,
        format!(
            "max_bps={}\nallow_udp_relay={}\nallow_tcp_relay={}\nlog_level={}\nmetrics_enabled={}\n",
            snap.max_bps, snap.allow_udp_relay, snap.allow_tcp_relay, snap.log_level, snap.metrics_enabled
        ),
    )
}

async fn patch_config(
    State(st): State<Arc<ControlPlaneState>>,
    Path(key): Path<String>,
    headers: HeaderMap,
    body: String,
) -> impl IntoResponse {
    let path = format!("/api/v1/config/{key}");
    if let Err(code) = st.check_rest_auth(&headers, "PATCH", &path, &body, unix_now()) {
        return (code, "auth failed\n".to_owned());
    }
    match st.runtime_config.patch_key(&key, body.trim()) {
        Ok(_) => {
            st.metrics.config_changes_total.fetch_add(1, Ordering::Relaxed);
            (StatusCode::OK, "updated\n".to_owned())
        }
        Err(RuntimeConfigError::InvalidInput(msg)) => (StatusCode::BAD_REQUEST, msg),
        Err(RuntimeConfigError::Conflict(msg)) => (StatusCode::CONFLICT, msg),
    }
}

async fn delete_config(
    State(st): State<Arc<ControlPlaneState>>,
    Path(key): Path<String>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let path = format!("/api/v1/config/{key}");
    if let Err(code) = st.check_rest_auth(&headers, "DELETE", &path, "", unix_now()) {
        return (code, "auth failed\n".to_owned());
    }
    match st.runtime_config.rollback_key(&key) {
        Ok(_) => {
            st.metrics.config_changes_total.fetch_add(1, Ordering::Relaxed);
            (StatusCode::OK, "rolled back\n".to_owned())
        }
        Err(RuntimeConfigError::InvalidInput(msg)) => (StatusCode::BAD_REQUEST, msg),
        Err(RuntimeConfigError::Conflict(msg)) => (StatusCode::CONFLICT, msg),
    }
}

async fn get_acl(
    State(st): State<Arc<ControlPlaneState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if let Err(code) = st.check_rest_auth(&headers, "GET", "/api/v1/acl", "", unix_now()) {
        return (code, "auth failed\n".to_owned());
    }
    let acl = st.access_policy.read().unwrap().clone();
    (
        StatusCode::OK,
        format!("allow={}\ndeny={}\n", acl.allow.join(","), acl.deny.join(",")),
    )
}

async fn post_acl(
    State(st): State<Arc<ControlPlaneState>>,
    headers: HeaderMap,
    body: String,
) -> impl IntoResponse {
    if let Err(code) = st.check_rest_auth(&headers, "POST", "/api/v1/acl", &body, unix_now()) {
        return (code, "auth failed\n".to_owned());
    }
    let mut allow = Vec::new();
    let mut deny = Vec::new();
    if let Some(a_idx) = body.find("\"allow\"") {
        if let Some(rest) = body[a_idx..].split('[').nth(1) {
            if let Some(inner) = rest.split(']').next() {
                for item in inner.split(',') {
                    let s = item.trim().trim_matches('"').trim();
                    if !s.is_empty() {
                        allow.push(s.to_owned());
                    }
                }
            }
        }
    }
    if let Some(d_idx) = body.find("\"deny\"") {
        if let Some(rest) = body[d_idx..].split('[').nth(1) {
            if let Some(inner) = rest.split(']').next() {
                for item in inner.split(',') {
                    let s = item.trim().trim_matches('"').trim();
                    if !s.is_empty() {
                        deny.push(s.to_owned());
                    }
                }
            }
        }
    }
    *st.access_policy.write().unwrap() = AccessPolicy { allow, deny };
    st.metrics.config_changes_total.fetch_add(1, Ordering::Relaxed);
    (StatusCode::OK, "acl updated\n".to_owned())
}

async fn post_drain(
    State(st): State<Arc<ControlPlaneState>>,
    headers: HeaderMap,
    body: String,
) -> impl IntoResponse {
    if let Err(code) = st.check_rest_auth(&headers, "POST", "/api/v1/drain", &body, unix_now()) {
        return (code, "auth failed\n".to_owned());
    }
    let enable = matches!(body.trim(), "true" | "1" | "on");
    st.metrics.draining.store(enable, Ordering::Relaxed);
    if let Some(hook) = st.drain_hook.lock().unwrap().as_ref() {
        hook(enable);
    }
    st.metrics.config_changes_total.fetch_add(1, Ordering::Relaxed);
    (StatusCode::OK, format!("draining={enable}\n"))
}

async fn post_perf_run(
    State(st): State<Arc<ControlPlaneState>>,
    headers: HeaderMap,
    body: String,
) -> impl IntoResponse {
    if let Err(code) = st.check_rest_auth(&headers, "POST", "/api/v1/perf/run", &body, unix_now()) {
        return (code, "auth failed\n".to_owned());
    }
    let samples: usize = body.trim().parse().unwrap_or(200).clamp(10, 5_000);
    let mut lats = Vec::with_capacity(samples);
    for i in 0..samples {
        let t0 = Instant::now();
        let _ = hmac_sha256(b"perf-key", format!("sample-{i}").as_bytes());
        lats.push(t0.elapsed().as_nanos() as u64);
    }
    lats.sort_unstable();
    let p50_ns = lats[lats.len() / 2];
    let p99_ns = lats[(lats.len() * 99) / 100];
    let pass = p99_ns < 1_000_000;
    (
        StatusCode::OK,
        format!(
            "{{\"instance\":\"{}\",\"samples\":{},\"p50_ns\":{},\"p99_ns\":{},\"pass\":{}}}\n",
            st.instance_id, samples, p50_ns, p99_ns, pass
        ),
    )
}

/// Mint a short-lived TURN credential for WebRTC clients that cannot hold a
/// long-term password (coturn `use-auth-secret` / `turn REST API` convention).
///
/// The response mirrors what a client feeds into ICE:
/// `{"username": "<expiry>:<user>", "password": "<base64 HMAC-SHA1>", "realm": "<realm>", "ttl": N}`.
///
/// The `username` is `<expiry_unix_secs>:<user>` and the `password` is
/// `base64(HMAC-SHA1(secret, username))` — exactly what `ephemeral_password`
/// computes on the TURN auth side, so the server verifies it without storing
/// any state. Disabled unless `[rest] ephemeral_secret` (or the
/// `[auth] static_auth_secret` fallback in main.rs) is configured.
async fn post_credentials(
    State(st): State<Arc<ControlPlaneState>>,
    headers: HeaderMap,
    body: String,
) -> impl IntoResponse {
    if let Err(code) = st.check_rest_auth(&headers, "POST", "/api/v1/credentials", &body, unix_now())
    {
        return (code, "auth failed\n".to_owned());
    }
    let Some(secret) = st.rest_config.ephemeral_secret.as_deref() else {
        return (StatusCode::NOT_IMPLEMENTED, "credential minting disabled\n".to_owned());
    };

    let (user, ttl) = match parse_cred_request(&body) {
        Ok(v) => v,
        Err(msg) => return (StatusCode::BAD_REQUEST, format!("{msg}\n")),
    };
    let user = if user.is_empty() { "anonymous" } else { &user };
    let ttl = ttl.clamp(30, 86_400);
    let expiry = unix_now().saturating_add(ttl);
    let username = format!("{expiry}:{user}");
    let password = quickrelay_auth::ephemeral_password(&username, secret.as_bytes());
    let realm = st.rest_config.realm.as_deref().unwrap_or("");
    let esc_user = json_escape(&username);
    let esc_pass = json_escape(&password);
    let esc_realm = json_escape(realm);
    (
        StatusCode::OK,
        format!(
            "{{\"username\":\"{esc_user}\",\"password\":\"{esc_pass}\",\"realm\":\"{esc_realm}\",\"ttl\":{ttl}}}\n"
        ),
    )
}

/// Minimal JSON string escaper (zero extra crate dependencies).
fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Strictly parse `{"username": "...", "ttl": N}` (empty body defaults to anonymous + 300s).
/// Rejects malformed JSON, invalid username characters (quotes, control chars, colons, length > 128),
/// or non-integer TTL with an explicit 400 error message.
fn parse_cred_request(body: &str) -> Result<(String, u64), &'static str> {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return Ok((String::new(), 300));
    }
    if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
        return Err("invalid json object");
    }
    let inner = trimmed[1..trimmed.len() - 1].trim();
    if inner.is_empty() {
        return Ok((String::new(), 300));
    }
    let mut user = String::new();
    let mut ttl: u64 = 300;
    for part in inner.split(',') {
        let part = part.trim();
        let (raw_key, raw_val) = part.split_once(':').ok_or("invalid json key-value pair")?;
        let key_s = raw_key.trim();
        if !(key_s.starts_with('"') && key_s.ends_with('"') && key_s.len() >= 2) {
            return Err("json key must be a quoted string");
        }
        let key = &key_s[1..key_s.len() - 1];
        let val_s = raw_val.trim();
        match key {
            "username" => {
                if !(val_s.starts_with('"') && val_s.ends_with('"') && val_s.len() >= 2) {
                    return Err("username must be a quoted string");
                }
                let u = &val_s[1..val_s.len() - 1];
                if u.len() > 128
                    || !u
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'@'))
                {
                    return Err("username contains invalid characters or exceeds 128 bytes");
                }
                user = u.to_owned();
            }
            "ttl" => {
                let t = val_s
                    .trim_matches('"')
                    .parse::<u64>()
                    .map_err(|_| "ttl must be an unsigned integer")?;
                ttl = t;
            }
            _ => {}
        }
    }
    Ok((user, ttl))
}

async fn get_status(
    State(st): State<Arc<ControlPlaneState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if let Err(code) = st.check_rest_auth(&headers, "GET", "/api/v1/status", "", unix_now()) {
        return (code, "auth failed\n".to_owned());
    }
    let active = st.metrics.active_allocations.load(Ordering::Relaxed);
    let max = st.metrics.max_allocations.load(Ordering::Relaxed);
    let draining = st.metrics.draining.load(Ordering::Relaxed);
    let healthy = st.metrics.workers_healthy.load(Ordering::Relaxed);
    let load_pct = if max > 0 { (active * 100) / max } else { 0 };
    (
        StatusCode::OK,
        format!(
            "{{\"instance_id\":\"{}\",\"healthy\":{},\"draining\":{},\"active_allocations\":{},\"max_allocations\":{},\"load_percent\":{}}}\n",
            json_escape(&st.instance_id),
            healthy,
            draining,
            active,
            max,
            load_pct
        ),
    )
}

/// Built-in lightweight MCP JSON-RPC endpoint (`POST /mcp`, inspired by QuickMedia `qm-mcp`).
///
/// Supports `tools/list` and `tools/call` for AI Agent operations:
/// - `get_relay_status`
/// - `trigger_drain`
/// - `mint_ephemeral_cred`
async fn post_mcp(
    State(st): State<Arc<ControlPlaneState>>,
    headers: HeaderMap,
    body: String,
) -> impl IntoResponse {
    if let Err(code) = st.check_rest_auth(&headers, "POST", "/mcp", &body, unix_now()) {
        return (code, "{\"error\":\"auth failed\"}\n".to_owned());
    }
    if body.contains("\"tools/list\"") {
        return (
            StatusCode::OK,
            "{\"jsonrpc\":\"2.0\",\"result\":{\"tools\":[{\"name\":\"get_relay_status\",\"description\":\"Query QuickRelay active allocations, capacity, and drain state\"},{\"name\":\"trigger_drain\",\"description\":\"Toggle graceful drain mode (300 Try Alternate)\"},{\"name\":\"mint_ephemeral_cred\",\"description\":\"Mint an ephemeral TURN credential\"}]}}\n".to_owned(),
        );
    }
    if body.contains("\"get_relay_status\"") {
        let active = st.metrics.active_allocations.load(Ordering::Relaxed);
        let max = st.metrics.max_allocations.load(Ordering::Relaxed);
        let draining = st.metrics.draining.load(Ordering::Relaxed);
        return (
            StatusCode::OK,
            format!(
                "{{\"jsonrpc\":\"2.0\",\"result\":{{\"instance_id\":\"{}\",\"active_allocations\":{},\"max_allocations\":{},\"draining\":{}}}}}\n",
                json_escape(&st.instance_id),
                active,
                max,
                draining
            ),
        );
    }
    if body.contains("\"trigger_drain\"") {
        let enable = !body.contains("\"enable\":false") && !body.contains("\"enable\": false");
        st.metrics.draining.store(enable, Ordering::Relaxed);
        if let Some(hook) = st.drain_hook.read().unwrap().as_ref() {
            hook(enable);
        }
        return (
            StatusCode::OK,
            format!("{{\"jsonrpc\":\"2.0\",\"result\":{{\"draining\":{enable}}}}}\n"),
        );
    }
    if body.contains("\"mint_ephemeral_cred\"") {
        let Some(secret) = st.rest_config.ephemeral_secret.as_deref() else {
            return (StatusCode::NOT_IMPLEMENTED, "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32001,\"message\":\"ephemeral_secret not configured\"}}\n".to_owned());
        };
        let expiry = unix_now().saturating_add(300);
        let username = format!("{expiry}:mcp-agent");
        let password = quickrelay_auth::ephemeral_password(&username, secret.as_bytes());
        return (
            StatusCode::OK,
            format!(
                "{{\"jsonrpc\":\"2.0\",\"result\":{{\"username\":\"{}\",\"password\":\"{}\",\"ttl\":300}}}}\n",
                json_escape(&username),
                json_escape(&password)
            ),
        );
    }
    (
        StatusCode::BAD_REQUEST,
        "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32601,\"message\":\"unknown MCP method or tool\"}}\n".to_owned(),
    )
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// --------------------------------------------------------------------------
// Tests
// --------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use quickrelay_config::QuickRelayConfig;
    use tower::ServiceExt;

    fn sign(secret: &str, method: &str, path: &str, ts: u64, body: &str) -> String {
        let input = format!("{method}\n{path}\n{ts}\n{body}");
        hmac_sha256(secret.as_bytes(), input.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    #[tokio::test]
    async fn metrics_are_flushed_to_prometheus_text_format() {
        let metrics = MetricsRegistry::new("test-1", 100);
        metrics.active_allocations.store(7, Ordering::Relaxed);
        metrics.allocate_requests.store(10, Ordering::Relaxed);
        metrics.allocate_errors.store(1, Ordering::Relaxed);
        // Observe at least one sample so the histogram family isn't skipped
        // by TextEncoder (prometheus 0.13 omits metric families with zero samples).
        metrics.observe_relay_payload(500);
        metrics.flush();

        let out = metrics.render();
        // prometheus TextEncoder writes HELP/TYPE then the sample line.
        assert!(out.contains("# HELP quickrelay_active_allocations"), "missing HELP");
        assert!(out.contains("# TYPE quickrelay_active_allocations gauge"), "missing TYPE");
        assert!(out.contains("quickrelay_active_allocations{instance=\"test-1\"} 7"), "wrong gauge value");
        assert!(out.contains("quickrelay_allocate_requests_total{instance=\"test-1\"} 10"), "wrong counter");
        assert!(out.contains("# HELP quickrelay_relay_payload_size_bytes"), "histogram missing");
    }

    #[tokio::test]
    async fn metrics_histogram_observations_show_up_in_render() {
        let metrics = MetricsRegistry::new("hist-test", 100);
        for _ in 0..5 {
            metrics.observe_relay_payload(500);
        }
        metrics.flush();
        let out = metrics.render();
        assert!(out.contains("quickrelay_relay_payload_size_bytes_count{instance=\"hist-test\"} 5"));
        assert!(out.contains("quickrelay_relay_payload_size_bytes_sum{instance=\"hist-test\"} 2500"));
    }

    #[tokio::test]
    async fn delta_flush_handles_restart_safe_resets() {
        let metrics = MetricsRegistry::new("delta-test", 100);
        metrics.allocate_requests.store(50, Ordering::Relaxed);
        metrics.flush();
        // A worker reset its counter.
        metrics.allocate_requests.store(5, Ordering::Relaxed);
        metrics.flush();
        // Counter should not go backwards — saturating_sub means we don't decrement.
        let out = metrics.render();
        assert!(out.contains("quickrelay_allocate_requests_total{instance=\"delta-test\"} 50"), "prev=50, reset to 5 => saturating_sub(5, 50)=0 => counter stays 50");
    }

    #[tokio::test]
    async fn drain_endpoint_invokes_the_data_plane_hook() {
        let cfg = QuickRelayConfig::default();
        let runtime = Arc::new(RuntimeConfigStore::from_config(&cfg));
        let metrics = MetricsRegistry::new("relay-1", 5000);
        let rest = RestConfig { enabled: true, ..RestConfig::default() };
        let state = ControlPlaneState::new("relay-1", metrics, runtime, rest);
        let observed = Arc::new(AtomicBool::new(false));
        let observed_hook = Arc::clone(&observed);
        state.set_drain_hook(move |draining| observed_hook.store(draining, Ordering::Relaxed));
        let app = build_router(state);

        let r = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/drain")
                    .header("content-type", "text/plain")
                    .body(Body::from("true"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        assert!(observed.load(Ordering::Relaxed), "data plane must be drained");
    }

    #[tokio::test]
    async fn credentials_endpoint_mints_valid_ephemeral_credential() {
        let cfg = QuickRelayConfig::default();
        let runtime = Arc::new(RuntimeConfigStore::from_config(&cfg));
        let metrics = MetricsRegistry::new("relay-1", 5000);
        let rest = RestConfig {
            enabled: true,
            ephemeral_secret: Some("shared-secret".into()),
            realm: Some("qr-realm".into()),
            ..RestConfig::default()
        };
        let state = ControlPlaneState::new("relay-1", metrics, runtime, rest);
        let app = build_router(state);

        let body = r#"{"username": "alice", "ttl": 600}"#;
        let r = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/credentials")
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK, "credential minting must succeed");

        let txt = axum::body::to_bytes(r.into_body(), usize::MAX).await.unwrap();
        let txt = String::from_utf8_lossy(&txt);
        assert!(txt.contains("\"username\":\""), "must contain username, got {txt}");
        assert!(txt.contains("\"realm\":\"qr-realm\""), "must echo realm, got {txt}");
        assert!(txt.contains("\"ttl\":600"), "must carry ttl, got {txt}");

        // The minted password must verify via the same derivation the data
        // plane uses (ephemeral_password). Extract username+password, then
        // recompute HMAC-SHA1 and compare.
        let username = txt
            .split("\"username\":\"")
            .nth(1)
            .and_then(|s| s.split('"').next())
            .unwrap_or("")
            .to_owned();
        let password = txt
            .split("\"password\":\"")
            .nth(1)
            .and_then(|s| s.split('"').next())
            .unwrap_or("")
            .to_owned();
        assert!(!username.is_empty() && !password.is_empty());
        let recomputed = quickrelay_auth::ephemeral_password(&username, b"shared-secret");
        assert_eq!(password, recomputed, "minted password must be HMAC-SHA1(secret, username)");
    }

    #[tokio::test]
    async fn credentials_endpoint_disabled_without_secret() {
        let cfg = QuickRelayConfig::default();
        let runtime = Arc::new(RuntimeConfigStore::from_config(&cfg));
        let metrics = MetricsRegistry::new("relay-1", 5000);
        let rest = RestConfig { enabled: true, ..RestConfig::default() };
        let state = ControlPlaneState::new("relay-1", metrics, runtime, rest);
        let app = build_router(state);

        let r = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/credentials")
                    .body(Body::from(r#"{"username":"bob","ttl":60}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::NOT_IMPLEMENTED, "minting must be disabled");
    }

    #[test]
    fn parse_cred_request_extracts_fields_and_rejects_malformed() {
        let (u, t) = parse_cred_request(r#"{"username": "carol", "ttl": 120}"#).unwrap();
        assert_eq!(u, "carol");
        assert_eq!(t, 120);
        let (u, t) = parse_cred_request(r#"{"username":"dave"}"#).unwrap();
        assert_eq!(u, "dave");
        assert_eq!(t, 300, "default ttl");
        let (u, t) = parse_cred_request("").unwrap();
        assert_eq!(u, "");
        assert_eq!(t, 300);
        assert!(parse_cred_request("garbage").is_err(), "malformed json must error");
        assert!(
            parse_cred_request(r#"{"username":"bad\"inject","ttl":60}"#).is_err(),
            "quotes in username must be rejected"
        );
        assert!(
            parse_cred_request(r#"{"username":"a:b","ttl":60}"#).is_err(),
            "colons in username must be rejected"
        );
        assert!(
            parse_cred_request(r#"{"username":"alice","ttl":"not-a-num"}"#).is_err(),
            "non-numeric ttl must be rejected"
        );
    }

    #[tokio::test]
    async fn health_ready_metrics_and_dual_auth_rest() {
        let cfg = QuickRelayConfig::default();
        let runtime = Arc::new(RuntimeConfigStore::from_config(&cfg));
        let metrics = MetricsRegistry::new("relay-1", 5000);
        metrics.active_allocations.store(42, Ordering::Relaxed);

        let rest = RestConfig {
            enabled: true,
            bearer_token: Some("tok-123".into()),
            hmac_secret: Some("sec-456".into()),
            hmac_max_skew_secs: 30,
            ..RestConfig::default()
        };
        let state = ControlPlaneState::new("relay-1", Arc::clone(&metrics), runtime, rest);
        let app = build_router(state);

        let r = app.clone().oneshot(Request::builder().uri("/healthz").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(r.status(), StatusCode::OK);

        let r = app.clone().oneshot(Request::builder().uri("/readyz").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        metrics.draining.store(true, Ordering::Relaxed);
        let r = app.clone().oneshot(Request::builder().uri("/readyz").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);

        let r = app.clone().oneshot(Request::builder().uri("/metrics").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(r.status(), StatusCode::OK);

        // REST without credentials -> 401
        let r = app.clone().oneshot(Request::builder().uri("/api/v1/config").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

        // REST with valid Bearer + valid HMAC -> 200
        let now = unix_now();
        let sig = sign("sec-456", "PATCH", "/api/v1/config/max_bps", now, "2000000");
        let r = app.clone().oneshot(
            Request::builder()
                .method("PATCH")
                .uri("/api/v1/config/max_bps")
                .header("authorization", "Bearer tok-123")
                .header("x-qr-timestamp", now.to_string())
                .header("x-qr-signature", sig.clone())
                .body(Body::from("2000000"))
                .unwrap(),
        ).await.unwrap();
        assert_eq!(r.status(), StatusCode::OK);

        let r = app.clone().oneshot(
            Request::builder()
                .method("PATCH")
                .uri("/api/v1/config/max_bps")
                .header("authorization", "Bearer tok-123")
                .header("x-qr-timestamp", now.to_string())
                .header("x-qr-signature", sig)
                .body(Body::from("2000000"))
                .unwrap(),
        ).await.unwrap();
        assert_eq!(r.status(), StatusCode::FORBIDDEN);

        let sig_del = sign("sec-456", "DELETE", "/api/v1/config/temp_credentials", now, "");
        let r = app.clone().oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/api/v1/config/temp_credentials")
                .header("authorization", "Bearer tok-123")
                .header("x-qr-timestamp", now.to_string())
                .header("x-qr-signature", sig_del)
                .body(Body::empty())
                .unwrap(),
        ).await.unwrap();
        assert_eq!(r.status(), StatusCode::CONFLICT);

        let r = app.clone().oneshot(Request::builder().uri("/admin").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(r.status(), StatusCode::OK);

        let acl_body = r#"{"allow":["192.168.0.10"],"deny":["10.0.0.99"]}"#;
        let sig_acl = sign("sec-456", "POST", "/api/v1/acl", now, acl_body);
        let r = app.clone().oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/acl")
                .header("authorization", "Bearer tok-123")
                .header("x-qr-timestamp", now.to_string())
                .header("x-qr-signature", sig_acl)
                .body(Body::from(acl_body))
                .unwrap(),
        ).await.unwrap();
        assert_eq!(r.status(), StatusCode::OK);

        let sig_perf = sign("sec-456", "POST", "/api/v1/perf/run", now, "50");
        let r = app.clone().oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/perf/run")
                .header("authorization", "Bearer tok-123")
                .header("x-qr-timestamp", now.to_string())
                .header("x-qr-signature", sig_perf)
                .body(Body::from("50"))
                .unwrap(),
        ).await.unwrap();
        assert_eq!(r.status(), StatusCode::OK);

        let policy = AccessPolicy {
            allow: vec!["192.168.0.10".into()],
            deny: vec!["10.0.0.99".into()],
        };
        assert!(policy.is_allowed("192.168.0.10"));
        assert!(!policy.is_allowed("10.0.0.99"));
        assert!(!policy.is_allowed("172.16.0.1"));
    }
}
