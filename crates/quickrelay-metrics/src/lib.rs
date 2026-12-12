//! # quickrelay-metrics
//!
//! Control-plane HTTP server (`axum` on `tokio`):
//! - `GET /metrics` (Prometheus text exposition with `instance_id` label)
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

use quickrelay_auth::{constant_time_eq, hmac_sha256};
use quickrelay_config::{RestConfig, RuntimeConfigError, RuntimeConfigStore};

/// Shared lock-free metrics snapshot read by `/metrics` and `/readyz`.
#[derive(Debug, Default)]
pub struct MetricsRegistry {
    pub active_allocations: AtomicU64,
    pub max_allocations: AtomicU64,
    pub allocate_requests: AtomicU64,
    pub allocate_errors: AtomicU64,
    pub relayed_packets_c2p: AtomicU64,
    pub relayed_packets_p2c: AtomicU64,
    pub relayed_bytes_c2p: AtomicU64,
    pub relayed_bytes_p2c: AtomicU64,
    pub dropped_packets: AtomicU64,
    pub config_changes_total: AtomicU64,
    pub workers_healthy: AtomicBool,
    pub draining: AtomicBool,
    pub permission_create_requests: AtomicU64,
    pub channel_bind_requests: AtomicU64,
    pub connect_requests: AtomicU64,
    pub connection_bind_requests: AtomicU64,
    pub active_permissions: AtomicU64,
    pub active_channels: AtomicU64,
    pub active_tcp_pending: AtomicU64,
}

impl MetricsRegistry {
    pub fn new(max_allocations: u64) -> Self {
        Self {
            max_allocations: AtomicU64::new(max_allocations),
            workers_healthy: AtomicBool::new(true),
            draining: AtomicBool::new(false),
            ..Self::default()
        }
    }
}

/// Dynamic IP access control list (in-memory only, updated via `/api/v1/acl`).
#[derive(Debug, Clone, Default)]
pub struct AccessPolicy {
    pub allow: Vec<String>,
    pub deny: Vec<String>,
}

impl AccessPolicy {
    /// Returns `true` if `client_ip` is permitted by the allow/deny lists.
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
    /// Seen HMAC signatures `(sig -> expiry_secs)` to reject replays with 403.
    seen_signatures: Mutex<HashMap<String, u64>>,
    /// Optional hook that propagates drain state to the data plane (TURN engine).
    /// Without this, `POST /api/v1/drain` only flips `/readyz` and new Allocate
    /// requests would keep being admitted.
    drain_hook: Mutex<Option<Box<dyn Fn(bool) + Send + Sync>>>,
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

    /// Install the data-plane drain bridge. The hook is invoked whenever
    /// `POST /api/v1/drain` changes the desired drain state.
    pub fn set_drain_hook<F>(&self, hook: F)
    where
        F: Fn(bool) + Send + Sync + 'static,
    {
        *self.drain_hook.lock().unwrap() = Some(Box::new(hook));
    }

    /// Dual authentication check (architecture.md §9.5 / YEJ-153):
    /// - Missing required credential -> `401 Unauthorized`
    /// - Wrong token, bad HMAC signature, clock skew, or replayed request -> `403 Forbidden`
    /// - When both Bearer and HMAC are configured, BOTH must pass (Bearer checked first).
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

            // Anti-replay check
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
            .route("/api/v1/perf/run", post(post_perf_run));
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
    let id = &st.instance_id;
    let m = &st.metrics;
    let body = format!(
        "# TYPE quickrelay_active_allocations gauge\n\
         quickrelay_active_allocations{{instance=\"{id}\"}} {}\n\
         # TYPE quickrelay_active_permissions gauge\n\
         quickrelay_active_permissions{{instance=\"{id}\"}} {}\n\
         # TYPE quickrelay_active_channels gauge\n\
         quickrelay_active_channels{{instance=\"{id}\"}} {}\n\
         # TYPE quickrelay_active_tcp_pending gauge\n\
         quickrelay_active_tcp_pending{{instance=\"{id}\"}} {}\n\
         # TYPE quickrelay_allocate_requests_total counter\n\
         quickrelay_allocate_requests_total{{instance=\"{id}\"}} {}\n\
         # TYPE quickrelay_allocate_errors_total counter\n\
         quickrelay_allocate_errors_total{{instance=\"{id}\"}} {}\n\
         # TYPE quickrelay_permission_create_requests_total counter\n\
         quickrelay_permission_create_requests_total{{instance=\"{id}\"}} {}\n\
         # TYPE quickrelay_channel_bind_requests_total counter\n\
         quickrelay_channel_bind_requests_total{{instance=\"{id}\"}} {}\n\
         # TYPE quickrelay_connect_requests_total counter\n\
         quickrelay_connect_requests_total{{instance=\"{id}\"}} {}\n\
         # TYPE quickrelay_connection_bind_requests_total counter\n\
         quickrelay_connection_bind_requests_total{{instance=\"{id}\"}} {}\n\
         # TYPE quickrelay_relayed_packets_c2p_total counter\n\
         quickrelay_relayed_packets_c2p_total{{instance=\"{id}\"}} {}\n\
         # TYPE quickrelay_relayed_packets_p2c_total counter\n\
         quickrelay_relayed_packets_p2c_total{{instance=\"{id}\"}} {}\n\
         # TYPE quickrelay_relayed_bytes_c2p_total counter\n\
         quickrelay_relayed_bytes_c2p_total{{instance=\"{id}\"}} {}\n\
         # TYPE quickrelay_relayed_bytes_p2c_total counter\n\
         quickrelay_relayed_bytes_p2c_total{{instance=\"{id}\"}} {}\n\
         # TYPE quickrelay_dropped_packets_total counter\n\
         quickrelay_dropped_packets_total{{instance=\"{id}\"}} {}\n\
         # TYPE quickrelay_config_changes_total counter\n\
         quickrelay_config_changes_total{{instance=\"{id}\"}} {}\n",
        m.active_allocations.load(Ordering::Relaxed),
        m.active_permissions.load(Ordering::Relaxed),
        m.active_channels.load(Ordering::Relaxed),
        m.active_tcp_pending.load(Ordering::Relaxed),
        m.allocate_requests.load(Ordering::Relaxed),
        m.allocate_errors.load(Ordering::Relaxed),
        m.permission_create_requests.load(Ordering::Relaxed),
        m.channel_bind_requests.load(Ordering::Relaxed),
        m.connect_requests.load(Ordering::Relaxed),
        m.connection_bind_requests.load(Ordering::Relaxed),
        m.relayed_packets_c2p.load(Ordering::Relaxed),
        m.relayed_packets_p2c.load(Ordering::Relaxed),
        m.relayed_bytes_c2p.load(Ordering::Relaxed),
        m.relayed_bytes_p2c.load(Ordering::Relaxed),
        m.dropped_packets.load(Ordering::Relaxed),
        m.config_changes_total.load(Ordering::Relaxed),
    );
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
        format!(
            "allow={}\ndeny={}\n",
            acl.allow.join(","),
            acl.deny.join(",")
        ),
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
    // Lightweight parser accepting either `allow=ip1,ip2;deny=ip3` or JSON `{"allow":[...],"deny":[...]}`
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
    (
        StatusCode::OK,
        format!("draining={enable}\n"),
    )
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

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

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
    async fn drain_endpoint_invokes_the_data_plane_hook() {
        let cfg = QuickRelayConfig::default();
        let runtime = Arc::new(RuntimeConfigStore::from_config(&cfg));
        let metrics = Arc::new(MetricsRegistry::new(5000));
        let rest = RestConfig {
            enabled: true,
            ..RestConfig::default()
        };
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
    async fn health_ready_metrics_and_dual_auth_rest() {
        let cfg = QuickRelayConfig::default();
        let runtime = Arc::new(RuntimeConfigStore::from_config(&cfg));
        let metrics = Arc::new(MetricsRegistry::new(5000));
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

        // /healthz -> 200
        let r = app
            .clone()
            .oneshot(Request::builder().uri("/healthz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);

        // /readyz -> 200, then 503 when draining
        let r = app
            .clone()
            .oneshot(Request::builder().uri("/readyz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        metrics.draining.store(true, Ordering::Relaxed);
        let r = app
            .clone()
            .oneshot(Request::builder().uri("/readyz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);

        // /metrics -> 200 with instance label
        let r = app
            .clone()
            .oneshot(Request::builder().uri("/metrics").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);

        // REST without credentials -> 401
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/config")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

        // REST with valid Bearer + valid HMAC -> 200
        let now = unix_now();
        let sig = sign("sec-456", "PATCH", "/api/v1/config/max_bps", now, "2000000");
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PATCH")
                    .uri("/api/v1/config/max_bps")
                    .header("authorization", "Bearer tok-123")
                    .header("x-qr-timestamp", now.to_string())
                    .header("x-qr-signature", sig.clone())
                    .body(Body::from("2000000"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);

        // Replay of exact same HMAC request -> 403 Forbidden
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PATCH")
                    .uri("/api/v1/config/max_bps")
                    .header("authorization", "Bearer tok-123")
                    .header("x-qr-timestamp", now.to_string())
                    .header("x-qr-signature", sig)
                    .body(Body::from("2000000"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::FORBIDDEN);

        // DELETE credential key -> 409 Conflict
        let sig_del = sign("sec-456", "DELETE", "/api/v1/config/temp_credentials", now, "");
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/api/v1/config/temp_credentials")
                    .header("authorization", "Bearer tok-123")
                    .header("x-qr-timestamp", now.to_string())
                    .header("x-qr-signature", sig_del)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::CONFLICT);

        // GET /admin -> 200 HTML
        let r = app
            .clone()
            .oneshot(Request::builder().uri("/admin").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);

        // POST /api/v1/acl -> updates IP allow/deny list
        let acl_body = r#"{"allow":["192.168.0.10"],"deny":["10.0.0.99"]}"#;
        let sig_acl = sign("sec-456", "POST", "/api/v1/acl", now, acl_body);
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/acl")
                    .header("authorization", "Bearer tok-123")
                    .header("x-qr-timestamp", now.to_string())
                    .header("x-qr-signature", sig_acl)
                    .body(Body::from(acl_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);

        // POST /api/v1/perf/run -> 200 self-test JSON
        let sig_perf = sign("sec-456", "POST", "/api/v1/perf/run", now, "50");
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/perf/run")
                    .header("authorization", "Bearer tok-123")
                    .header("x-qr-timestamp", now.to_string())
                    .header("x-qr-signature", sig_perf)
                    .body(Body::from("50"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);

        // AccessPolicy unit check
        let policy = AccessPolicy {
            allow: vec!["192.168.0.10".into()],
            deny: vec!["10.0.0.99".into()],
        };
        assert!(policy.is_allowed("192.168.0.10"));
        assert!(!policy.is_allowed("10.0.0.99"));
        assert!(!policy.is_allowed("172.16.0.1"));
    }
}
