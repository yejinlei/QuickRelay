//! Per-allocation token bucket bandwidth limiter (bytes/sec).

/// Simple integer token bucket with millisecond-free second-granularity refill.
/// `bytes_per_sec == 0` disables rate limiting (unlimited).
#[derive(Debug, Clone, Copy)]
pub struct TokenBucket {
    bytes_per_sec: u64,
    burst_bytes: u64,
    tokens: u64,
    last_refill_secs: u64,
}

impl TokenBucket {
    pub fn new(bytes_per_sec: u64, now_secs: u64) -> Self {
        let burst_bytes = bytes_per_sec.saturating_mul(2);
        Self {
            bytes_per_sec,
            burst_bytes,
            tokens: burst_bytes,
            last_refill_secs: now_secs,
        }
    }

    /// Attempt to consume `bytes` from the bucket. Returns `true` if allowed.
    #[inline]
    pub fn allow(&mut self, bytes: u64, now_secs: u64) -> bool {
        if self.bytes_per_sec == 0 {
            return true;
        }
        if now_secs > self.last_refill_secs {
            let elapsed = now_secs - self.last_refill_secs;
            let added = elapsed.saturating_mul(self.bytes_per_sec);
            self.tokens = self.tokens.saturating_add(added).min(self.burst_bytes);
            self.last_refill_secs = now_secs;
        }
        if self.tokens >= bytes {
            self.tokens -= bytes;
            true
        } else {
            false
        }
    }

    pub const fn bytes_per_sec(&self) -> u64 {
        self.bytes_per_sec
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_bucket_enforces_and_refills() {
        let mut tb = TokenBucket::new(1000, 10);
        // Burst is 2000 bytes
        assert!(tb.allow(1500, 10));
        assert!(!tb.allow(600, 10));
        assert!(tb.allow(500, 10));
        // After 1 second, +1000 bytes refilled
        assert!(tb.allow(1000, 11));
        assert!(!tb.allow(1, 11));
    }

    #[test]
    fn unlimited_bucket_always_allows() {
        let mut tb = TokenBucket::new(0, 0);
        assert!(tb.allow(u64::MAX / 2, 0));
    }
}
