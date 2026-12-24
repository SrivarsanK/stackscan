use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const MAX_TRACKED_IPS: usize = 10_000;

#[derive(Debug, Clone)]
struct WindowBucket {
    count: u32,
    window_start: Instant,
}

#[derive(Debug)]
pub struct IpRateLimiter {
    limit: u32,
    window: Duration,
    buckets: Mutex<HashMap<IpAddr, WindowBucket>>,
}

impl IpRateLimiter {
    #[must_use]
    pub fn new(limit_per_window: u32, window: Duration) -> Self {
        Self {
            limit: limit_per_window.max(1),
            window,
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Returns `Ok(remaining)` if allowed, or `Err(retry_after_secs)` if exceeded.
    pub fn check(&self, ip: IpAddr) -> Result<u32, u64> {
        let now = Instant::now();
        let mut map = self
            .buckets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        if map.len() >= MAX_TRACKED_IPS && !map.contains_key(&ip) {
            map.retain(|_, b| now.duration_since(b.window_start) < self.window);
            if map.len() >= MAX_TRACKED_IPS {
                map.clear();
            }
        }

        let entry = map.entry(ip).or_insert(WindowBucket {
            count: 0,
            window_start: now,
        });

        let elapsed = now.duration_since(entry.window_start);
        if elapsed >= self.window {
            entry.count = 0;
            entry.window_start = now;
        }

        if entry.count >= self.limit {
            let remaining_wait = self.window.saturating_sub(elapsed).as_secs().max(1);
            return Err(remaining_wait);
        }

        entry.count += 1;
        Ok(self.limit.saturating_sub(entry.count))
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    #[test]
    fn enforces_limit_per_ip_independently() {
        let limiter = IpRateLimiter::new(2, Duration::from_secs(60));
        let ip1 = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let ip2 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));

        assert_eq!(limiter.check(ip1), Ok(1));
        assert_eq!(limiter.check(ip1), Ok(0));
        assert!(limiter.check(ip1).is_err());

        // Independent IP still allowed
        assert_eq!(limiter.check(ip2), Ok(1));
    }
}
