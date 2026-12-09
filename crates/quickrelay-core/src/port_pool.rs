//! O(1) relay port pool bound to a disjoint `--relay-range` (architecture.md §7.4).

use std::collections::VecDeque;

/// Manages an exclusive, non-overlapping range of UDP relay ports `[min_port, max_port]`.
#[derive(Debug)]
pub struct PortPool {
    min_port: u16,
    max_port: u16,
    free: VecDeque<u16>,
}

impl PortPool {
    /// Create a pool over `[min_port, max_port]` inclusive.
    pub fn new(min_port: u16, max_port: u16) -> Result<Self, &'static str> {
        if min_port == 0 || min_port > max_port {
            return Err("invalid relay port range");
        }
        let cap = (max_port - min_port) as usize + 1;
        let mut free = VecDeque::with_capacity(cap);
        for p in min_port..=max_port {
            free.push_back(p);
        }
        Ok(Self {
            min_port,
            max_port,
            free,
        })
    }

    /// Allocate the next available port in O(1).
    pub fn allocate(&mut self) -> Option<u16> {
        self.free.pop_front()
    }

    /// Return a port to the pool in O(1).
    pub fn release(&mut self, port: u16) {
        if port >= self.min_port && port <= self.max_port {
            self.free.push_back(port);
        }
    }

    pub fn available(&self) -> usize {
        self.free.len()
    }

    pub fn capacity(&self) -> usize {
        (self.max_port - self.min_port) as usize + 1
    }

    pub fn range(&self) -> (u16, u16) {
        (self.min_port, self.max_port)
    }

    /// Check whether two port ranges overlap (used by multi-instance startup validation).
    pub const fn ranges_overlap(a: (u16, u16), b: (u16, u16)) -> bool {
        a.0 <= b.1 && b.0 <= a.1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alloc_and_release() {
        let mut pool = PortPool::new(50000, 50002).unwrap();
        assert_eq!(pool.capacity(), 3);
        assert_eq!(pool.allocate(), Some(50000));
        assert_eq!(pool.allocate(), Some(50001));
        assert_eq!(pool.allocate(), Some(50002));
        assert_eq!(pool.allocate(), None);
        pool.release(50001);
        assert_eq!(pool.allocate(), Some(50001));
    }

    #[test]
    fn overlap_detection() {
        assert!(PortPool::ranges_overlap((49152, 55000), (55000, 60000)));
        assert!(!PortPool::ranges_overlap((49152, 55000), (55001, 60000)));
    }
}
