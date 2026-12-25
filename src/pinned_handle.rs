//! `PinnedStatePool` with disjoint `Standard` vs. `ExitCritical` lane reservation.
//!
//! Guarantees that under solvency circuit-breaker conditions (`FROZEN_SHORTFALL`
//! or `FROZEN_STALE`), bursty `Standard` traffic cannot exhaust snapshot pins
//! required for depositor exits (`ExitCritical`).

use crate::cow_art::ArtRoot;
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinLane {
    Standard,
    ExitCritical,
}

struct PoolInner {
    standard_cap: usize,
    exit_cap: usize,
    standard_active: usize,
    exit_active: usize,
}

/// RAII handle holding a pinned `ArtRoot` snapshot in its assigned lane.
pub struct PinnedHandle {
    root: ArtRoot,
    lane: PinLane,
    inner: Arc<Mutex<PoolInner>>,
}

impl PinnedHandle {
    pub fn root(&self) -> &ArtRoot {
        &self.root
    }

    pub fn lane(&self) -> PinLane {
        self.lane
    }
}

impl Drop for PinnedHandle {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.inner.lock() {
            match self.lane {
                PinLane::Standard => guard.standard_active = guard.standard_active.saturating_sub(1),
                PinLane::ExitCritical => guard.exit_active = guard.exit_active.saturating_sub(1),
            }
        }
    }
}

/// Disjoint-lane snapshot pin pool.
#[derive(Clone)]
pub struct PinnedStatePool {
    inner: Arc<Mutex<PoolInner>>,
}

impl PinnedStatePool {
    pub fn new(standard_cap: usize, exit_cap: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(PoolInner {
                standard_cap,
                exit_cap,
                standard_active: 0,
                exit_active: 0,
            })),
        }
    }

    pub fn try_pin(&self, root: ArtRoot, lane: PinLane) -> Option<PinnedHandle> {
        let mut guard = self.inner.lock().ok()?;
        match lane {
            PinLane::Standard => {
                if guard.standard_active >= guard.standard_cap {
                    return None;
                }
                guard.standard_active += 1;
            }
            PinLane::ExitCritical => {
                if guard.exit_active >= guard.exit_cap {
                    return None;
                }
                guard.exit_active += 1;
            }
        }
        Some(PinnedHandle {
            root,
            lane,
            inner: Arc::clone(&self.inner),
        })
    }

    pub fn active_counts(&self) -> (usize, usize) {
        let guard = self.inner.lock().unwrap();
        (guard.standard_active, guard.exit_active)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standard_exhaustion_never_blocks_exit_critical() {
        let pool = PinnedStatePool::new(1, 2);
        let h1 = pool.try_pin(ArtRoot::empty(), PinLane::Standard).unwrap();
        assert!(pool.try_pin(ArtRoot::empty(), PinLane::Standard).is_none());

        // ExitCritical remains open even when Standard is 100% exhausted
        let e1 = pool.try_pin(ArtRoot::empty(), PinLane::ExitCritical).unwrap();
        let e2 = pool.try_pin(ArtRoot::empty(), PinLane::ExitCritical).unwrap();
        assert_eq!(pool.active_counts(), (1, 2));
        drop(h1);
        drop(e1);
        drop(e2);
        assert_eq!(pool.active_counts(), (0, 0));
    }
}
