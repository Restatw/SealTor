//! Hybrid Logical Clock.
//!
//! Each device has independent wall clocks that may disagree. Messages are
//! ordered by an HLC value packed as `(wall_ms << 16) | logical`, which:
//! - stays close to wall time (readable, roughly chronological),
//! - is strictly increasing per device, even if the wall clock goes backwards,
//! - after receiving a message, makes every later local event sort after it
//!   (so a reply never appears above the message it answers).

const LOGICAL_BITS: u32 = 16;
/// Remote timestamps further than this in the future are not trusted.
pub(crate) const MAX_FUTURE_DRIFT_MS: u64 = 60 * 60 * 1000;

#[derive(Debug)]
pub(crate) struct Hlc {
    last: u64,
}

fn physical(wall_ms: u64) -> u64 {
    wall_ms << LOGICAL_BITS
}

impl Hlc {
    /// `last` is the highest value already persisted (from storage).
    pub fn new(last: u64) -> Self {
        Self { last }
    }

    /// Timestamp for a new local event (sending a message).
    pub fn tick(&mut self, wall_ms: u64) -> u64 {
        self.last = (self.last + 1).max(physical(wall_ms));
        self.last
    }

    /// Merges a remote timestamp. Returns the value to store the remote event under:
    /// the sender's own HLC if plausible (so all devices order it the same way),
    /// otherwise a fresh local tick.
    pub fn observe(&mut self, remote: u64, wall_ms: u64) -> u64 {
        if remote > physical(wall_ms + MAX_FUTURE_DRIFT_MS) {
            return self.tick(wall_ms);
        }
        self.last = self.last.max(remote);
        remote
    }

    #[cfg(test)]
    pub fn wall_ms(hlc: u64) -> u64 {
        hlc >> LOGICAL_BITS
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn monotonic_even_if_wall_clock_goes_back() {
        let mut c = Hlc::new(0);
        let a = c.tick(1_000);
        let b = c.tick(500); // clock jumped backwards
        let d = c.tick(500);
        assert!(a < b && b < d);
        assert_eq!(Hlc::wall_ms(a), 1_000);
    }

    #[test]
    fn reply_sorts_after_received_message() {
        // Receiver's clock is 10 s behind the sender's.
        let mut recv = Hlc::new(0);
        let remote = physical(20_000) + 3;
        assert_eq!(recv.observe(remote, 10_000), remote);
        let reply = recv.tick(10_001);
        assert!(reply > remote);
    }

    #[test]
    fn absurd_future_is_not_trusted() {
        let mut c = Hlc::new(0);
        let far = physical(10_000 + MAX_FUTURE_DRIFT_MS + 1);
        let stored = c.observe(far, 10_000);
        assert!(stored < far);
        assert!(c.tick(10_000) < far, "clock must not be dragged into the future");
    }

    #[test]
    fn resumes_from_persisted_value() {
        let mut c = Hlc::new(physical(5_000) + 7);
        assert_eq!(c.tick(1_000), physical(5_000) + 8);
    }
}
