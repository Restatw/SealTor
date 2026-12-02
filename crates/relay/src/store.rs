//! In-memory mailbox store with TTL and hard memory limits.
//! Nothing here is ever persisted: a restart drops every queued blob by design;
//! clients keep their own outbox and re-send.
//!
//! Items are only removed by an explicit ack (or expiry), so a client that
//! crashes between fetch and storing never loses messages.
//!
//! A mailbox exists only while its owner keeps it registered: every fetch
//! (which needs the fetch secret) renews a lease. Deposits into unregistered
//! mailboxes are refused, so the relay cannot be used as free anonymous
//! storage, and each mailbox has its own deposit rate limit.
//!
//! Memory is split so that nobody can fill the relay for everyone else:
//! - every registered mailbox may always hold up to [`Limits::floor`] bytes
//!   (the relay registers at most `max_mailboxes`, and keeps
//!   `max_mailboxes × floor` bytes for these floors);
//! - bytes beyond a mailbox's floor come from the shared rest of
//!   `max_total_bytes`, and one mailbox holds at most `max_mailbox_bytes`.
//!
//! Someone opening many mailboxes can therefore use up the shared space and
//! the free mailbox slots (new mailboxes are then refused), but every mailbox
//! registered before keeps its floor: small messages still get through.
//! Refused deposits stay in the sender's outbox and are retried.

use sealtor_proto::limit::TokenBucket;
use sealtor_proto::{MailboxId, MailboxItem};
use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct Limits {
    pub ttl: Duration,
    pub max_blob: usize,
    pub max_per_mailbox: usize,
    /// Bytes one mailbox may hold in total.
    pub max_mailbox_bytes: usize,
    /// Bytes every mailbox may hold even when the shared space is used up.
    pub floor: usize,
    pub max_mailboxes: usize,
    /// Memory for blobs: `max_mailboxes × floor` reserved for floors, the
    /// rest shared.
    pub max_total_bytes: usize,
    /// How long a mailbox stays registered after its owner's last fetch.
    pub lease: Duration,
    /// Deposits per mailbox: burst, then this many per second.
    pub put_burst: u32,
    pub put_per_sec: f64,
    /// A private relay: new mailboxes only with this code.
    pub access: Option<sealtor_proto::AccessCode>,
}

impl Limits {
    /// Bytes not reserved for floors.
    pub fn shared_budget(&self) -> usize {
        self.max_total_bytes
            .saturating_sub(self.max_mailboxes.saturating_mul(self.floor))
    }

    /// The part of `bytes` (one mailbox's) that counts against the shared space.
    fn excess(&self, bytes: usize) -> usize {
        bytes.saturating_sub(self.floor)
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            ttl: Duration::from_secs(7 * 24 * 3600),
            max_blob: 64 * 1024,
            max_per_mailbox: 1_000,
            max_mailbox_bytes: 32 * 1024 * 1024,
            floor: 32 * 1024,
            max_mailboxes: 4096,
            max_total_bytes: 256 * 1024 * 1024,
            lease: Duration::from_secs(30 * 24 * 3600),
            put_burst: 300,
            put_per_sec: 2.0,
            access: None,
        }
    }
}

/// What happened since start (no identifiers).
#[derive(Debug, Default, Clone, Copy)]
pub struct Counters {
    pub deposits: u64,
    pub fetches: u64,
    pub too_large: u64,
    pub mailbox_full: u64,
    pub relay_full: u64,
    pub unknown_mailbox: u64,
    pub rate_limited: u64,
    /// Fetches refused because no mailbox slot was left.
    pub new_mailbox_refused: u64,
    /// Wrong access codes, and new mailboxes asked for without one.
    pub access_refused: u64,
}

/// Current use of the store.
#[derive(Debug, Clone, Copy)]
pub struct Snapshot {
    pub mailboxes: usize,
    pub bytes: usize,
    pub shared_bytes: usize,
    pub counters: Counters,
}

#[derive(Debug, PartialEq, Eq)]
pub enum PutError {
    BlobTooLarge,
    MailboxFull,
    RelayFull,
    /// Nobody registered this mailbox (or its lease ran out).
    UnknownMailbox,
    RateLimited,
}

struct Mailbox {
    items: VecDeque<Item>,
    /// Sum of the items' blob sizes.
    bytes: usize,
    lease_until: Instant,
    puts: TokenBucket,
}

struct Item {
    seq: u64,
    stored_at: Instant,
    blob: Vec<u8>,
}

pub struct MailboxStore {
    limits: Limits,
    boxes: HashMap<MailboxId, Mailbox>,
    total_bytes: usize,
    /// Bytes beyond the mailboxes' floors, see [`Limits::shared_budget`].
    shared_bytes: usize,
    counters: Counters,
    /// Global, never reused (even when a mailbox is emptied and recreated),
    /// so a stale ack can never delete newer items.
    next_seq: u64,
}

impl MailboxStore {
    pub fn new(limits: Limits) -> Self {
        Self {
            limits,
            boxes: HashMap::new(),
            total_bytes: 0,
            shared_bytes: 0,
            counters: Counters::default(),
            next_seq: 1,
        }
    }

    /// Registers `id` for its owner, or renews the lease. `false` if the relay is full.
    pub fn register(&mut self, id: MailboxId, now: Instant) -> bool {
        self.counters.fetches += 1;
        let ok = self.register_inner(id, now);
        if !ok {
            self.counters.new_mailbox_refused += 1;
        }
        ok
    }

    fn register_inner(&mut self, id: MailboxId, now: Instant) -> bool {
        let lease_until = now + self.limits.lease;
        if let Some(mb) = self.boxes.get_mut(&id) {
            mb.lease_until = lease_until;
            return true;
        }
        if self.boxes.len() >= self.limits.max_mailboxes {
            self.expire(now);
            if self.boxes.len() >= self.limits.max_mailboxes {
                return false;
            }
        }
        self.boxes.insert(
            id,
            Mailbox {
                items: VecDeque::new(),
                bytes: 0,
                lease_until,
                puts: TokenBucket::new(self.limits.put_burst, self.limits.put_per_sec, now),
            },
        );
        true
    }

    pub fn put(&mut self, id: MailboxId, blob: Vec<u8>, now: Instant) -> Result<u64, PutError> {
        let r = self.put_inner(id, blob, now);
        let c = &mut self.counters;
        *match &r {
            Ok(_) => &mut c.deposits,
            Err(PutError::BlobTooLarge) => &mut c.too_large,
            Err(PutError::MailboxFull) => &mut c.mailbox_full,
            Err(PutError::RelayFull) => &mut c.relay_full,
            Err(PutError::UnknownMailbox) => &mut c.unknown_mailbox,
            Err(PutError::RateLimited) => &mut c.rate_limited,
        } += 1;
        r
    }

    fn put_inner(&mut self, id: MailboxId, blob: Vec<u8>, now: Instant) -> Result<u64, PutError> {
        if blob.len() > self.limits.max_blob {
            return Err(PutError::BlobTooLarge);
        }
        if self.admit(&id, blob.len(), now) == Err(PutError::RelayFull) {
            self.expire(now);
        }
        self.admit(&id, blob.len(), now)?;
        let mb = self.boxes.get_mut(&id).expect("admitted");
        if !mb.puts.allow(now) {
            return Err(PutError::RateLimited);
        }
        let grow = self.limits.excess(mb.bytes + blob.len()) - self.limits.excess(mb.bytes);
        mb.bytes += blob.len();
        self.shared_bytes += grow;
        self.total_bytes += blob.len();
        let seq = self.next_seq;
        self.next_seq += 1;
        mb.items.push_back(Item {
            seq,
            stored_at: now,
            blob,
        });
        Ok(seq)
    }

    /// Whether `len` more bytes fit into mailbox `id`.
    fn admit(&self, id: &MailboxId, len: usize, now: Instant) -> Result<(), PutError> {
        let l = &self.limits;
        let Some(mb) = self.boxes.get(id).filter(|mb| mb.lease_until > now) else {
            return Err(PutError::UnknownMailbox);
        };
        if mb.items.len() >= l.max_per_mailbox || mb.bytes + len > l.max_mailbox_bytes {
            return Err(PutError::MailboxFull);
        }
        let grow = l.excess(mb.bytes + len) - l.excess(mb.bytes);
        if self.shared_bytes + grow > l.shared_budget() {
            return Err(PutError::RelayFull);
        }
        Ok(())
    }

    /// Accounts for `len` bytes leaving a mailbox that held `before`.
    fn released(&mut self, before: usize, len: usize) {
        self.shared_bytes -= self.limits.excess(before) - self.limits.excess(before - len);
        self.total_bytes -= len;
    }

    /// Returns up to `max` oldest live items without removing them.
    /// The oldest live items, at most `max` of them and (beyond the first)
    /// at most `max_bytes` of blobs in total.
    pub fn fetch(&self, id: &MailboxId, max: usize, max_bytes: usize, now: Instant) -> Vec<MailboxItem> {
        let ttl = self.limits.ttl;
        let Some(mb) = self.boxes.get(id) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let mut bytes = 0;
        for i in mb.items.iter().filter(|i| now.duration_since(i.stored_at) < ttl) {
            if out.len() == max || (!out.is_empty() && bytes + i.blob.len() > max_bytes) {
                break;
            }
            bytes += i.blob.len();
            out.push(MailboxItem {
                seq: i.seq,
                blob: i.blob.clone(),
            });
        }
        out
    }

    /// Removes every item with `seq <= up_to`. Returns how many were removed.
    pub fn ack(&mut self, id: &MailboxId, up_to: u64) -> usize {
        let Some(mb) = self.boxes.get_mut(id) else { return 0 };
        let before = mb.bytes;
        let mut removed = 0;
        while mb.items.front().is_some_and(|i| i.seq <= up_to) {
            let item = mb.items.pop_front().expect("checked");
            mb.bytes -= item.blob.len();
            removed += 1;
        }
        let freed = before - mb.bytes;
        self.released(before, freed);
        removed
    }

    /// Drops a mailbox and everything in it (owner request).
    pub fn close(&mut self, id: &MailboxId) {
        if let Some(mb) = self.boxes.remove(id) {
            self.released(mb.bytes, mb.bytes);
        }
    }

    /// Drops expired blobs, and mailboxes whose lease ran out (with their blobs).
    pub fn expire(&mut self, now: Instant) {
        let limits = &self.limits;
        let (mut freed, mut freed_shared) = (0, 0);
        self.boxes.retain(|_, mb| {
            let before = mb.bytes;
            let keep = mb.lease_until > now;
            if keep {
                while mb
                    .items
                    .front()
                    .is_some_and(|i| now.duration_since(i.stored_at) >= limits.ttl)
                {
                    mb.bytes -= mb.items.pop_front().expect("checked").blob.len();
                }
            } else {
                mb.bytes = 0;
            }
            freed += before - mb.bytes;
            freed_shared += limits.excess(before) - limits.excess(mb.bytes);
            keep
        });
        self.total_bytes -= freed;
        self.shared_bytes -= freed_shared;
    }

    pub fn stats(&self) -> (usize, usize) {
        (self.boxes.len(), self.total_bytes)
    }

    pub fn snapshot(&self) -> Snapshot {
        Snapshot {
            mailboxes: self.boxes.len(),
            bytes: self.total_bytes,
            shared_bytes: self.shared_bytes,
            counters: self.counters,
        }
    }

    /// Whether a mailbox is registered.
    pub fn known(&self, id: &MailboxId) -> bool {
        self.boxes.contains_key(id)
    }

    /// Checks an access code (any code passes on an open relay).
    pub fn check_access(&mut self, code: &sealtor_proto::AccessCode) -> bool {
        let ok = self
            .limits
            .access
            .as_ref()
            .is_none_or(|want| sealtor_proto::same_code(want, code));
        if !ok {
            self.counters.access_refused += 1;
        }
        ok
    }

    /// A new mailbox needs an access code here; counts a refusal.
    pub fn refuse_without_access(&mut self, authorized: bool, id: &MailboxId) -> bool {
        let refuse = self.limits.access.is_some() && !authorized && !self.boxes.contains_key(id);
        if refuse {
            self.counters.access_refused += 1;
        }
        refuse
    }

    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    /// Applies new limits. Stored items stay; anything now over a limit is
    /// only refused new deposits until it drains.
    pub fn set_limits(&mut self, limits: Limits) {
        self.shared_bytes = self.boxes.values().map(|mb| limits.excess(mb.bytes)).sum();
        self.limits = limits;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_relays_check_codes() {
        let mut open = MailboxStore::new(Limits::default());
        assert!(open.check_access(&[1; 16]), "an open relay takes any code");
        assert!(!open.refuse_without_access(false, &[5; 16]));

        let mut private = MailboxStore::new(Limits {
            access: Some([7; 16]),
            ..Limits::default()
        });
        assert!(!private.check_access(&[1; 16]));
        assert!(private.check_access(&[7; 16]));
        // A new mailbox needs the code; one already open does not.
        assert!(private.refuse_without_access(false, &[5; 16]));
        assert!(!private.refuse_without_access(true, &[5; 16]));
        private.register([5; 16], Instant::now());
        assert!(!private.refuse_without_access(false, &[5; 16]));
        assert_eq!(private.snapshot().counters.access_refused, 2);
    }

    impl MailboxStore {
        /// Recomputes the byte counters from the items.
        fn assert_consistent(&self) {
            let mut total = 0;
            let mut shared = 0;
            for mb in self.boxes.values() {
                let b: usize = mb.items.iter().map(|i| i.blob.len()).sum();
                assert_eq!(mb.bytes, b);
                total += b;
                shared += self.limits.excess(b);
            }
            assert_eq!((self.total_bytes, self.shared_bytes), (total, shared));
            assert!(self.shared_bytes <= self.limits.shared_budget());
            assert!(self.total_bytes <= self.limits.max_total_bytes);
        }
    }

    /// 4 mailboxes with a 10-byte floor each (40 bytes), 20 bytes shared.
    fn floors() -> Limits {
        Limits {
            max_blob: 10,
            max_per_mailbox: 100,
            max_mailbox_bytes: 25,
            floor: 10,
            max_mailboxes: 4,
            max_total_bytes: 60,
            ..small()
        }
    }

    #[test]
    fn a_flood_cannot_take_the_floor_of_existing_mailboxes() {
        let t0 = Instant::now();
        let mut s = MailboxStore::new(floors());
        let victim = [9; 16];
        s.register(victim, t0);
        // The attacker opens every free mailbox and fills the shared space.
        for b in 1..=3 {
            assert!(s.register([b; 16], t0));
        }
        assert!(!s.register([4; 16], t0), "no slot left for new mailboxes");
        for _ in 0..2 {
            s.put([1; 16], vec![0; 10], t0).unwrap();
        }
        s.put([1; 16], vec![0; 5], t0).unwrap();
        assert_eq!(
            s.put([1; 16], vec![0; 1], t0),
            Err(PutError::MailboxFull),
            "per-mailbox cap"
        );
        s.put([2; 16], vec![0; 10], t0).unwrap();
        s.put([2; 16], vec![0; 5], t0).unwrap();
        assert_eq!(
            s.put([2; 16], vec![0; 1], t0),
            Err(PutError::RelayFull),
            "shared space used up"
        );
        s.assert_consistent();

        // The victim still gets up to its floor, not more.
        s.put(victim, vec![1; 6], t0).unwrap();
        s.put(victim, vec![2; 4], t0).unwrap();
        assert_eq!(s.put(victim, vec![3; 1], t0), Err(PutError::RelayFull));
        s.assert_consistent();

        // Space comes back as items leave.
        s.ack(&[1; 16], u64::MAX);
        s.put(victim, vec![3; 10], t0).unwrap();
        s.close(&[2; 16]);
        s.assert_consistent();
        assert!(s.register([4; 16], t0));
        s.expire(t0 + Duration::from_secs(11));
        s.assert_consistent();
        assert_eq!(s.stats(), (4, 0));
        // A larger floor moves bytes out of the shared space.
        s.put(victim, vec![1; 10], t0).unwrap();
        s.put(victim, vec![1; 5], t0).unwrap();
        assert_eq!(s.snapshot().shared_bytes, 5);
        s.set_limits(Limits {
            floor: 20,
            max_total_bytes: 100,
            ..floors()
        });
        s.assert_consistent();
        assert_eq!(s.snapshot().shared_bytes, 0);
        s.set_limits(floors());
        s.assert_consistent();
        assert_eq!(s.snapshot().shared_bytes, 5);
        let c = s.snapshot().counters;
        assert_eq!((c.mailbox_full, c.relay_full, c.new_mailbox_refused), (1, 2, 1));
        assert_eq!((c.deposits, c.fetches), (10, 6));
    }

    #[test]
    fn byte_accounting_survives_expiry_and_leases() {
        let t0 = Instant::now();
        let mut s = MailboxStore::new(floors());
        s.register([1; 16], t0);
        s.put([1; 16], vec![0; 10], t0).unwrap();
        s.put([1; 16], vec![0; 8], t0 + Duration::from_secs(5)).unwrap();
        s.expire(t0 + Duration::from_secs(10));
        s.assert_consistent();
        assert_eq!(s.stats(), (1, 8));
        s.expire(t0 + Duration::from_secs(101));
        s.assert_consistent();
        assert_eq!(s.stats(), (0, 0));
    }

    fn small() -> Limits {
        Limits {
            ttl: Duration::from_secs(10),
            max_blob: 8,
            max_per_mailbox: 2,
            max_mailbox_bytes: 100,
            floor: 0,
            max_mailboxes: 2,
            max_total_bytes: 20,
            lease: Duration::from_secs(100),
            put_burst: 100,
            put_per_sec: 1.0,
            access: None,
        }
    }

    #[test]
    fn put_fetch_ack_and_limits() {
        let t0 = Instant::now();
        let mut s = MailboxStore::new(small());
        assert_eq!(s.put([1; 16], vec![1; 4], t0), Err(PutError::UnknownMailbox));
        assert!(s.register([1; 16], t0) && s.register([2; 16], t0));
        assert!(!s.register([3; 16], t0), "relay full");
        assert_eq!(s.put([1; 16], vec![0; 9], t0), Err(PutError::BlobTooLarge));
        let a = s.put([1; 16], vec![1; 4], t0).unwrap();
        let b = s.put([1; 16], vec![2; 4], t0).unwrap();
        assert!(b > a);
        assert_eq!(s.put([1; 16], vec![3; 4], t0), Err(PutError::MailboxFull));
        s.put([2; 16], vec![4; 4], t0).unwrap();
        assert_eq!(s.put([3; 16], vec![5; 4], t0), Err(PutError::UnknownMailbox));

        // Fetch does not delete.
        assert_eq!(s.fetch(&[1; 16], 10, 1000, t0).len(), 2);
        assert_eq!(s.fetch(&[1; 16], 1, 1000, t0)[0].seq, a);
        assert_eq!(s.fetch(&[1; 16], 10, 1000, t0).len(), 2);

        // Partial ack.
        assert_eq!(s.ack(&[1; 16], a), 1);
        let rest = s.fetch(&[1; 16], 10, 1000, t0);
        assert_eq!(rest.len(), 1);
        assert_eq!(rest[0].blob, vec![2; 4]);
        assert_eq!(s.ack(&[1; 16], b), 1);
        assert!(s.fetch(&[1; 16], 10, 1000, t0).is_empty());
        assert_eq!(s.stats(), (2, 4));
    }

    #[test]
    fn stale_ack_cannot_delete_newer_items() {
        let t0 = Instant::now();
        let mut s = MailboxStore::new(small());
        s.register([1; 16], t0);
        let a = s.put([1; 16], vec![1], t0).unwrap();
        s.ack(&[1; 16], a);
        let b = s.put([1; 16], vec![2], t0).unwrap();
        assert_eq!(s.ack(&[1; 16], a), 0);
        assert_eq!(s.fetch(&[1; 16], 10, 1000, t0)[0].seq, b);
    }

    #[test]
    fn ttl_expiry() {
        let t0 = Instant::now();
        let mut s = MailboxStore::new(small());
        s.register([1; 16], t0);
        s.put([1; 16], vec![1; 4], t0).unwrap();
        assert!(s.fetch(&[1; 16], 10, 1000, t0 + Duration::from_secs(11)).is_empty());
        s.expire(t0 + Duration::from_secs(11));
        assert_eq!(s.stats(), (1, 0));
        // Lease over: the mailbox is gone and refuses deposits.
        s.expire(t0 + Duration::from_secs(101));
        assert_eq!(s.stats(), (0, 0));
        assert_eq!(
            s.put([1; 16], vec![1], t0 + Duration::from_secs(101)),
            Err(PutError::UnknownMailbox)
        );
    }

    #[test]
    fn fetch_is_limited_in_bytes() {
        let t0 = Instant::now();
        let mut s = MailboxStore::new(Limits {
            max_per_mailbox: 10,
            ..small()
        });
        s.register([1; 16], t0);
        for _ in 0..3 {
            s.put([1; 16], vec![1; 6], t0).unwrap();
        }
        assert_eq!(s.fetch(&[1; 16], 10, 12, t0).len(), 2);
        assert_eq!(s.fetch(&[1; 16], 10, 11, t0).len(), 1);
        // The first item always comes, even when larger than the budget.
        assert_eq!(s.fetch(&[1; 16], 10, 1, t0).len(), 1);
    }

    #[test]
    fn deposits_are_rate_limited_per_mailbox() {
        let t0 = Instant::now();
        let mut s = MailboxStore::new(Limits {
            put_burst: 2,
            ..small()
        });
        s.register([1; 16], t0);
        s.register([2; 16], t0);
        s.put([1; 16], vec![1], t0).unwrap();
        s.put([1; 16], vec![1], t0).unwrap();
        s.ack(&[1; 16], u64::MAX);
        assert_eq!(s.put([1; 16], vec![1], t0), Err(PutError::RateLimited));
        // Another mailbox is unaffected; the first one recovers over time.
        s.put([2; 16], vec![1], t0).unwrap();
        s.put([1; 16], vec![1], t0 + Duration::from_secs(2)).unwrap();
        // Closed by its owner: gone, deposits refused.
        s.close(&[1; 16]);
        assert_eq!(
            s.put([1; 16], vec![1], t0 + Duration::from_secs(9)),
            Err(PutError::UnknownMailbox)
        );
        assert_eq!(s.stats(), (1, 1));
    }
}
