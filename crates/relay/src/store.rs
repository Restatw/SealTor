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

use sealtor_proto::limit::TokenBucket;
use sealtor_proto::{MailboxId, MailboxItem};
use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct Limits {
    pub ttl: Duration,
    pub max_blob: usize,
    pub max_per_mailbox: usize,
    pub max_mailboxes: usize,
    pub max_total_bytes: usize,
    /// How long a mailbox stays registered after its owner's last fetch.
    pub lease: Duration,
    /// Deposits per mailbox: burst, then this many per second.
    pub put_burst: u32,
    pub put_per_sec: f64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            ttl: Duration::from_secs(7 * 24 * 3600),
            max_blob: 64 * 1024,
            max_per_mailbox: 1_000,
            max_mailboxes: 100_000,
            max_total_bytes: 256 * 1024 * 1024,
            lease: Duration::from_secs(30 * 24 * 3600),
            put_burst: 300,
            put_per_sec: 2.0,
        }
    }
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
            next_seq: 1,
        }
    }

    /// Registers `id` for its owner, or renews the lease. `false` if the relay is full.
    pub fn register(&mut self, id: MailboxId, now: Instant) -> bool {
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
                lease_until,
                puts: TokenBucket::new(self.limits.put_burst, self.limits.put_per_sec, now),
            },
        );
        true
    }

    pub fn put(&mut self, id: MailboxId, blob: Vec<u8>, now: Instant) -> Result<u64, PutError> {
        if blob.len() > self.limits.max_blob {
            return Err(PutError::BlobTooLarge);
        }
        if self.total_bytes + blob.len() > self.limits.max_total_bytes {
            self.expire(now);
            if self.total_bytes + blob.len() > self.limits.max_total_bytes {
                return Err(PutError::RelayFull);
            }
        }
        let max_per_mailbox = self.limits.max_per_mailbox;
        let Some(mb) = self.boxes.get_mut(&id).filter(|mb| mb.lease_until > now) else {
            return Err(PutError::UnknownMailbox);
        };
        if mb.items.len() >= max_per_mailbox {
            return Err(PutError::MailboxFull);
        }
        if !mb.puts.allow(now) {
            return Err(PutError::RateLimited);
        }
        let q = &mut mb.items;
        let seq = self.next_seq;
        self.next_seq += 1;
        self.total_bytes += blob.len();
        q.push_back(Item {
            seq,
            stored_at: now,
            blob,
        });
        Ok(seq)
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
        let mut removed = 0;
        while mb.items.front().is_some_and(|i| i.seq <= up_to) {
            let item = mb.items.pop_front().expect("checked");
            self.total_bytes -= item.blob.len();
            removed += 1;
        }
        removed
    }

    /// Drops a mailbox and everything in it (owner request).
    pub fn close(&mut self, id: &MailboxId) {
        if let Some(mb) = self.boxes.remove(id) {
            self.total_bytes -= mb.items.iter().map(|i| i.blob.len()).sum::<usize>();
        }
    }

    /// Drops expired blobs, and mailboxes whose lease ran out (with their blobs).
    pub fn expire(&mut self, now: Instant) {
        let ttl = self.limits.ttl;
        let mut freed = 0;
        self.boxes.retain(|_, mb| {
            if mb.lease_until <= now {
                freed += mb.items.iter().map(|i| i.blob.len()).sum::<usize>();
                return false;
            }
            while let Some(front) = mb.items.front() {
                if now.duration_since(front.stored_at) >= ttl {
                    freed += front.blob.len();
                    mb.items.pop_front();
                } else {
                    break;
                }
            }
            true
        });
        self.total_bytes -= freed;
    }

    pub fn stats(&self) -> (usize, usize) {
        (self.boxes.len(), self.total_bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn small() -> Limits {
        Limits {
            ttl: Duration::from_secs(10),
            max_blob: 8,
            max_per_mailbox: 2,
            max_mailboxes: 2,
            max_total_bytes: 20,
            lease: Duration::from_secs(100),
            put_burst: 100,
            put_per_sec: 1.0,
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
