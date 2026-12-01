//! Entry points for fuzzing and property tests of the receiving side
//! (feature `fuzzing`; always available to this crate's tests).
//!
//! A [`Harness`] holds two devices, Alice and Bob, that are already contacts
//! with confirmed Olm sessions. Arbitrary bytes are fed to Alice at three depths:
//!
//! - [`Harness::envelope`]: a whole sealed-sender envelope (as from the network);
//! - [`Harness::sealed`]: the `Sealed` inside an envelope (skips the AEAD, so
//!   the Olm layer and everything after it gets exercised);
//! - [`Harness::payload`]: a `Payload` that Bob *really* encrypts on his Olm
//!   session to Alice, so the authorization rules see arbitrary content from
//!   an authenticated contact.
//!
//! Invariants checked on every input (a violation panics, which the fuzzer reports):
//! - nothing panics;
//! - a refused message leaves Alice's database exactly as it was;
//! - an accepted payload claims Bob's account and is not a message only
//!   Alice's own devices may send.

use crate::e2ee::{self, Opened};
use crate::payload::{Content, Payload};
use crate::{Core, CoreConfig, DbSecret, KdfParams, Mode, now_ms};
use sealtor_crypto::OlmSession;
use sealtor_proto::Sealed;
use sealtor_transport::TcpTransport;
use std::sync::Arc;

/// Result of feeding one input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The input did not even decode at this depth.
    Undecodable,
    /// Alice refused it (database unchanged).
    Refused(String),
    /// Already stored (duplicate).
    Duplicate,
    Accepted,
}

pub struct Harness {
    rt: tokio::runtime::Runtime,
    _dir: tempfile::TempDir,
    alice: Core,
    bob: Core,
}

fn device(dir: &std::path::Path, name: &str) -> Core {
    let dir = dir.join(name);
    let secret = DbSecret::passphrase("fuzz");
    Core::init_with_kdf(&dir, &secret, name, KdfParams::INSECURE_TEST_ONLY).expect("init");
    Core::open(CoreConfig {
        data_dir: dir,
        secret,
        transport: Arc::new(TcpTransport::new("127.0.0.1:0", None)),
        mode: Mode::Mobile,
    })
    .expect("open")
    .0
}

impl Default for Harness {
    fn default() -> Self {
        Self::new()
    }
}

impl Harness {
    /// Alice and Bob, contacts with confirmed sessions both ways.
    pub fn new() -> Self {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("runtime");
        let dir = tempfile::tempdir().expect("tempdir");
        let (alice, bob) = (device(dir.path(), "alice"), device(dir.path(), "bob"));
        let h = Self {
            rt,
            _dir: dir,
            alice,
            bob,
        };
        h.rt.block_on(async {
            // Unreachable relays: they only give each side a route to queue for.
            h.alice.add_relay("relay.invalid:1").await.expect("relay");
            h.bob.add_relay("relay.invalid:2").await.expect("relay");
            let invite = h.alice.invite().await.expect("invite");
            h.bob.add_contact(&invite, "alice").await.expect("add");
        });
        // Bob's request → Alice accepts and answers → Bob's session is confirmed.
        for _ in 0..4 {
            h.deliver(&h.bob, &h.alice);
            h.deliver(&h.alice, &h.bob);
        }
        assert_eq!(h.alice.inner.db.lock().unwrap().contacts().unwrap().len(), 1);
        h
    }

    /// Seals everything `from` has queued and opens it on `to`.
    fn deliver(&self, from: &Core, to: &Core) {
        let target = to.inner.me().device_id;
        let envelopes: Vec<Vec<u8>> = {
            let mut s = from.inner.db.lock().unwrap();
            let due = s.due_outbox(u64::MAX / 2, 1000).unwrap();
            due.into_iter()
                .filter(|i| i.target_device == target)
                .map(|item| {
                    let env = s
                        .atomic(|s| e2ee::seal(s, &from.inner, &item, now_ms()))
                        .unwrap()
                        .envelope()
                        .unwrap();
                    s.mark_delivered(&item.message.message_id, &item.target_device).unwrap();
                    env
                })
                .collect()
        };
        for env in envelopes {
            let sealed = e2ee::unseal(&to.inner, &env).expect("own envelope");
            let mut s = to.inner.db.lock().unwrap();
            s.atomic(|s| e2ee::open(s, &to.inner, &sealed, now_ms()))
                .unwrap()
                .expect("handshake message accepted");
        }
    }

    /// Opens `sealed` on Alice and checks the invariants.
    fn open_on_alice(&self, sealed: &Sealed) -> Outcome {
        let mut s = self.alice.inner.db.lock().unwrap();
        let before = s.state_fingerprint().unwrap();
        let r = s.atomic(|s| e2ee::open(s, &self.alice.inner, sealed, now_ms()));
        let unchanged = || assert_eq!(before, s.state_fingerprint().unwrap(), "refused message changed state");
        match r {
            Ok(Ok(Opened::Accepted { .. })) => Outcome::Accepted,
            Ok(Ok(Opened::Duplicate)) => {
                unchanged();
                Outcome::Duplicate
            }
            Ok(Err(why)) => {
                unchanged();
                Outcome::Refused(why)
            }
            Err(e) => {
                // Internal errors roll the transaction back too.
                unchanged();
                Outcome::Refused(format!("internal: {e}"))
            }
        }
    }

    /// Feeds a raw envelope.
    pub fn envelope(&self, data: &[u8]) -> Outcome {
        match e2ee::unseal(&self.alice.inner, data) {
            Some(sealed) => self.open_on_alice(&sealed),
            None => Outcome::Undecodable,
        }
    }

    /// Feeds a decoded `Sealed`, addressed to Alice (otherwise it stops at the first check).
    pub fn sealed(&self, data: &[u8]) -> Outcome {
        let Ok(mut sealed) = postcard::from_bytes::<Sealed>(data) else {
            return Outcome::Undecodable;
        };
        sealed.recipient_device = self.alice.inner.me().device_id;
        self.open_on_alice(&sealed)
    }

    /// Bob's valid payloads (a text and a routes update), postcard-encoded:
    /// seeds for mutation.
    pub fn sample_payloads(&self) -> Vec<Vec<u8>> {
        let bob = self.bob.inner.me();
        let base = Payload {
            message_id: uuid::Uuid::new_v4(),
            sender_account: bob.account_id,
            counter: 1,
            sent_at_ms: 1,
            hlc: 1,
            intro: None,
            content: Content::Text("hi".into()),
        };
        let routes = {
            let s = self.bob.inner.db.lock().unwrap();
            e2ee::current_routes(&s).unwrap()
        };
        let with_routes = Payload {
            content: Content::Routes(routes),
            ..base.clone()
        };
        vec![
            postcard::to_stdvec(&base).unwrap(),
            postcard::to_stdvec(&with_routes).unwrap(),
        ]
    }

    /// Structure-aware variant of [`Harness::payload`] for fuzzers without a
    /// corpus: `data[0]` picks one of Bob's valid payloads, the rest is a list
    /// of `(position, byte)` edits applied to it.
    pub fn payload_mutated(&self, data: &[u8]) -> Outcome {
        let seeds = self.sample_payloads();
        let Some((&pick, edits)) = data.split_first() else {
            return Outcome::Undecodable;
        };
        let mut p = seeds[pick as usize % seeds.len()].clone();
        for e in edits.as_chunks::<3>().0 {
            let at = u16::from_be_bytes([e[0], e[1]]) as usize % p.len();
            p[at] = e[2];
        }
        self.payload(&p)
    }

    /// Bob encrypts `data` (if it decodes as a `Payload`) on his real Olm
    /// session to Alice; Alice opens it.
    pub fn payload(&self, data: &[u8]) -> Outcome {
        let Ok(payload) = postcard::from_bytes::<Payload>(data) else {
            return Outcome::Undecodable;
        };
        let (alice_dev, bob_dev) = (self.alice.inner.me().device_id, self.bob.inner.me().device_id);
        let (kind, ciphertext) = {
            let s = self.bob.inner.db.lock().unwrap();
            let (sid, pickle) = s.olm_sessions(&alice_dev).unwrap().into_iter().next().expect("session");
            let mut session = OlmSession::from_pickle(&pickle).unwrap();
            let ct = session.encrypt(data).unwrap().to_parts();
            s.save_olm_session(&alice_dev, &sid, &session.to_pickle().unwrap(), now_ms())
                .unwrap();
            ct
        };
        let outcome = self.open_on_alice(&Sealed {
            message_id: payload.message_id,
            sender_device: bob_dev,
            recipient_device: alice_dev,
            kind,
            ciphertext,
        });
        if outcome == Outcome::Accepted {
            assert_eq!(
                payload.sender_account,
                self.bob.inner.me().account_id,
                "accepted a message claiming another account"
            );
            assert!(
                !matches!(
                    payload.content,
                    Content::SentText { .. }
                        | Content::SentFile { .. }
                        | Content::Contact(_)
                        | Content::ContactRemoved(_)
                        | Content::Link(_)
                ),
                "accepted an own-device-only message from a contact"
            );
        }
        outcome
    }
}

#[cfg(test)]
mod tests {
    //! Property tests: the same entry points as the fuzz targets, with
    //! bounded random inputs, run on every `cargo test`.
    use super::*;
    use proptest::prelude::*;
    use proptest::test_runner::{Config, TestRunner};

    fn runner(cases: u32) -> TestRunner {
        TestRunner::new(Config {
            cases,
            failure_persistence: None,
            ..Config::default()
        })
    }

    #[test]
    fn random_bytes_at_every_depth_are_refused_cleanly() {
        let h = Harness::new();
        runner(300)
            .run(&proptest::collection::vec(any::<u8>(), 0..2048), |data| {
                prop_assert_ne!(h.envelope(&data), Outcome::Accepted);
                prop_assert_ne!(h.sealed(&data), Outcome::Accepted);
                // `payload` asserts its own invariants; random bytes rarely decode.
                h.payload(&data);
                Ok(())
            })
            .unwrap();
    }

    #[test]
    fn mutated_valid_payloads_keep_the_invariants() {
        let h = Harness::new();
        let seeds = h.sample_payloads();
        let edit = (any::<prop::sample::Index>(), any::<u8>());
        let strategy = (
            0..seeds.len(),
            proptest::collection::vec(edit, 1..6),
            proptest::option::of(any::<prop::sample::Index>()),
        );
        let accepted = std::cell::Cell::new(0);
        runner(500)
            .run(&strategy, |(seed, edits, cut)| {
                let mut data = seeds[seed].clone();
                for (at, byte) in edits {
                    let i = at.index(data.len());
                    data[i] = byte;
                }
                if let Some(cut) = cut {
                    data.truncate(cut.index(data.len() + 1));
                }
                if h.payload(&data) == Outcome::Accepted {
                    accepted.set(accepted.get() + 1);
                }
                Ok(())
            })
            .unwrap();
        // Some mutations stay valid (e.g. a different text): the deep path is reached.
        assert!(
            accepted.get() > 0,
            "no mutated payload was ever accepted: harness too shallow"
        );
    }

    /// Who may send what: only Bob's own account, and only contact-level content.
    #[test]
    fn authorization_by_sender_and_content() {
        let h = Harness::new();
        let bob = h.bob.inner.me().account_id;
        let alice = h.alice.inner.me().account_id;
        let routes = {
            let s = h.bob.inner.db.lock().unwrap();
            e2ee::current_routes(&s).unwrap()
        };
        for (sender, sender_ok) in [(bob, true), (alice, false), ([9u8; 16], false)] {
            let contents = [
                (Content::Text("hi".into()), true),
                (Content::Routes(routes.clone()), true),
                (
                    Content::SentText {
                        peer: bob,
                        text: "x".into(),
                    },
                    false,
                ),
                (Content::ContactRemoved(bob), false),
            ];
            for (content, content_ok) in contents {
                let p = Payload {
                    message_id: uuid::Uuid::new_v4(),
                    sender_account: sender,
                    counter: 1,
                    sent_at_ms: 1,
                    hlc: 1,
                    intro: None,
                    content: content.clone(),
                };
                let got = h.payload(&postcard::to_stdvec(&p).unwrap());
                assert_eq!(
                    got == Outcome::Accepted,
                    sender_ok && content_ok,
                    "sender {sender:?} content {content:?}: {got:?}"
                );
            }
        }
    }
}
