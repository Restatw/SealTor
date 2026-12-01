//! File transfer: chunks and descriptions in any order, copies on our other
//! devices, damaged files, and the refusal rules for file messages.

use super::rules::{payload, raw, refused};
use super::*;
use crate::files::{CHUNK_SIZE, MAX_FILE_BYTES, sha256};
use crate::payload::FileOffer;
use crate::{FileStatus, MessageKind};

fn data(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 31 % 251) as u8).collect()
}

fn events(rs: &[Opening]) -> Vec<Event> {
    rs.iter()
        .flat_map(|r| match r {
            Ok(Opened::Accepted { events, .. }) => events.clone(),
            _ => vec![],
        })
        .collect()
}

fn completions(rs: &[Opening]) -> Vec<bool> {
    events(rs)
        .into_iter()
        .filter_map(|e| match e {
            Event::FileComplete { ok, .. } => Some(ok),
            _ => None,
        })
        .collect()
}

fn offer(file_id: [u8; 16], content: &[u8]) -> FileOffer {
    FileOffer {
        file_id,
        name: "a.bin".into(),
        size: content.len() as u64,
        sha256: sha256(content),
        chunks: crate::files::chunk_count(content.len() as u64),
    }
}

fn chunk(file_id: [u8; 16], index: u32, data: &[u8]) -> Content {
    Content::FileChunk {
        file_id,
        index,
        data: data.to_vec(),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn file_reaches_contact_and_own_devices() {
    let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    let (laptop, phone, bob) = alice_two_devices_and_bob(&dirs).await;
    let content = data(2 * CHUNK_SIZE + 100);
    let sent = bob
        .send_file("alice", "/home/bob/報告.pdf", content.clone())
        .await
        .unwrap();
    assert_eq!(
        (sent.name.as_str(), sent.chunks, sent.status),
        ("報告.pdf", 3, FileStatus::Complete)
    );

    let r = pump(&[&laptop, &phone, &bob]).await;
    assert!(r.iter().all(accepted));
    let received: Vec<_> = events(&r)
        .into_iter()
        .filter_map(|e| match e {
            Event::FileReceived { from, name, size, .. } => Some((from, name, size)),
            _ => None,
        })
        .collect();
    assert_eq!(
        received,
        vec![("bob".into(), "報告.pdf".into(), content.len() as u64); 2]
    );
    assert_eq!(completions(&r), vec![true, true]);
    for alice in [&laptop, &phone] {
        let files = alice.files("bob").await.unwrap();
        assert_eq!(files.len(), 1);
        let f = &files[0];
        assert_eq!((f.received, f.status, f.outgoing), (3, FileStatus::Complete, false));
        assert_eq!(f.message_id, sent.message_id);
        assert_eq!(
            alice.file_data(f.message_id).await.unwrap(),
            ("報告.pdf".into(), content.clone())
        );
        // The conversation shows the file, not its chunks.
        let h = alice.history("bob", 50).await.unwrap();
        assert_eq!(h.iter().map(|m| m.kind).collect::<Vec<_>>(), vec![MessageKind::File]);
    }
    assert_eq!(bob.file_data(sent.message_id).await.unwrap().1, content);

    // Sent from the laptop: the phone gets a copy, as an outgoing file.
    let small = data(10);
    laptop.send_file("bob", "x.txt", small.clone()).await.unwrap();
    let r = pump(&[&laptop, &phone, &bob]).await;
    assert!(r.iter().all(accepted));
    assert!(
        events(&r)
            .iter()
            .any(|e| matches!(e, Event::FileSentFromOtherDevice { to, name, .. } if to == "bob" && name == "x.txt"))
    );
    let copy = phone.files("bob").await.unwrap().pop().unwrap();
    assert!(copy.outgoing && copy.status == FileStatus::Complete);
    assert_eq!(phone.file_data(copy.message_id).await.unwrap().1, small);

    // Removing the contact removes the conversation's files.
    laptop.remove_contact("bob").await.unwrap();
    assert!(matches!(
        laptop.file_data(sent.message_id).await,
        Err(CoreError::NoSuchFile)
    ));
}

/// The first messages to a new contact carry an introduction: full chunks
/// must still fit the largest envelope. Delivered backwards, the description
/// arrives before the chunks.
#[tokio::test(flavor = "multi_thread")]
async fn chunks_and_description_in_any_order() {
    let dirs: Vec<_> = (0..2).map(|_| tempfile::tempdir().unwrap()).collect();
    let (alice, bob) = (
        reachable(dirs[0].path(), "alice").await,
        reachable(dirs[1].path(), "bob").await,
    );
    bob.add_contact(&invite(&alice).await, "alice").await.unwrap();
    let content = data(3 * CHUNK_SIZE);
    let sent = bob.send_file("alice", "big.bin", content.clone()).await.unwrap();
    bob.send_file("alice", "empty", Vec::new()).await.unwrap();

    let (bi, target) = (bob.inner.clone(), alice.inner.me().device_id);
    let mut sealed: Vec<Vec<u8>> = bob
        .inner
        .db_core(move |s| {
            let due = s.due_outbox(u64::MAX / 2, 100)?;
            due.into_iter()
                .filter(|i| i.target_device == target)
                .map(|item| s.atomic(|s| seal(s, &bi, &item, 1))?.envelope())
                .collect()
        })
        .await
        .unwrap();
    assert_eq!(sealed.len(), 1 + 3 + 1 + 1, "routes, 3 chunks, 2 descriptions");
    // The contact request first (it makes Bob known), then everything else backwards.
    sealed[1..].reverse();
    let ai = alice.inner.clone();
    let r: Vec<Opening> = alice
        .inner
        .db_core(move |s| {
            sealed
                .iter()
                .map(|b| s.atomic(|s| open(s, &ai, &unseal(&ai, b).unwrap(), 2)))
                .collect()
        })
        .await
        .unwrap();
    let refusals: Vec<_> = r.iter().filter_map(|r| r.as_ref().err()).collect();
    assert!(refusals.is_empty(), "{refusals:?}");
    assert_eq!(completions(&r), vec![true, true], "the empty file completes at once");
    let files = alice.files("bob").await.unwrap();
    assert_eq!(files.len(), 2);
    assert_eq!(alice.file_data(sent.message_id).await.unwrap().1, content);
    let empty = files.iter().find(|f| f.name == "empty").unwrap();
    assert_eq!(alice.file_data(empty.message_id).await.unwrap().1, Vec::<u8>::new());
}

#[tokio::test(flavor = "multi_thread")]
async fn damaged_and_unfinished_files_are_not_handed_out() {
    let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    let (alice, bob, _) = super::rules::trio(&dirs).await;
    let content = data(CHUNK_SIZE + 1);

    // Damaged: the chunks do not match the hash.
    let mut o = offer([1; 16], &content);
    o.sha256[0] ^= 1;
    let p = payload(&bob, Content::File(o));
    assert!(accepted(&raw(&bob, &alice, &p).await));
    let id = p.message_id;
    assert!(matches!(alice.file_data(id).await, Err(CoreError::FileIncomplete)));
    assert!(accepted(
        &raw(&bob, &alice, &payload(&bob, chunk([1; 16], 0, &content[..CHUNK_SIZE]))).await
    ));
    let r = raw(&bob, &alice, &payload(&bob, chunk([1; 16], 1, &content[CHUNK_SIZE..]))).await;
    assert_eq!(completions(&[r]), vec![false]);
    assert!(matches!(alice.file_data(id).await, Err(CoreError::FileCorrupt)));

    // Chunks beyond the file, sent before its description, are dropped.
    let stray = payload(&bob, chunk([2; 16], 5, b"x"));
    assert!(accepted(&raw(&bob, &alice, &stray).await));
    let o = offer([2; 16], b"y");
    let p = payload(&bob, Content::File(o));
    assert!(accepted(&raw(&bob, &alice, &p).await));
    let files = alice.files("bob").await.unwrap();
    let f = files.iter().find(|f| f.message_id == p.message_id).unwrap();
    assert_eq!((f.received, f.status), (0, FileStatus::Incomplete));
    let r = raw(&bob, &alice, &payload(&bob, chunk([2; 16], 0, b"y"))).await;
    assert_eq!(completions(&[r]), vec![true]);
    assert_eq!(
        alice.file_data(p.message_id).await.unwrap(),
        ("a.bin".into(), b"y".to_vec())
    );

    // Not a file message.
    let text = bob.send("alice", "hi").await.unwrap();
    assert!(matches!(bob.file_data(text).await, Err(CoreError::NoSuchFile)));
    assert!(matches!(
        bob.send_file("alice", "huge", vec![0; MAX_FILE_BYTES + 1]).await,
        Err(CoreError::FileTooLarge)
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn rules_for_files() {
    let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    let (alice, bob, _) = super::rules::trio(&dirs).await;
    let file = |o: FileOffer| payload(&bob, Content::File(o));

    let mut o = offer([1; 16], b"abc");
    o.chunks = 2;
    refused(&raw(&bob, &alice, &file(o)).await, "invalid file description");
    let mut o = offer([1; 16], b"abc");
    o.size = MAX_FILE_BYTES as u64 + 1;
    o.chunks = crate::files::chunk_count(o.size);
    refused(&raw(&bob, &alice, &file(o)).await, "invalid file description");
    let mut o = offer([1; 16], b"abc");
    o.name = "../../.bashrc".into();
    refused(&raw(&bob, &alice, &file(o)).await, "invalid file description");

    assert!(accepted(&raw(&bob, &alice, &file(offer([1; 16], b"abc"))).await));
    refused(
        &raw(&bob, &alice, &file(offer([1; 16], b"other"))).await,
        "file id already used",
    );

    for (index, data) in [
        (0, vec![]),                  // empty
        (0, vec![0; CHUNK_SIZE + 1]), // too large
        (1, b"abc".to_vec()),         // beyond the described file
        (0, b"ab".to_vec()),          // wrong length for the described file
        (u32::MAX, b"abc".to_vec()),  // beyond any file
    ] {
        let p = payload(&bob, chunk([1; 16], index, &data));
        refused(&raw(&bob, &alice, &p).await, "invalid file chunk");
    }

    // Copies of sent files only come from our own devices.
    let p = payload(
        &bob,
        Content::SentFile {
            peer: alice.inner.me().account_id,
            file: offer([3; 16], b"x"),
        },
    );
    refused(&raw(&bob, &alice, &p).await, "sync message from another account");
}

#[tokio::test(flavor = "multi_thread")]
async fn rules_for_files_from_own_devices() {
    let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    let (laptop, phone, _bob) = alice_two_devices_and_bob(&dirs).await;
    refused(
        &raw(&phone, &laptop, &payload(&phone, Content::File(offer([1; 16], b"x")))).await,
        "file from an own device",
    );
}
