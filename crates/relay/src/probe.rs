//! Checks for the monitor: a self-test that reaches the relay from outside,
//! the way clients do, and what the machine does with memory.

use sealtor_proto::{Frame, read_frame, write_frame};
use sealtor_transport::{Lane, Transport};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// How long the self-test waits (a fresh onion circuit can take a while).
const SELF_TEST_TIMEOUT: Duration = Duration::from_secs(120);

/// The outcome of the last self-test.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SelfTest {
    pub at_unix: u64,
    pub ok: bool,
    /// How long it took.
    pub secs: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Connects to `address` over a fresh circuit and asks something that
/// changes nothing: an acknowledgement for a mailbox that does not exist.
pub async fn self_test(transport: Arc<dyn Transport>, address: String) -> SelfTest {
    use rand_core::RngCore;
    let started = Instant::now();
    let mut salt = [0u8; 16];
    rand_core::OsRng.fill_bytes(&mut salt);
    let attempt = async {
        let mut s = transport
            .connect(&address, Lane::new("relay-self-test", &[&salt]))
            .await
            .map_err(|e| format!("cannot connect: {e}"))?;
        let mut secret = [0u8; 32];
        rand_core::OsRng.fill_bytes(&mut secret);
        write_frame(&mut s, &Frame::MailboxAck { secret, up_to_seq: 0 })
            .await
            .map_err(|e| format!("cannot send: {e}"))?;
        match read_frame(&mut s).await {
            Ok(Some(Frame::MailboxAckOk)) => Ok(()),
            Ok(Some(f)) => Err(format!("unexpected answer: {f:?}")),
            Ok(None) => Err("the connection closed without an answer".to_string()),
            Err(e) => Err(format!("no answer: {e}")),
        }
    };
    let result = match tokio::time::timeout(SELF_TEST_TIMEOUT, attempt).await {
        Ok(r) => r,
        Err(_) => Err(format!("no answer within {} s", SELF_TEST_TIMEOUT.as_secs())),
    };
    SelfTest {
        at_unix: crate::status::unix_now(),
        ok: result.is_ok(),
        secs: started.elapsed().as_secs_f64(),
        error: result.err(),
    }
}

/// Whether this process can be swapped out (Linux): the machine has swap
/// on and the relay's cgroup does not forbid it (the systemd service sets
/// `MemorySwapMax=0`). Stored mail could then reach the disk. `None` when
/// this cannot be told.
pub fn swap_on() -> Option<bool> {
    if !swap_in(Path::new("/proc/swaps"))? {
        return Some(false);
    }
    Some(!cgroup_forbids_swap(
        &std::fs::read_to_string("/proc/self/cgroup").unwrap_or_default(),
        Path::new("/sys/fs/cgroup"),
    ))
}

/// cgroup v2: the process's group, from `/proc/self/cgroup`, has
/// `memory.swap.max` at 0.
fn cgroup_forbids_swap(self_cgroup: &str, root: &Path) -> bool {
    let Some(group) = self_cgroup.lines().find_map(|l| l.strip_prefix("0::")) else {
        return false;
    };
    let file = root.join(group.trim_start_matches('/')).join("memory.swap.max");
    std::fs::read_to_string(file).is_ok_and(|t| t.trim() == "0")
}

fn swap_in(path: &Path) -> Option<bool> {
    let text = std::fs::read_to_string(path).ok()?;
    // A header line, then one line per swap area.
    Some(text.lines().skip(1).any(|l| !l.trim().is_empty()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sealtor_relay::{Limits, new_store, serve};
    use sealtor_transport::TcpTransport;

    #[tokio::test]
    async fn self_test_reaches_a_relay() {
        let t: Arc<dyn Transport> = Arc::new(TcpTransport::new("127.0.0.1:0", None));
        let listener = t.listen(&[0; 32]).await.unwrap();
        let address = listener.public_address();
        let store = new_store(Limits::default());
        tokio::spawn(serve(listener, store.clone()));
        let r = self_test(t.clone(), address).await;
        assert!(r.ok, "{r:?}");
        assert_eq!(store.lock().await.snapshot().mailboxes, 0, "it opened nothing");

        let r = self_test(t, "127.0.0.1:1".into()).await;
        assert!(!r.ok);
        assert!(r.error.unwrap().starts_with("cannot connect"));
    }

    #[test]
    fn swap_from_proc() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("swaps");
        std::fs::write(&p, "Filename Type Size Used Priority\n").unwrap();
        assert_eq!(swap_in(&p), Some(false));
        std::fs::write(&p, "Filename Type Size Used Priority\n/swapfile file 1024 0 -2\n").unwrap();
        assert_eq!(swap_in(&p), Some(true));
        assert_eq!(swap_in(&dir.path().join("none")), None);

        let group = dir.path().join("system.slice/sealtor-relay.service");
        std::fs::create_dir_all(&group).unwrap();
        let cg = "0::/system.slice/sealtor-relay.service\n";
        assert!(!cgroup_forbids_swap(cg, dir.path()), "no file: not known to be off");
        std::fs::write(group.join("memory.swap.max"), "max\n").unwrap();
        assert!(!cgroup_forbids_swap(cg, dir.path()));
        std::fs::write(group.join("memory.swap.max"), "0\n").unwrap();
        assert!(cgroup_forbids_swap(cg, dir.path()));
        assert!(!cgroup_forbids_swap("1:name=x:/\n", dir.path()), "cgroup v1");
    }
}
