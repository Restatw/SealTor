//! A fresh process whose first SQLCipher connections are opened by many
//! threads at once. SQLCipher finishes its global init after SQLite reports
//! itself initialized; without `sqlcipher_ready` some of these opens fail
//! with "sqlcipher not initialized". (Own test binary = own process.)

use sealtor_storage::{DbKey, Store};
use std::sync::{Arc, Barrier};

#[test]
fn many_threads_open_the_first_databases_at_once() {
    let n = 16;
    let start = Arc::new(Barrier::new(n));
    let threads: Vec<_> = (0..n)
        .map(|_| {
            let start = start.clone();
            std::thread::spawn(move || {
                start.wait();
                Store::open_in_memory(DbKey::Raw(&[7; 32])).map(|_| ())
            })
        })
        .collect();
    for t in threads {
        t.join().unwrap().expect("open failed");
    }
}
