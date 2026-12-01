//! Payloads that a real contact encrypted (authorization rules).
//! See `sealtor_core::fuzzing::Harness::{payload, payload_mutated}`.
#![no_main]
use libfuzzer_sys::fuzz_target;
use sealtor_core::fuzzing::Harness;
use std::sync::LazyLock;

static H: LazyLock<Harness> = LazyLock::new(Harness::new);

fuzz_target!(|data: &[u8]| {
    // Half the inputs mutate a valid payload, half are decoded as-is.
    match data.split_first() {
        Some((flag, rest)) if flag & 1 == 0 => H.payload_mutated(rest),
        Some((_, rest)) => H.payload(rest),
        None => return,
    };
});
