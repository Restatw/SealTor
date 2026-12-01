//! See `sealtor_core::fuzzing::Harness::envelope`.
#![no_main]
use libfuzzer_sys::fuzz_target;
use sealtor_core::fuzzing::Harness;
use std::sync::LazyLock;

static H: LazyLock<Harness> = LazyLock::new(Harness::new);

fuzz_target!(|data: &[u8]| {
    H.envelope(data);
});
