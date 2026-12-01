//! Wire frames from an untrusted peer or relay: decoding must never panic,
//! and whatever decodes must re-encode.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(frame) = sealtor_proto::decode(data) {
        sealtor_proto::encode(&frame).expect("a decoded frame re-encodes");
    }
});
