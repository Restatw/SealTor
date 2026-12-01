//! Invite and link codes pasted by the user (attacker-supplied text).
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = sealtor_core::Invite::decode(text);
        let _ = sealtor_core::LinkRequest::decode(text);
        for prefix in ["sealtor4:", "sealtor-link1:"] {
            let _ = sealtor_core::Invite::decode(&format!("{prefix}{text}"));
            let _ = sealtor_core::LinkRequest::decode(&format!("{prefix}{text}"));
        }
    }
});
