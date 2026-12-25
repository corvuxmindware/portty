#![no_main]

// Unsafe-free by design; `forbid` so it stays that way (CARGOLINT-003).
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use portty_transport::HandshakeMessage;

// Roundtrip pins the postcard encoding of every HandshakeMessage variant:
// decode -> encode -> decode -> encode must be byte-stable, so a variant that
// decodes but cannot re-encode identically fails loudly (harness-writing
// audit, HW-02).
fuzz_target!(|data: &[u8]| {
    if let Ok(msg) = postcard::from_bytes::<HandshakeMessage>(data) {
        let once = postcard::to_allocvec(&msg).expect("decoded message must re-encode");
        let twice = postcard::from_bytes::<HandshakeMessage>(&once)
            .and_then(|m2| postcard::to_allocvec(&m2))
            .expect("re-encoded message must decode + encode again");
        assert_eq!(once, twice, "HandshakeMessage roundtrip is not byte-stable");
    }
});
