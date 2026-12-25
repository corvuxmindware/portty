#![no_main]

// Unsafe-free by design; `forbid` so it stays that way (CARGOLINT-003).
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;

// Decode-only coverage proved postcard never panics on arbitrary bytes; the
// roundtrip additionally exercises the serializer side of every Frame variant
// and pins decode(encode(f)) to be byte-stable - the append-only wire contract
// makes asymmetric serde a bug worth catching (harness-writing audit, HW-02).
// A panic here is a real finding, not harness noise.
fuzz_target!(|data: &[u8]| {
    if let Ok(frame) = portty_protocol::decode(data) {
        let once = portty_protocol::encode(&frame).expect("decoded Frame must re-encode");
        let twice = portty_protocol::decode(&once)
            .and_then(|f2| portty_protocol::encode(&f2))
            .expect("re-encoded Frame must decode + encode again");
        assert_eq!(once, twice, "Frame roundtrip is not byte-stable");
    }
});
