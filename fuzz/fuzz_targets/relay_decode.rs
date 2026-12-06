#![no_main]

// Unsafe-free by design; `forbid` so it stays that way (CARGOLINT-003).
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use portty_protocol::relay::{HostToRelay, RelayToHost};

// The relay wire (named pipe between `portty share` processes and the daemon)
// decodes postcard frames in two shapes. One harness: the first byte selects
// the direction - same format family, shared corpus (interleaved fuzzing);
// the payload gets the same roundtrip stability pin as the other decoders
// (harness-writing audit, HW-03).
fuzz_target!(|data: &[u8]| {
    let Some((&selector, payload)) = data.split_first() else {
        return;
    };
    match selector % 2 {
        0 => roundtrip::<RelayToHost>(payload),
        _ => roundtrip::<HostToRelay>(payload),
    }
});

fn roundtrip<T>(payload: &[u8])
where
    T: serde::Serialize + serde::de::DeserializeOwned,
{
    if let Ok(msg) = postcard::from_bytes::<T>(payload) {
        let once = postcard::to_allocvec(&msg).expect("decoded relay frame must re-encode");
        let twice = postcard::from_bytes::<T>(&once)
            .and_then(|m2| postcard::to_allocvec(&m2))
            .expect("re-encoded relay frame must decode + encode again");
        assert_eq!(once, twice, "relay roundtrip is not byte-stable");
    }
}
