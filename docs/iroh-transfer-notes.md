# iroh data-transfer: state, shipped improvements, and the two deferred designs

Research pass: 2026-11-12, branch `iroh-upgrade`. Scope was the iroh 1.0.3
dependency and Portty's file-transfer protocol riding it.

## Where things stand

Stack: iroh 1.0.3 QUIC (`noq` transport) → one bidirectional stream per
connection → length-prefixed postcard frames → XChaCha20-Poly1305 sealed
envelopes → `portty_protocol::Frame`, with `FileChunk` frames carrying the
payload. iroh itself is current (1.0.2 fixed a relay vulnerability; 1.0.3
includes it) and the endpoint config (keepalive 10 s, idle 30 s, 4 MiB stream /
16 MiB connection / 8 MiB send windows, pkarr DNS discovery, relay fallback) is
sound. No datagrams or extra streams are used; everything multiplexes over the
one sealed channel.

## Shipped on this branch

> **2026-12-22:** items 1 and 2 are not in `master` any more (`a0294e5`). Every
> released app and computer program speaks wire v11, and v12 would not connect to
> them. `git revert a0294e5` brings both back when a v12 release is planned.

1. **256 KiB file chunks** (was 16 KiB). Framing cost is per chunk - one AEAD
   seal, one postcard encode, one length-prefix write - so 16 KiB chunks meant
   65,536 sealed frames per GiB. The 16-deep outbound queue now keeps ~4 MiB in
   flight, matching the QUIC stream window. Wire v12 (`FILE_CHUNK_BYTES` maps
   `seq` to byte offset, so it is semantic wire state - both peers must agree).
2. **Deterministic phone-side chunk filling.** The phone's upload path did one
   `read()` per chunk; a short read produced a short chunk, so `seq` numbering
   was not deterministic across `FileRetry` resumes of the same file. It now
   fills chunks to whole `FILE_CHUNK_BYTES` exactly like the host download path.
3. **Remembered-download cap 8 → 32** (`MAX_REMEMBERED_DOWNLOADS`). Entries are
   `PathBuf`s; 8 evicted resume contexts far too fast in practice.
4. **Stale comment fixed**: the commit-before-ack "cliff" at
   `iroh_serve.rs` already had its mitigation - `commit_host_handshake` stages
   the phone's pre-rotation token as a one-use grace credential *before* the
   ack is sent, so a phone that missed the ack reconnects like any other missed
   rotation. Only the first-pair path has no grace, by design.
5. **`PORTTY_RELAY_URL`** host override: point the daemon at a self-hosted
   iroh relay (`RelayMode::custom`) or disable relays entirely, instead of
   always depending on n0's public infrastructure.

## Deferred: dedicated transfer stream (head-of-line isolation)

Today a bulk transfer shares the single ordered stream with terminal output, so
a lost packet head-of-line-blocks keystrokes, and a chatty terminal delays
chunks. The 256 KiB chunk change removes most of the *throughput* cost of this,
but the *latency* coupling remains.

Design sketch, for when it is built:

- The handshake derives per-direction envelope keys via HKDF. A second channel
  needs its own HKDF labels (e.g. `portty-file-host->phone` /
  `portty-file-phone->host`) derived from the same handshake secret, with its
  own strictly-consecutive sequence-number space. Do NOT reuse the control
  channel's counters - the replay-proof argument is per-counter-space.
- After the handshake, the phone opens a second bi-stream on the same QUIC
  connection (`open_bi`) with a one-byte channel header, or the host advertises
  willingness first (a new append-only `Frame` on the control channel, plus a
  `PROTOCOL_VERSION` bump).
- Only `FileChunk`/`FileDone`/`FileErr`/`FileRetry` move to the new channel;
  `FileGetReq`/`FilePutReq` stay on control so transfer *initiation* stays
  ordered with respect to session commands.
- Flow control: the download task currently backpressures through the shared
  16-frame `out_tx`; the new channel gets its own bounded queue so a stalled
  file can never fill the control channel's queue (the reverse of today).
- Tests: extend `crates/transport/tests/iroh_e2e.rs` with a transfer over the
  second stream, including resume and mid-transfer disconnect.

Estimated as a multi-day change touching handshake derivation, transport,
host serving loop, and the Tauri core simultaneously - too large to land
blind alongside the chunk-size change, hence deferred with the design written
down.

## Deferred: verified streaming (bao/BLAKE3 tree) and O(tail) resume

Verification today is whole-file BLAKE3, checked once at `FileDone`, and a
resume re-hashes the entire prefix from offset 0 (the host's one-consistent-
read fix for #42 makes this mandatory given a single whole-file digest). Costs:

- A corrupt chunk mid-file is detected only after the whole transfer; one
  flipped bit costs a full re-transfer (`MAX_DOWNLOAD_RESTARTS` bounds this).
- A resumed 4 GiB transfer re-reads ~4 GiB on the host just to recompute the
  digest of bytes the phone already verified.

The fix is a bao-style outboard tree: the initiating side hashes the file into
a BLAKE3 tree, sends chunk/subtree hashes ahead of (or alongside) the data, and
each chunk is verified on arrival. Resume then only needs the tail's ranges,
and corruption is caught at its chunk. The `blake3` crate already in the tree
supports everything needed (`update`, `finalize`, and chunk-level hashes via
the `Hasher`'s internal tree).

Wire shape when built: new append-only frames (e.g. `FileTree { id, size,
chunk_hashes }` sent once before the first chunk, `FileChunkHash` if the tree
is too large for one frame), one `PROTOCOL_VERSION` bump, and both sides
updated together. Deliberately not smuggled into the v12 bump: it changes
transfer semantics far beyond a constant, and deserves its own flag-day with
its own tests.

## Explicitly not planned

- **Datagrams for keystrokes** - correct today, and datagrams are unreliable
  (must re-send on loss); not worth the complexity for single-digit-ms gains.
- **Capability negotiation** - the flag-day model (MIN == latest) is a stated
  design decision; revisit only if release cadence makes simultaneous upgrades
  genuinely painful.
