//! Length-prefixed framing with an explicit protocol version. (Forked from Corvux
//! `sync/transport/frame.rs`; same wire layout.)
//!
//! Wire format per frame:
//!
//! ```text
//!   offset  size  field
//!   0       4     payload_length (u32, big-endian; does NOT include these 4 bytes)
//!   4       2     protocol_version (u16, big-endian)
//!   6       N     postcard-encoded message
//! ```
//!
//! `payload_length` covers `protocol_version + postcard bytes`.
//!
//! # Cancel safety
//!
//! Read a stream with one [`FrameReader`] kept for the stream's life. It holds a
//! partly read frame in its own fields, so dropping a read (another
//! `tokio::select!` branch won, a timeout fired) loses nothing and the next call
//! resumes the same frame. The obvious `read_exact` version keeps those bytes
//! inside the future: one cancelled read then leaves the stream mid-frame for
//! good, and the next one takes ciphertext for a length. Corvux shipped that bug.
//!
//! [`write_frame`] is NOT cancel-safe: a dropped send can leave half a frame on
//! the wire. Never race a send and then keep using the stream.

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::error::TransportError;

/// Wire-protocol version. Portty intentionally supports exactly one phone/host
/// wire generation at a time: there is no downgrade or capability negotiation.
/// Every frame and the authenticated handshake are rejected unless the version
/// is inside [`MIN_SUPPORTED_PROTOCOL_VERSION`]..=[`PROTOCOL_VERSION`]. Frame
/// tags remain append-only, and every schema or semantic wire change bumps this
/// value so mixed builds fail closed before exchanging application data.
///
/// v5 (2026-07-23): appended `AgentPermissionResolvedInfo` (index 39) so a
/// dismissed approval card can name the outcome (allowed / rejected / cancelled)
/// and which viewer answered, instead of vanishing silently. Also added a
/// per-host-lifetime `generation` to `ScreenReset` + `OutputResume` so a warm
/// resume after a host restart repaints instead of replaying a corrupting delta
/// (#14). Rebuild host + phone together.
///
/// v4 (2026-07-21): file-transfer checksums changed from SHA-256 to BLAKE3.
/// Rebuild host + phone together; v3 is rejected explicitly.
///
/// v3 (2026-07-20): direction-separated envelope keys plus authenticated,
/// replay-checked sequence numbers. Rebuild host + phone together.
///
/// v2 (2026-07-10): added `source: SessionSource` to `SessionInfo`. A new field
/// on a struct reorders postcard encoding, so an old peer can't decode it - the
/// handshake now rejects v1 peers. Rebuild host + phone together.
///
/// v6 (2026-08-01): the phone can choose which directory an agent starts in -
/// `RequestKind::ListWorkspaceDirs` / `NewAgentSessionIn` and `Frame::
/// WorkspaceDirs`. All three are pure appends, so this bump is only needed
/// because MIN == latest (below); no existing variant moved. Rebuild host +
/// phone together.
///
/// v7 (2026-08-01): the phone can list and resume a SPECIFIC cached
/// conversation - `RequestKind::ListAgentSessions` / `ResumeAgentSession` and
/// `Frame::AgentSessions`. Pure appends again; the bump is for MIN == latest.
/// Rebuild host + phone together.
///
/// v8 (2026-08-02): SECURITY - the 6-digit PIN is removed from pairing. The
/// first-pair key is now derived from the out-of-band ticket/phrase secret ALONE
/// (`pairing::first_pair_key`), and the human step moves after the exchange as a
/// comparison code the operator confirms at the host.
///
/// This fixes an offline dictionary attack. `HMAC(secret, PIN)` gave an attacker
/// who already held the ticket exactly 20 bits to search, so one captured proof -
/// obtainable by substituting a NodeId into a ticket in transit and letting the
/// victim dial it - yielded the PIN in under a second and then paired with the
/// real host inside its enrollment window.
///
/// No `HandshakeMessage` variant changed shape, but the key derivation did, so
/// every peer must upgrade together: a v7 phone against a v8 host derives a
/// different first-pair key and fails the proof. The manual phrase also grew from
/// four words (32 bits) to six (48 bits), and 32-bit secrets plus the `portty2:`
/// compact code no longer decode. Rebuild host + phone together.
///
/// v9 (2026-08-05): the phone can choose which directory a TERMINAL opens in -
/// `RequestKind::NewSessionIn`, reusing the v6 `ListWorkspaceDirs` listing rather
/// than growing a second directory browser. A pure append, so this bump is only
/// needed because MIN == latest (below). Rebuild host + phone together.
///
/// Shipping beside it, and the reason the picker was asked for: phone-spawned
/// shells never applied `iroh_serve::workspace_dir()` at all, so they opened in
/// HOME (`%USERPROFILE%` on Windows) instead of `PORTTY_WORKSPACE` / the launch
/// dir, while the agent spawn and the local browser proof both got it right. That
/// half is a host behaviour fix, not a wire change - an old phone against a new
/// host lands in the right directory with no new frames involved.
///
/// v10 (2026-08-05): the phone can open a terminal in the user's HOME as well as
/// the workspace - `TerminalRoot`, `RequestKind::ListTerminalRoots` /
/// `ListDirsIn` / `NewSessionInRoot`, and `Frame::TerminalRoots`. Pure appends;
/// the bump is for MIN == latest.
///
/// The point is that the workspace root could only be widened on the LAPTOP
/// (`PORTTY_WORKSPACE`), which is no good for a product whose premise is reaching
/// a machine from your phone. Roots are still host-DECLARED and every `rel` is
/// still resolved and containment-checked inside one, so the wire carries no
/// absolute paths. Terminal-only by construction: `NewAgentSessionIn` stays
/// workspace-relative, because for an agent that directory is also its ACP
/// file-access sandbox root. Rebuild host + phone together.
///
/// v11 (2026-08-06): the phone can continue a conversation it never started -
/// `RequestKind::ListAgentSessionsFor`, which merges Portty's own resume cache
/// with what the agent itself remembers (ACP `session/list`) for one provider and
/// one directory. A pure append answered by the existing `Frame::AgentSessions`;
/// the bump is for MIN == latest.
///
/// The gap it closes: `ListAgentSessions` could only ever offer conversations
/// Portty spawned, so a chat started with `claude` in the laptop terminal was
/// invisible from the phone even though the adapter could resume it all along.
/// The request is provider-scoped because answering it launches that provider's
/// adapter - the phone already knows which agent's picker it is in, and making
/// the host probe all four per folder tap would be four processes for three
/// answers nobody asked for. Rebuild host + phone together.
pub const PROTOCOL_VERSION: u16 = 11;

/// Oldest generation this build can safely decode. It currently equals the
/// latest generation because postcard has no unknown-field negotiation and v4
/// changed the meaning of the file checksum bytes.
///
/// FLAG-DAY: because MIN == latest and peers do not negotiate, every bump is a
/// simultaneous-upgrade event - an un-upgraded phone/host pair cannot connect
/// and gets `PairingFailure::UnsupportedVersion`. The app maps that to a
/// first-class "update the older side" message (app/src-tauri
/// `version_mismatch_message`); call the flag-day out in the release notes
/// whenever you bump this.
pub const MIN_SUPPORTED_PROTOCOL_VERSION: u16 = PROTOCOL_VERSION;

pub const fn supports_protocol_version(version: u16) -> bool {
    version >= MIN_SUPPORTED_PROTOCOL_VERSION && version <= PROTOCOL_VERSION
}

pub fn validate_protocol_version(version: u16) -> Result<(), TransportError> {
    if supports_protocol_version(version) {
        Ok(())
    } else {
        Err(TransportError::UnsupportedProtocolVersion {
            expected: PROTOCOL_VERSION,
            found: version,
        })
    }
}

/// 1 MiB - hard cap on a single frame. Deliberately small: with count-bounded
/// queues, worst-case in-flight memory is `queue_depth × MAX_FRAME_BYTES`, so a
/// large cap (this was 16 MiB) let a modest queue balloon into gigabytes. Every
/// frame we actually send fits well under this: live output is a single PTY read
/// (a few KiB), a scrollback snapshot is bounded by the scrollback cap (≤512 KiB,
/// see `scrollback_cap_from_env`), and a `SessionList` is bounded by the session
/// count × the title cap.
pub const MAX_FRAME_BYTES: u32 = 1024 * 1024;

/// 64 KiB - cap on an inbound frame until the handshake has succeeded.
///
/// Anyone who knows the NodeId can open a stream and announce a length, and the
/// reader allocates that much before a byte of the body arrives. A handshake
/// message is a few keys and a device name, so an unauthenticated peer gets an
/// allowance of that order and not a session-sized one.
pub const HANDSHAKE_MAX_FRAME_BYTES: u32 = 64 * 1024;

/// Max time to finish reading a frame's body once its length header has arrived.
/// Generous - even a full 1 MiB frame over a poor link completes well inside
/// this; exceeding it means the peer announced a length then stalled mid-frame,
/// so the connection is effectively dead. The idle wait for the NEXT frame is
/// deliberately NOT bounded, so a healthy but quiet link is never killed (#38).
const FRAME_BODY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// Write one frame to the stream. `payload` must already be postcard-encoded.
pub async fn write_frame<W: AsyncWrite + Unpin>(
    mut w: W,
    version: u16,
    payload: &[u8],
) -> Result<(), TransportError> {
    let total = 2u64 + payload.len() as u64;
    if total > MAX_FRAME_BYTES as u64 {
        return Err(TransportError::FrameTooLarge(total as u32));
    }
    w.write_u32(total as u32).await?;
    w.write_u16(version).await?;
    w.write_all(payload).await?;
    w.flush().await?;
    Ok(())
}

const LEN_BYTES: usize = 4;
/// Length prefix + protocol version.
const HEADER_BYTES: usize = LEN_BYTES + 2;

/// Cancel-safe frame reader: one per stream, kept for the stream's life. See the
/// module docs.
pub struct FrameReader {
    /// Largest frame accepted: [`HANDSHAKE_MAX_FRAME_BYTES`] until the handshake
    /// succeeds, then [`MAX_FRAME_BYTES`].
    max_len: u32,
    header: [u8; HEADER_BYTES],
    header_filled: usize,
    /// Allocated once per frame, only after its length passed the cap.
    payload: Option<Vec<u8>>,
    payload_filled: usize,
    /// When the current frame must be complete. Fixed as soon as its length is
    /// known and kept across cancelled reads, so a caller that polls in a loop
    /// cannot keep a stalled frame alive.
    body_deadline: Option<tokio::time::Instant>,
    /// Set by any error. The stream position is unknown after one, so reading on
    /// would resynchronise at a random offset; every later call fails instead.
    poisoned: bool,
}

impl Default for FrameReader {
    /// A reader for an authenticated stream: frames up to [`MAX_FRAME_BYTES`].
    fn default() -> Self {
        Self::with_max_len(MAX_FRAME_BYTES)
    }
}

impl FrameReader {
    /// A reader for a connection that has not finished its handshake: anything
    /// over [`HANDSHAKE_MAX_FRAME_BYTES`] is refused until
    /// [`Self::lift_handshake_cap`].
    pub fn for_handshake() -> Self {
        Self::with_max_len(HANDSHAKE_MAX_FRAME_BYTES)
    }

    fn with_max_len(max_len: u32) -> Self {
        Self {
            max_len,
            header: [0; HEADER_BYTES],
            header_filled: 0,
            payload: None,
            payload_filled: 0,
            body_deadline: None,
            poisoned: false,
        }
    }

    /// The peer is authenticated: accept session-sized frames from now on.
    pub fn lift_handshake_cap(&mut self) {
        self.max_len = MAX_FRAME_BYTES;
    }

    /// Read one frame. Returns `(version, payload_bytes)`.
    ///
    /// Cancel-safe: drop the future at any point and call again on the same
    /// stream to finish the frame. After an error the reader is poisoned - drop
    /// the stream.
    pub async fn read_frame<R: AsyncRead + Unpin>(
        &mut self,
        mut r: R,
    ) -> Result<(u16, Vec<u8>), TransportError> {
        if self.poisoned {
            return Err(TransportError::MalformedFrame);
        }
        let result = self.read_frame_inner(&mut r).await;
        self.poisoned = result.is_err();
        result
    }

    async fn read_frame_inner<R: AsyncRead + Unpin>(
        &mut self,
        r: &mut R,
    ) -> Result<(u16, Vec<u8>), TransportError> {
        // The length prefix. Waiting for it is deliberately unbounded: a quiet
        // link is healthy. Checked before anything is allocated.
        while self.header_filled < LEN_BYTES {
            let n = read_some(r, &mut self.header[self.header_filled..LEN_BYTES])
                .await
                .map_err(|e| {
                    if e.kind() == std::io::ErrorKind::UnexpectedEof {
                        TransportError::Closed
                    } else {
                        TransportError::Io(e)
                    }
                })?;
            if n == 0 {
                return Err(TransportError::Closed);
            }
            self.header_filled += n;
        }
        let [l0, l1, l2, l3, ..] = self.header;
        let len = u32::from_be_bytes([l0, l1, l2, l3]);
        if len < 2 {
            return Err(TransportError::MalformedFrame);
        }
        if len > self.max_len {
            return Err(TransportError::FrameTooLarge(len));
        }

        // The length is known; the rest must now arrive promptly.
        let deadline = *self
            .body_deadline
            .get_or_insert_with(|| tokio::time::Instant::now() + FRAME_BODY_TIMEOUT);
        tokio::time::timeout_at(deadline, self.read_rest(r, (len - 2) as usize))
            .await
            .map_err(|_| {
                TransportError::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "frame body read timed out",
                ))
            })?
            .map_err(TransportError::Io)
    }

    /// The version and the payload, resuming wherever a cancelled call stopped.
    async fn read_rest<R: AsyncRead + Unpin>(
        &mut self,
        r: &mut R,
        payload_len: usize,
    ) -> std::io::Result<(u16, Vec<u8>)> {
        while self.header_filled < HEADER_BYTES {
            let n = read_some(r, &mut self.header[self.header_filled..]).await?;
            if n == 0 {
                return Err(std::io::ErrorKind::UnexpectedEof.into());
            }
            self.header_filled += n;
        }
        let payload = self.payload.get_or_insert_with(|| vec![0u8; payload_len]);
        while self.payload_filled < payload_len {
            let n = read_some(r, &mut payload[self.payload_filled..]).await?;
            if n == 0 {
                return Err(std::io::ErrorKind::UnexpectedEof.into());
            }
            self.payload_filled += n;
        }
        let version = u16::from_be_bytes([self.header[4], self.header[5]]);
        let payload = std::mem::take(payload);
        self.header_filled = 0;
        self.payload = None;
        self.payload_filled = 0;
        self.body_deadline = None;
        Ok((version, payload))
    }

    #[cfg(test)]
    pub(crate) fn is_mid_frame(&self) -> bool {
        self.header_filled > 0
    }
}

/// One cancel-safe `read`: no bytes are consumed unless it completes. `Ok(0)` is
/// end of stream.
async fn read_some<R: AsyncRead + Unpin>(r: &mut R, buf: &mut [u8]) -> std::io::Result<usize> {
    loop {
        match r.read(buf).await {
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            other => return other,
        }
    }
}

/// Read a single frame off a stream, up to [`MAX_FRAME_BYTES`].
///
/// For a one-off read that is never cancelled. Anything that reads a stream in a
/// loop, or races a read, needs one [`FrameReader`] for the whole stream.
pub async fn read_frame<R: AsyncRead + Unpin>(r: R) -> Result<(u16, Vec<u8>), TransportError> {
    FrameReader::default().read_frame(r).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[tokio::test]
    async fn roundtrip_small_frame() {
        let (a, b) = duplex(1024);
        let (mut a_r, a_w) = tokio::io::split(a);
        let (_b_r, mut b_w) = tokio::io::split(b);

        tokio::spawn(async move {
            write_frame(&mut b_w, PROTOCOL_VERSION, b"hello")
                .await
                .unwrap();
        });

        let (ver, payload) = read_frame(&mut a_r).await.unwrap();
        assert_eq!(ver, PROTOCOL_VERSION);
        assert_eq!(payload, b"hello");
        drop(a_w);
    }

    #[tokio::test]
    async fn read_rejects_oversize_header() {
        let (a, b) = duplex(64);
        let (mut a_r, _a_w) = tokio::io::split(a);
        let (_b_r, mut b_w) = tokio::io::split(b);

        tokio::spawn(async move {
            b_w.write_u32(MAX_FRAME_BYTES + 1).await.unwrap();
            b_w.write_u16(PROTOCOL_VERSION).await.unwrap();
        });

        let err = read_frame(&mut a_r).await.unwrap_err();
        assert!(matches!(err, TransportError::FrameTooLarge(_)));
    }

    #[tokio::test]
    async fn read_detects_clean_close() {
        let (a, b) = duplex(64);
        let (mut a_r, _a_w) = tokio::io::split(a);
        drop(b);

        let err = read_frame(&mut a_r).await.unwrap_err();
        assert!(matches!(err, TransportError::Closed));
    }

    /// A read that keeps losing a race against a fast timer still delivers every
    /// frame intact. With a plain `read_exact` reader the first interruption that
    /// lands mid-frame desynchronises the stream for good.
    #[tokio::test(start_paused = true)]
    async fn a_cancelled_read_resumes_the_same_frame() {
        use std::time::Duration;

        let (a, mut b) = duplex(64 * 1024);
        let (mut a_r, _a_w) = tokio::io::split(a);
        let frames: Vec<Vec<u8>> = (0..12u8)
            .map(|i| vec![i.wrapping_mul(37); 900 + usize::from(i) * 211])
            .collect();
        let mut wire = Vec::new();
        for frame in &frames {
            write_frame(&mut wire, PROTOCOL_VERSION, frame)
                .await
                .unwrap();
        }
        // Small pieces, so headers and bodies are both split across reads.
        let writer = tokio::spawn(async move {
            for piece in wire.chunks(97) {
                b.write_all(piece).await.unwrap();
                tokio::time::sleep(Duration::from_millis(3)).await;
            }
            b
        });

        let mut reader = FrameReader::default();
        let mut timer = tokio::time::interval(Duration::from_millis(1));
        let mut got = Vec::new();
        let mut interrupted = 0u32;
        tokio::time::timeout(Duration::from_secs(60), async {
            while got.len() < frames.len() {
                tokio::select! {
                    frame = reader.read_frame(&mut a_r) => {
                        let (version, payload) = frame.expect("the stream must stay in step");
                        assert_eq!(version, PROTOCOL_VERSION);
                        got.push(payload);
                    }
                    _ = timer.tick() => interrupted += u32::from(reader.is_mid_frame()),
                }
            }
        })
        .await
        .expect("every frame must arrive");
        assert_eq!(got, frames);
        assert!(interrupted > 100, "only {interrupted} reads were cut short");
        drop(writer.await.unwrap());
    }

    /// Cancelling and retrying must not restart the clock on a stalled frame.
    #[tokio::test(start_paused = true)]
    async fn a_stalled_frame_times_out_however_often_the_read_is_retried() {
        use std::time::Duration;

        let (a, mut b) = duplex(64);
        let (mut a_r, _a_w) = tokio::io::split(a);
        b.write_u32(100).await.unwrap();

        let mut reader = FrameReader::default();
        let started = tokio::time::Instant::now();
        let error = loop {
            match tokio::time::timeout(Duration::from_secs(5), reader.read_frame(&mut a_r)).await {
                Ok(result) => break result.unwrap_err(),
                Err(_) => assert!(
                    started.elapsed() < FRAME_BODY_TIMEOUT * 2,
                    "retrying kept the stalled frame alive"
                ),
            }
        };
        assert!(
            matches!(&error, TransportError::Io(e) if e.kind() == std::io::ErrorKind::TimedOut),
            "{error:?}"
        );
    }

    #[tokio::test]
    async fn before_the_handshake_a_session_sized_frame_is_refused() {
        let payload = vec![7u8; HANDSHAKE_MAX_FRAME_BYTES as usize];
        let mut wire = Vec::new();
        write_frame(&mut wire, PROTOCOL_VERSION, &payload)
            .await
            .unwrap();

        let mut reader = FrameReader::for_handshake();
        let error = reader.read_frame(wire.as_slice()).await.unwrap_err();
        assert!(matches!(error, TransportError::FrameTooLarge(_)));
        assert!(reader.payload.is_none(), "refused before allocating");
        // The stream position is unknown now, so the reader stays shut.
        assert!(reader.read_frame(wire.as_slice()).await.is_err());

        let mut reader = FrameReader::for_handshake();
        reader.lift_handshake_cap();
        let (_, got) = reader.read_frame(wire.as_slice()).await.unwrap();
        assert_eq!(got, payload);
    }

    #[tokio::test]
    async fn a_stream_that_ends_inside_a_frame_is_not_a_clean_close() {
        let mut wire = Vec::new();
        write_frame(&mut wire, PROTOCOL_VERSION, b"hello")
            .await
            .unwrap();
        for cut in [5, 8] {
            let error = read_frame(&wire[..cut]).await.unwrap_err();
            assert!(
                matches!(&error, TransportError::Io(e) if e.kind() == std::io::ErrorKind::UnexpectedEof),
                "cut at {cut}: {error:?}"
            );
        }
    }

    #[test]
    fn compatibility_window_is_explicit_and_fail_closed() {
        assert_eq!(MIN_SUPPORTED_PROTOCOL_VERSION, PROTOCOL_VERSION);
        assert!(supports_protocol_version(PROTOCOL_VERSION));
        assert!(!supports_protocol_version(PROTOCOL_VERSION - 1));
        assert!(!supports_protocol_version(PROTOCOL_VERSION + 1));
        assert!(matches!(
            validate_protocol_version(PROTOCOL_VERSION - 1),
            Err(TransportError::UnsupportedProtocolVersion {
                expected: PROTOCOL_VERSION,
                found
            }) if found == PROTOCOL_VERSION - 1
        ));
    }
}
