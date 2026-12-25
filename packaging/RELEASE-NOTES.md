# Portty release notes

Version numbers identify the product; mobile build numbers and source snapshots
identify a particular submission. The entries below distinguish published CLI
artifacts from recorded mobile submissions. Store approval and availability have
not been independently checked for this history.

## Unreleased

- Add a built-in **demo** to the phone app. "Try the demo" on the first screen, on
  the pairing screen while no computer is saved, and in About opens the app with a sample
  computer: a terminal that answers a few commands, a coding agent that asks for
  approval, and an agent shown as text. All of it is sample text kept inside the
  app. Nothing is run or downloaded, and nothing typed there leaves the phone. A
  strip on every screen says so and has a way out; a real connection comes back
  afterwards. Meant for people without their
  computer at hand, and for App Review. In iOS build 1.35. Checked with automated
  tests, in a browser and in the iOS Simulator; the build was installed and
  started on an iPhone.
- Hide the Download button on iPhone. iOS does not let the app save into the file
  its Save dialog makes, so the button could only show an error there. Android
  keeps it.
- Add a **Text** view to the phone's terminal, next to Fit and 1:1. A coding
  agent running in a shared terminal now shows as readable text at phone size:
  messages, replies, file changes, and its questions as a list with a Confirm
  button. The computer keeps the full program, and both can type. It opens by
  itself when an agent's screen appears. Nothing changes on the computer side;
  it works with the released computer program (0.1.3). Uploaded to App Store
  Connect for TestFlight as iOS build 1.33 on 2026-12-22. The installed app was
  only checked to open on an iPhone; the view itself has not been tested there,
  on Android, or with a Windows computer.
- Make the **Text** view work with **OpenCode** and **Codex** as it does with
  Claude Code: messages, replies, file changes, and permission questions as
  buttons. Any other full-screen program can be read as text too, by tapping
  Text: its panels stand one under the other, and a tap brings up the keyboard.
  Not in a build yet. Tested in a browser with the real OpenCode 2.6.6, Codex
  0.179.0 and Claude Code against a fake AI server, not yet on a phone.
- Send messages to Codex. It took a message and its Enter as pasted text, so the
  message stayed in the input box.
- Keep the Text view readable after the computer's window is made narrower.
- Make the connection between the phone and the computer steadier. These fixes
  come from Corvux's sync work and need no wire change, so old and new versions
  still connect to each other. Uploaded to App Store Connect for TestFlight as
  iOS build 1.34 on 2026-12-22; the computer side is not in a CLI release yet.
  Covered by automated tests, but not yet tried by hand on a phone.
  - Fix a freeze when files moved both ways at once, or when a file was sent
    while the terminal printed a lot. Each side waited for the other to read, and
    the link looked healthy but never moved again. An updated computer program is
    enough to stop it, also with a phone that has the older app.
  - Keep the terminal moving on the phone during a large upload.
  - Stop a connection attempt that gets no answer: 20 seconds to reach the
    computer, then 15 seconds for each reply. Waiting for someone to confirm the
    pairing code is not limited.
  - Reconnect as soon as the phone has a network again, unless the user had
    disconnected.
  - Make pairing codes from the computer's current addresses, not those it had at
    startup, and leave out addresses a phone cannot use.
  - Deliver the last message before the computer closes a link, so an unpaired
    phone is told so instead of seeing a lost connection.
  - Limit what a device that has not paired can make either side hold in memory.
- Send long messages from the phone's message box. About 60 letters or more
  used to stay in an agent's input box instead of being sent.
- Improve the mobile app's session and approval screens: larger touch controls,
  readable session/host headers, focused approval review with conversation
  context, and an explicit end-session confirmation. Load workspace folders
  when no default is saved and label Home/Workspace paths correctly.
- Keep unsent terminal and agent drafts when navigating within the current
  connection, close open panels before Android Back leaves a session, prevent
  Enter from submitting during text composition, and reveal pairing verification
  with clearer setup-code guidance. Drafts remain in memory and are cleared
  across connection changes.
- Pair by QR on networks whose DNS refuses `dns.iroh.link`. The app and the
  computer program still ask the network's DNS first, and now fall back to
  public resolvers (Cloudflare, Google) only when it fails. Before, such a
  network stopped the computer publishing its address, and a phone that
  scanned the QR failed with "No addressing information available". Both the
  app and the computer program need this release for the full fix.
- Allow automated UI testing to skip the app lock only on a **debug iOS
  simulator**, with `PORTTY_TEST_NO_LOCK=1`. Release builds and physical phones
  ignore that override; other values do not enable it.
- Keep biometric enforcement active when a native platform IPC check fails,
  rather than treating the phone as a browser. Retry failed checks instead of
  caching an exemption.
- Align the iOS configuration and release assertions with recorded build 1.30.
  This restores the submitted build's version baseline; the next upload must
  use a new, unused build number.
- Change the first-run screen so it no longer shows install commands, platform
  tabs or a Copy button. It now says that Portty runs on the user's own
  computer, lists the pairing steps and links to the setup guide. The terminal
  header, the folder sheets and the approval cards now name the computer where
  the action happens, for example "The coding agent on Desk Mac wants to run a
  command." Uploaded to App Store Connect and submitted to App Review as iOS build 1.32 on 2026-12-06 (source tag `ios-v0.1.3-build1.32`). Store approval has not been checked.

These changes are development work, not a new store or CLI release. The product
version remains 0.1.3 and the wire protocol remains 11.

## 0.1.3 - iOS build 1.30 (App Review submission recorded 2026-10-31)

Changes after the recorded Android 1027 source snapshot:

- Upgrade to Tauri 2.12 so builds made with the newer iOS SDK launch correctly.
- Show the QR scanner camera preview on iOS.
- Make iOS file uploads work and refuse downloads that iOS cannot save.
- Keep file transfers working while the app lock is enabled.
- Recover a reconnect that missed one token rotation, using a one-use previous
  token. Revoked tokens remain refused.
- Keep the agent picker's "Start new" action reachable when its folder list is
  long, and fix pairing/host-stop lifecycle problems.
- Patch dependency advisories, make the iOS app iPhone-only, and update its
  privacy and encryption declarations.

The release source was [copied to the public repository on 2026-10-31](https://github.com/corvuxmindware/portty/commit/3ef05c66f71e25588b153a6cea7cbae80e4e25f1).
This source includes fixes newer than the CLI archives and Android submission
below, despite sharing their product version. Wire protocol: **11**.

## 0.1.3 - Android build 1027 (Play submission recorded 2026-10-15)

First recorded Google Play submission, for Android 10 and newer. Changes after
the CLI 0.1.3 source snapshot:

- Fix crashes when Android recreates the activity, and fix file upload/download.
- Hold terminal typing until a resumed connection is confirmed alive, and say
  clearly when the old session ended.
- Fix hardware-keyboard typing, status-bar contrast, and startup flashes.
- Add installation help, an About screen, and open-source licence notices.
- Show pairing, reconnect, and version-mismatch errors in plain words.
- Exclude app data from Android backup and phone-to-phone transfer, keep device
  identifiers out of routine logs, and strip local machine paths from builds.

Wire protocol: **11**. The recorded submission does not establish the current
Play track or rollout status.

## 0.1.3 - CLI (published 2026-10-08)

Available as [Windows, Linux, and macOS downloads](https://github.com/corvuxmindware/portty-releases/releases/tag/v0.1.3).
WinGet, Homebrew, and Scoop currently point to these archives, rather than being
separately compiled versions of the later mobile source.

- Pair with a QR or ticket and confirm matching six-digit codes on both devices;
  pairing is opened explicitly with `portty pair`.
- Harden pairing, reconnects, revocation, credential persistence, file transfers,
  and approval scoping.
- Resume conversations started by the agent's own CLI and report installed agent
  providers before selection; update to Agent Client Protocol 2.0.
- Choose terminal folders from the phone.
- Fix Windows agent launchers, daemon status/stop/revoke, and PTY reader cleanup.
- Publish the source and release archives under Apache-2.0 with licence notices.

Wire protocol: **11**. Update the phone app and computer program together;
0.1.2 and earlier use a different protocol generation.

## Historical implementation notes

The sections below preserve development checkpoints and their verification at
the time. They are not pending releases. This is not a continuous protocol
history: v6-v8 and v11 did not receive their own entries in this older log.

## Historical - protocol v10

### ⚠️ Flag-day: the host and the phone must upgrade together

`PROTOCOL_VERSION` is **10**. Same rule as always - one wire generation, no
negotiation, so a v10 host refuses a v9 phone and vice versa, failing closed
before any application data moves. Ship the phone build and roll `portty-host` to
every laptop together.

### Open a terminal in your home directory, chosen from the phone

Before this, the only folders a phone could reach were inside the workspace root -
and the workspace root could only be widened **on the laptop**, with
`PORTTY_WORKSPACE`. That is no good for a product whose premise is reaching a
machine from your phone: the person holding the phone is the one who needs a
different folder.

The host now declares a set of **roots** and the phone picks among them - by
default the workspace and the user's home. New `TerminalRoot`,
`RequestKind::ListTerminalRoots` / `ListDirsIn` / `NewSessionInRoot`, and
`Frame::TerminalRoots` (index 43). All pure appends; `NewSessionIn` and
`ListWorkspaceDirs` stay frozen and still mean "relative to the workspace".

- **Roots are host-declared, and the phone asks.** An operator can restrict with
  `PORTTY_TERMINAL_ROOTS=workspace`, and a request naming a root this host does not
  serve is **refused, not substituted**. A typo (`hoem`) names no root rather than
  reading as "serve everything". The workspace is always served.
- **Still no absolute paths on the wire.** `rel` is relative to the chosen root and
  the host re-resolves it with the same `resolve_within` - normalize, canonicalize,
  re-check containment - so traversal and escaping symlinks are refused exactly as
  before, per root.
- **Terminals only, by construction.** `NewAgentSessionIn` cannot name a root, so an
  agent still cannot start outside the workspace. That confinement is a real
  boundary - the chosen directory is also the agent's ACP file-access sandbox root -
  and it is unchanged.
- **Why this is not a widening for terminals:** a paired phone can already open a
  shell and run `ls /`; there is no read-only pairing tier. What the roots add is
  convenient enumeration, which is precisely why they stop short of the agent path.

The phone-local default folder (from v9, unchanged wire) is now root-qualified,
stored as `root:rel`. **Values written before v10 have no prefix and still mean the
workspace** - that is the migration, and it is covered by a test, because getting it
wrong would silently move every existing default to a same-named folder under home.

### Verification status

Laptop-verified green: root Rust 354 tests · protocol 45 (incl. the index-43 frame,
the three appended requests, and `TerminalRoot`'s own tags, pinned now so the order
is a contract from here on) · tauri 43 · app `tsc` clean + 156 vitest + production
build · decoder fuzz 3 × 1000 runs, no crashes · clippy `-D warnings` clean on both
workspaces.

**Not device-validated:** the root switcher and starring a folder under home on a
physical phone. The secret-scan job did not run locally (`gitleaks` is not installed
on the build machine), and no Windows runner exercised the drive-letter-free
`home_dir()` path.

## Historical - protocol v9

### ⚠️ Flag-day: the host and the phone must upgrade together

`PROTOCOL_VERSION` is now **9** (was 8), and `MIN_SUPPORTED_PROTOCOL_VERSION ==
PROTOCOL_VERSION` by design - one wire generation, no negotiation. A v9 host will
not accept a v8 phone and vice versa; the mismatch fails closed before any
application data moves, and each side shows the directional "update the older
side" message.

**Rollout - together, not one before the other:**

1. Ship the new phone build (TestFlight / Play) from this commit.
2. Roll the new `portty-host` / CLI to every laptop at the same time.

### Phone terminals open where you tell them

- **Fixed: a phone shell ignored the workspace entirely.** `spawn_shell` never
  applied `iroh_serve::workspace_dir()`, and portable_pty does not inherit the
  daemon's cwd - so every phone terminal opened in HOME (`%USERPROFILE%` on
  Windows) rather than `PORTTY_WORKSPACE` or the launch directory, exactly the
  trap `workspace_dir`'s own doc comment warns about. The agent spawn and the
  local browser proof each applied it themselves, which is why the proof looked
  correct. **This half is a behaviour fix, not a wire change** - an old phone
  against a new host also lands in the right directory.
- **New: choose the folder.** A "Session in folder…" button browses the host's
  workspace and opens a shell in the directory you pick, reusing the v6
  `ListWorkspaceDirs` listing and the agent picker's folder browser rather than
  adding a second one. New request `RequestKind::NewSessionIn` (index 16, pure
  append); `NewSession` / `NewSessionSized` stay frozen and keep meaning "the
  workspace root". "+ New session" is unchanged and still one tap.

  Scope note: for an agent, the chosen directory is also its ACP file-access
  sandbox root, so picking deeper strictly narrows reach. For a **shell it is not
  a security boundary** - a terminal can `cd` anywhere its user can reach. The
  same `workspace::resolve_within` still normalizes, canonicalizes and re-checks
  containment (traversal and escaping symlinks are refused, not clamped), so the
  phone cannot name a directory the host will not vouch for.

### Verification status

Laptop-verified green: transport 137 · protocol 44 (incl. the index-16 round-trip
and the previously unpinned `ListAgentProviders` tag) · host 121 (incl. a PTY
probe that asks the shell its own `pwd`, and the chosen-directory accept/refuse
pair over real iroh) · tauri 39 · app `tsc` clean + 156 vitest + production build
· decoder fuzz 3 × 1000 runs, no crashes.

**Not device-validated:** the "Session in folder…" sheet on a physical phone, and
the v9 handshake against a rebuilt host. The secret-scan job did not run locally
(`gitleaks` is not installed on the build machine).

## Historical - protocol v5 (iOS build 1.11 · Android versionCode 1007)

### ⚠️ Flag-day: the host and the phone must upgrade together

`PROTOCOL_VERSION` is now **5** (was 4), and `MIN_SUPPORTED_PROTOCOL_VERSION == PROTOCOL_VERSION`
by design - Portty runs exactly one wire generation with no downgrade or capability
negotiation (see `crates/transport/src/frame.rs`). A v5 host will **not** accept a v4
phone, and a v5 phone will **not** connect to a v4 host; the mismatch fails closed before
any application data is exchanged.

**Rollout - do these together, not one before the other:**

1. Cut and ship the new phone build (TestFlight / Play) built from this commit.
2. Roll the new `portty-host` / CLI to laptops at the same time.

A phone left on the old build shows a first-class, directional message instead of a
cryptic error:

> This phone is running an older Portty version than the laptop. Update Portty from the
> App Store, then reconnect.

…and the laptop side shows the mirror ("update the laptop"). This is expected during the
window where only one side has upgraded.

### What changed in the wire

- **Approval resolution now carries the outcome + who answered (#49).** When a pending
  approval is answered on another device, the dismissed card no longer vanishes silently:
  every other viewer sees e.g. *"Rejected on the laptop"*, and the Decision log records the
  outcome (allowed / rejected / cancelled) and the resolver (phone / laptop / system). New
  frame `AgentPermissionResolvedInfo` (index 39, pure append). The laptop-chat relay pipe
  is intentionally left frozen - it still dismisses the card, without the richer detail.
- **Version-mismatch message names the older side (#13).** The mismatch message now uses
  the peer's wire version (from the frame-layer rejection) to say which side to update,
  instead of a generic line. The single-generation flag-day itself is intentional, not a bug.

### Also on this release (already landed on master)

Attach spinner, "answered on another device" toast, QR-scanner torch, `portty share`
flag-guard, VT-scanner RIS/DECSTR alt-screen exit + DECCKM-aware arrows, agent-feed
reconcile-by-position, glanceable pending-approval count badge, and removal of the dead
SAS/fingerprint surface.

### Verification status

Laptop-verifiable: transport 100 · host 63 · protocol 31 (incl. the index-39 round-trip)
· tauri 7 · app `tsc` clean + 54 vitest - all green.

**Not yet device-validated** (needs an Xcode / gradle build - see
[`PUSH-SETUP.md`](PUSH-SETUP.md) §5–6): the iOS/Android app-switcher privacy covers, the
iOS release (`aps-environment=production`) entitlement, and the v5 wire behaviours
end-to-end (resolved-elsewhere detail, the flag-day mismatch message).
