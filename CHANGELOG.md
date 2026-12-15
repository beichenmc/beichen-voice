# Changelog

## [0.1.4] - 2026-12-15

### Fixed
- Preserve a player's existing group in `JoinedGroup` responses when `SetGroup` fails due to a wrong password or a destroyed/non-existent group, preventing client/server group state desync.
- Broadcast disconnected `PlayerState` and resync active group membership (`JoinedGroup`) when an already-connected player re-initiates handshake via `RequestSecret`.
- Reject oversized S2C UDP payloads exceeding `MAX_ENCRYPTED_PAYLOAD_SIZE` before transmission.
- Make `whisper_distance` and legacy `whisper_distance_multiplier` parsing order-independent in `voicechat-server.properties`, with explicit `whisper_distance` always taking precedence.

### Performance
- Cache pre-expanded AES-128-GCM `SessionCipher` per player session instead of re-initializing the cipher on every UDP datagram.
- Encode outbound `GroupSound` and `PlayerSound` inner payloads once per incoming `Mic` packet and encrypt directly into a single-allocation S2C UDP frame.

### Tests
- Added unit tests for `SetGroup` failure state preservation, `RequestSecret` reconnect resync, `GroupType::Open` routing and 0-byte end-of-speech frames, oversized S2C UDP rejection, `Ping` config gating, and order-independent whisper distance config parsing.

## [0.1.3] - 2026-12-09
- Lazy 1-tick timer activation, voice-only permission/position lookups, and slim WASM release binary.
- Updated BeichenMC dependency to `v0.3.0-mc26.4`.

## [0.1.2] - 2026-12-08
- Prevented 6-byte VarInt shift overflow, raised Opus frame limit to 1400 bytes, and avoided redundant UDP copies.

## [0.1.1] - 2026-12-08
- Added GitHub Actions test, WASM build, and release workflow.
