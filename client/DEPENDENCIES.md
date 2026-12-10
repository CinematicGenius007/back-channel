# Rust dependencies

Crates are allowed only under `client/`. Every crate a `client/` package depends on
directly is listed here with the reason it is there. Versions are pinned exactly (`=x.y.z`)
in the package manifest, and `Cargo.lock` is committed. Adding a crate means adding a row.

## bch-core

| Crate | Version | Why |
| --- | --- | --- |
| serde | 1.0.229 | Derives the (de)serialisers for `Msg` and the other wire types so their JSON matches the Go hub's struct tags. |
| x25519-dalek | 3.0.0 | X25519 device keys and key agreement, the counterpart of Go's `crypto/ecdh`. `static_secrets` is needed because device keys are long-lived. |
| aes-gcm | 0.11.1 | AES-256-GCM for message, file and key-wrap encryption, the counterpart of Go's `crypto/cipher` GCM. |
| sha2 | 0.11.3 | SHA-256 for the key-wrap derivation and device fingerprints. |
| base64 | 0.23.1 | Standard base64, padded for sealed payloads and unpadded for public keys, as the hub expects. |
| rand | 0.10.4 | OS randomness for nonces, channel keys and device keys. |
| thiserror | 2.0.21 | Error enums without hand-written `Display` impls. |
| hex | 0.4.3 | Fingerprint formatting and the hex fields of the e2e test vectors. |
| serde_json | 1.0.154 | Encodes and decodes protocol frames and reads the shared test vectors and conformance scripts. |
| tokio | 1.54.1 | Provides async TCP, buffered I/O, process supervision, channels, and timeouts for protocol connections, route racing, and conformance tests. |
| rustls | 0.23.46 | Verifies pinned hub certificates with TLS 1.3 and relay certificates with CA roots using the ring provider. |
| ring | 0.17.14 | Verifies Ed25519 peer-storage headers. This is the same crate and version rustls already uses through its ring provider. |
| tokio-rustls | 0.26.6 | Runs the rustls handshake and encrypted I/O over Tokio streams. |
| webpki-roots | 1.0.12 | Mozilla root CA bundle used by rustls to verify `wss://` relay certificates without platform TLS libraries. |
| tokio-tungstenite | 0.30.0 | RFC 6455 WebSocket upgrade and framing over Tokio TCP and rustls streams for the relay transport (`handshake` only, keeping the ring-only rustls setup). |
| futures-util | 0.3.34 | `Stream` and `Sink` traits needed to adapt `tokio-tungstenite`'s `WebSocketStream` into an `AsyncRead + AsyncWrite` byte stream. |
| keyring | 3.6.3 | Stores the wrap key in the OS credential store. Uses `apple-native`, `windows-native`, and `sync-secret-service`, with `crypto-rust` for encrypted Secret Service sessions and `vendored` to build D-Bus on Linux without system headers. |
| tempfile | 3.23.0 | Creates private same-directory temporary files and atomically replaces the destination after syncing. |
| zip | 9.8.1 | Reads hub account exports and checks entry sizes and CRCs. Only Stored and Deflate support is enabled. |
| if-addrs | 0.15.0 | Enumerates IPv4 broadcast addresses for one-shot LAN hub discovery. |
| chrono | 0.4.42 | Converts Unix milliseconds to UTC month names and computes calendar month boundaries for retention. Only the `std` feature is enabled. |

## bch-desktop

| Crate | Version | Why |
| --- | --- | --- |
| `bch-core` | path | Hub sessions, protocol, transport, and local account storage. |
| `tauri` | 2.13.0 | Native desktop window, application lifecycle, and webview IPC. |
| `tauri-build` | 2.8.0 | Builds the application context and capability metadata. |
| `tauri-plugin-dialog` | 2.8.4 | Native attachment picker with XDG Desktop Portal on Linux. |
| `tauri-plugin-opener` | 2.7.3 | Reveals a saved download in the system file manager. |
| `tauri-plugin-notification` | 2.3.3 | Native desktop notifications for new messages when the app is unfocused. |
| `arboard` | 3.7.0 | Reads and writes system clipboard text for clipboard sync, invite links, and recovery code copying. |
| `serde` | 1.0.229 | Serializes hub previews for Tauri commands. |
| `tokio` | 1.54.1 | Coordinates frontend readiness and bounds the fingerprint probe and shutdown. |
| `serde_json` | 1.0.154 | Reads secrets backend metadata and checks the event wire contract in tests. |

npm packages, pinned exactly in `package.json` with `pnpm-lock.yaml` committed:

- `svelte`, `vite`, and `@sveltejs/vite-plugin-svelte` compile and bundle the interface.
- `@tauri-apps/api` connects the interface to Tauri commands and events. `@tauri-apps/cli` builds the desktop app and generates platform icons.
- `typescript`, `svelte-check`, and `@types/node` check the UI and Vite configuration.
- `geist` supplies the two bundled SIL OFL fonts.
