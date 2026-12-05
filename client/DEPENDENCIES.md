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
| tokio | 1.54.1 | Provides async TCP, buffered I/O, and timeouts for protocol connections and conformance tests. |
| rustls | 0.23.46 | Verifies pinned hub certificates and negotiates TLS 1.3 using the ring provider. |
| tokio-rustls | 0.26.6 | Runs the rustls handshake and encrypted I/O over Tokio TCP streams. |
| keyring | 3.6.3 | Stores the wrap key in the OS credential store. Uses `apple-native`, `windows-native`, and `sync-secret-service`, with `crypto-rust` for encrypted Secret Service sessions and `vendored` to build D-Bus on Linux without system headers. |
| tempfile | 3.23.0 | Creates private same-directory temporary files and atomically replaces the destination after syncing. |
| chrono | 0.4.42 | Converts Unix milliseconds to UTC month names and computes calendar month boundaries for retention. Only the `std` feature is enabled. |
