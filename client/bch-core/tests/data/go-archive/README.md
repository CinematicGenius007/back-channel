# Go archive fixture

Generated with `go test -run '^TestWriteRustArchiveFixture$' -count=1` in a temporary
copy of `code/`, using the Go archive implementation directly. The generator opened
`archive/0123456789abcdef` with a 32-byte all-zero test key and wrote the corresponding
SHA-256 prefix to `archive/key.id`. It then called `add` on channel `con` (kind `channel`,
E2E enabled) with these frames:

| ID | Timestamp in Unix ms | Type | Payload |
| --- | --- | --- | --- |
| 1 | 1704067200000 | msg | hello from Go |
| 2 | 1704067200001 | msg | deleted |
| 3 | 1706745600000 | file | hello.txt, fid fixture, sha256 test, size 11, epoch 3 |

The generator called `bind("con", "fixture.1")` and tombstoned ID 2. Go's random
nonces make each regeneration produce different ciphertext.
