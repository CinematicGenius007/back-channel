# Contributing to backchannel

backchannel is a small, self-hosted relay for text, files, and clipboard data. The
project values boring, inspectable code over framework-heavy abstractions.

## Before you change code

- Read `CLAUDE.md` for the project invariants and security decisions.
- Read the relevant protocol or design section before changing wire behavior.
- Keep the implementation standard-library-only. Do not add a Go module dependency
  without first opening an issue to discuss it.
- Keep frames additive. Existing clients, including v1 guest clients, must continue
  to work unless a change is explicitly versioned.
- Route permission decisions through `can`, `canTarget`, or `canSend` in `code/perms.go`.
- Preserve identical errors for an unknown channel and a channel the caller cannot see.

## Local checks

Run the CI jobs on your machine before you push:

```sh
scripts/ci-local.sh            # workflow lint, Go, site, Rust client, Windows type check
scripts/ci-local.sh go         # one job
scripts/ci-local.sh linux      # Go tests on Linux with CI's Go version (needs Docker)
```

The `windows` job type-checks `bch-core` for Windows; run
`rustup target add x86_64-pc-windows-msvc` in `client/` once. Windows tests, the desktop
crate on Windows and the Rust client on Linux run only on GitHub. Batch commits
before pushing, so one push covers them all.

`code/build.sh` writes the six release binaries (macOS, Windows and Linux, each arm64
and amd64) to `code/dist/`. The directory is ignored and must not be committed. The
`go` job above compiles the same targets without writing them.

## Releases

Releases are built by GoReleaser from `.goreleaser.yaml` at the repository root. Pushing
a tag that starts with `v` runs `.github/workflows/release.yml`: tests and vet, then
GoReleaser, which

- builds the six binaries with `-X main.version=<tag without the v>`
- attaches one archive per target (README, LICENSE, `docs/prompts/`) and
  `checksums.txt` to a GitHub release
- commits a cask to `CinematicGenius007/homebrew-tap` and a manifest to
  `CinematicGenius007/scoop-bucket`

The workflow needs two repository secrets, `HOMEBREW_TAP_TOKEN` and
`SCOOP_BUCKET_TOKEN`: fine-grained tokens with contents write access to the tap and the
bucket only. The default `GITHUB_TOKEN` creates the release.

To try a release locally without publishing anything:

```sh
goreleaser check
goreleaser release --snapshot --clean   # output in dist/, which is ignored
```

To cut one:

```sh
git tag -a v2.1.0 -m "bch 2.1.0"
git push origin v2.1.0
```

Builds are not signed or notarized, by decision (see PLAN.md). Don't add a signing step
that needs a paid account.

## Tests

Add a focused test when behavior changes. Permission changes belong in the table-driven
matrix in `code/perms_test.go`. Hub behavior should use the loopback integration helpers
in `code/hub_test.go`. Crypto changes need both primitive tests and a relayed exchange
test in `code/e2e_test.go`.

A change to the wire protocol also needs a script in `code/conformance/` (format in its
README), because other clients replay those scripts against the hub. A change to the e2e
format needs new vectors: `go test -run TestE2EVectors -update-vectors .` rewrites
`code/testdata/e2e-vectors.json`, and other clients must then open the new file.

For concurrency changes, the race test is required. For crypto or syscall-adjacent
changes, run the cross-build script as well.

## Documentation

Documentation at the repository root is canonical. Update the smallest relevant set:

- `README.md` for first-run and everyday behavior
- `ADMIN-GUIDE.md` for hub operations and permissions
- `PUBLIC-SERVER.md` for internet-facing deployment
- `PROTOCOL.md` for wire or HTTP behavior
- `ENCRYPTION.md` for end-to-end encryption behavior
- `WINDOWS-SETUP.md` for Windows-specific instructions
- `docs/prompts/` when install, hub or join steps change: the prompts quote commands and
  output, so they go stale with them

Write for a person following commands under pressure. State prerequisites, expected
output, failure modes, and security caveats directly. Do not promise features the code
does not provide.

## Pull requests

Include what changed, why, tests run, and any compatibility or migration impact. Do not
include passwords, session tokens, private keys, hub data directories, or generated
binaries in a patch.

## The site

The public site lives in `site/`. It is a static Astro build with no runtime backend:

```sh
cd site
pnpm install
pnpm dev          # local preview
pnpm build        # writes site/dist/
```

For Cloudflare, set the project root to `site`, the build command to `pnpm build`,
and the deploy command to `pnpm run deploy`. The checked-in `site/wrangler.jsonc` configures
a Worker with static assets from `dist`; the Worker serves those assets directly, so this
uses `wrangler deploy` rather than the separate Pages direct-upload command.

The whole site is one file, `site/src/pages/index.astro`. Its ASCII figures are drawn by a
WebGL shader; without WebGL the page shows a static ASCII fallback instead.

## License

By contributing you agree that your work is released under the [MIT License](LICENSE).
