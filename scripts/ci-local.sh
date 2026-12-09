#!/usr/bin/env bash
# Local mirror of .github/workflows/test.yml and client.yml.
#
#   scripts/ci-local.sh              # lint, go, site, client, windows
#   scripts/ci-local.sh go site      # only the named jobs
#   scripts/ci-local.sh linux        # Go tests on Linux with CI's Go version (Docker)
#   scripts/ci-local.sh windows      # clippy for bch-core's Windows code
#
# Not covered here: running anything on Windows, the desktop crate on Windows, and
# the Rust client on Linux.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)

job_lint() {
	command -v actionlint >/dev/null || { echo "actionlint not installed, skipped"; return; }
	(cd "$root" && actionlint)
}

job_go() {
	cd "$root/code"
	local unformatted
	unformatted=$(gofmt -l .)
	[ -z "$unformatted" ] || { echo "gofmt: $unformatted"; return 1; }
	go vet ./...
	go test ./...
	go test -race .
	# build.sh's six targets, without writing binaries.
	local os arch
	for os in darwin linux windows; do
		for arch in amd64 arm64; do
			GOOS=$os GOARCH=$arch CGO_ENABLED=0 go build -trimpath -o /dev/null .
		done
	done
}

job_linux() {
	# The image stays for the next run; remove it with: docker rmi golang:1.24
	docker run --rm -v "$root":/src:ro -w /src/code golang:1.24 \
		sh -c 'go vet ./... && go test ./... && go test -race .'
}

job_site() {
	cd "$root/site"
	local had_modules=1
	[ -d node_modules ] || had_modules=0
	pnpm install --frozen-lockfile
	pnpm audit --audit-level=moderate
	pnpm build
	rm -rf dist .astro
	[ "$had_modules" = 1 ] || rm -rf node_modules
}

job_client() {
	cd "$root/client/bch-desktop"
	pnpm install --frozen-lockfile
	pnpm check
	pnpm build
	cd "$root/client"
	cargo fmt --check
	cargo clippy --all-targets --locked -- -D warnings
	cargo test --locked
}

job_windows() {
	# Type-checks the cfg(windows) code in bch-core. Needs once:
	#   (cd client && rustup target add x86_64-pc-windows-msvc)
	cd "$root/client"
	CC_x86_64_pc_windows_msvc="$root/scripts/stub-cc.sh" \
		AR_x86_64_pc_windows_msvc="$root/scripts/stub-cc.sh" \
		cargo clippy -p bch-core --all-targets --locked \
		--target x86_64-pc-windows-msvc --target-dir target/windows-check -- -D warnings
}

jobs=("$@")
[ ${#jobs[@]} -gt 0 ] || jobs=(lint go site client windows)
for job in "${jobs[@]}"; do
	echo "== $job"
	# A subshell per job keeps each job's cd local; set -e still stops the script.
	("job_$job")
done
echo "== ok"
