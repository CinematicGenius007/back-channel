#!/usr/bin/env bash
set -euo pipefail

version=${1:?usage: package.sh VERSION [OUTPUT_DIRECTORY]}
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.+-]+)?$ ]] || {
  echo "Expected a release version, got $version" >&2
  exit 1
}
mkdir -p "${2:-client/target/desktop-release}"
output=$(cd "${2:-client/target/desktop-release}" && pwd)
cd "$(dirname "${BASH_SOURCE[0]}")/.."

case "$(uname -s)-$(uname -m)" in
  Darwin-arm64) os=darwin; arch=arm64 ;;
  Darwin-x86_64) os=darwin; arch=amd64 ;;
  MINGW*-x86_64|MSYS*-x86_64) os=windows; arch=amd64 ;;
  *) echo "Desktop packaging supports macOS and x64 Windows" >&2; exit 1 ;;
esac

scratch=$(mktemp -d "$output/.package.XXXXXX")
trap 'rm -rf "$scratch"' EXIT
asset="$scratch/backchannel-desktop_${version}_${os}_${arch}.zip"
target_dir="$(cd .. && pwd)/target"
CARGO_TARGET_DIR="$target_dir"
if [[ $os == windows ]]; then
  CARGO_TARGET_DIR=$(cygpath -m "$target_dir")
fi
export CARGO_TARGET_DIR
pnpm install --frozen-lockfile
if [[ $os == darwin ]]; then
  APPLE_SIGNING_IDENTITY=- pnpm tauri build --bundles app --config "{\"version\":\"$version\"}" -- --locked
  ditto -c -k --sequesterRsrc --keepParent "$target_dir/release/bundle/macos/backchannel.app" "$asset"
else
  pnpm tauri build --no-bundle --config "{\"version\":\"$version\"}" -- --locked
  python -m zipfile -c "$asset" "$target_dir/release/bch-desktop.exe"
fi
mv -f "$asset" "$output/"
