#!/usr/bin/env bash
set -euo pipefail

version=$1
snapshot=$2
source_dir=client/target/desktop-release

if [[ $snapshot == true ]]; then
  case "$(uname -s)-$(uname -m)" in
    Darwin-arm64) host=darwin_arm64 ;;
    Darwin-x86_64) host=darwin_amd64 ;;
    MINGW*-x86_64|MSYS*-x86_64) host=windows_amd64 ;;
    *) echo "Skipping desktop snapshot build on this host"; exit 0 ;;
  esac
  if [[ ! -s "$source_dir/backchannel-desktop_${version}_${host}.zip" ]]; then
    bash client/bch-desktop/scripts/package.sh "$version" "$source_dir"
  fi
  exit 0
fi

for platform in darwin_arm64 darwin_amd64 windows_amd64; do
  asset="$source_dir/backchannel-desktop_${version}_${platform}.zip"
  if [[ ! -s $asset ]]; then
    echo "Missing native desktop release package: $asset" >&2
    exit 1
  fi
done
