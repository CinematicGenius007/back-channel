"""Stage native ZIPs and write the corresponding Homebrew and Scoop manifests."""

import hashlib
import json
from pathlib import Path
import shutil
import sys


def stage(version, output):
    homepage = "https://github.com/CinematicGenius007/back-channel"
    release_url = f"{homepage}/releases/download/v{version}"
    source = Path("client/target/desktop-release")
    assets = {}
    for platform in ("darwin_arm64", "darwin_amd64", "windows_amd64"):
        name = f"backchannel-desktop_{version}_{platform}.zip"
        artifact = source / name
        if not artifact.is_file():
            print(f"Skipping missing desktop package {name}")
            continue
        with artifact.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        shutil.copyfile(artifact, output / name)
        assets[platform] = (f"{release_url}/{name}", digest)

    macos = []
    for platform, architecture in (("darwin_arm64", "arm"), ("darwin_amd64", "intel")):
        if platform in assets:
            url, digest = assets[platform]
            macos.extend([
                f"  on_{architecture} do",
                f'    sha256 "{digest}"',
                f'    url "{url}"',
                "  end",
            ])
    if macos:
        downloads = "\n".join(macos)
        (output / "backchannel.rb").write_text(
            f'''cask "backchannel" do
  version "{version}"
{downloads}
  name "backchannel"
  desc "Desktop client for backchannel"
  homepage "{homepage}"
  depends_on macos: :big_sur
  app "backchannel.app"
  caveats <<~EOS
    backchannel is not notarized, so macOS blocks its first launch. To approve it,
    open System Settings > Privacy & Security and choose "Open Anyway".
  EOS
end
''',
            encoding="utf-8",
        )

    if "windows_amd64" in assets:
        url, digest = assets["windows_amd64"]
        manifest = {
            "version": version,
            "description": "Desktop client for backchannel",
            "homepage": homepage,
            "license": "MIT",
            "architecture": {"64bit": {"url": url, "hash": digest}},
            "shortcuts": [["bch-desktop.exe", "backchannel"]],
        }
        (output / "backchannel.json").write_text(
            json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
        )


if __name__ == "__main__":
    stage(sys.argv[1], Path(sys.argv[2]))
