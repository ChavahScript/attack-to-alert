"""Fetch the pinned RSigma release into `third_party/` and unpack it beside the archive.

    uv run python -m tools.fetch_rsigma

The archive is put in place only if its SHA-256 is the one of SOURCES.toml. Nothing is executed.
"""

from __future__ import annotations

import sys
import tarfile
from pathlib import Path

import httpx

from evalkit.others import ROOT, rsigma_archive, rsigma_binary
from tools.verify_sources import sha256

ASSETS = {
    "macos-arm64": "rsigma-aarch64-apple-darwin.tar.gz",
    "linux-x86_64": "rsigma-x86_64-unknown-linux-gnu.tar.gz",
}


def fetch() -> Path:
    """The binary, fetched if it is not there. The hash is checked either way."""
    entry = rsigma_archive()
    archive = ROOT / entry["path"]
    if not archive.exists():
        asset = next(a for name, a in ASSETS.items() if name in entry["path"])
        url = f"{entry['url'].replace('/tag/', '/download/')}/{asset}"
        archive.parent.mkdir(exist_ok=True)
        part = archive.with_name(archive.name + ".part")
        print(f"fetching {entry['name']} {entry['version']}, {entry['bytes']} bytes")
        try:
            download(url, part, entry["bytes"])
            if sha256(part) != entry["sha256"]:
                raise ValueError(f"{asset} has another hash than SOURCES.toml")
            part.replace(archive)
        finally:
            part.unlink(missing_ok=True)
    if sha256(archive) != entry["sha256"]:
        raise ValueError(f"{archive.name} has another hash than SOURCES.toml")
    binary = rsigma_binary()
    if not binary.exists():
        binary.parent.mkdir(exist_ok=True)
        with tarfile.open(archive) as tar:
            tar.extractall(binary.parent, filter="data")
    return binary


def download(url: str, target: Path, size: int) -> None:
    """A release file is a redirect to GitHub's storage, so redirects are followed."""
    headers = {"User-Agent": "attack-to-alert"}
    with httpx.stream("GET", url, headers=headers, timeout=60, follow_redirects=True) as answer:
        answer.raise_for_status()
        written = 0
        with target.open("wb") as file:
            for chunk in answer.iter_bytes():
                written += len(chunk)
                if written > size:
                    raise ValueError(f"{url} is longer than {size} bytes")
                file.write(chunk)


if __name__ == "__main__":
    print(fetch())
    sys.exit(0)
