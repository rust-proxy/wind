# /// script
# requires-python = ">=3.12"
# ///
"""Prepare the optional Wind QUIC early-auth experiment without changing Cargo.lock.

From the Wind root:
    uv run patches/early-auth/prepare.py
    cargo --config patches/early-auth.toml test --locked -p wind-tuic --no-default-features --features client,server,quinn zero_rtt_auth
"""
import hashlib
import io
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import tomllib
import urllib.request

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
CACHE = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo")) / "registry/cache"
DEST = ROOT / "target/early-auth"


def prepare(package):
    name = package["name"]
    ident = f"{name}-{package['version']}"
    patch = HERE.parent / "rustls/0001-early-exporter.patch" if name == "rustls" else HERE / f"{name}.patch"
    dest = DEST / ident
    digest = hashlib.sha256(patch.read_bytes()).hexdigest()
    if dest.exists():
        if (dest / ".patch-hash").read_text() == digest:
            return
        raise SystemExit(f"Patch changed. Move the old local copy aside first: {dest}")
    cached = next(CACHE.glob(f"index.crates.io-*/{ident}.crate"), None)
    if cached:
        data = cached.read_bytes()
    else:
        with urllib.request.urlopen(f"https://static.crates.io/crates/{name}/{ident}.crate", timeout=60) as source:
            data = source.read()
    if hashlib.sha256(data).hexdigest() != package["checksum"]:
        raise SystemExit(f"Cargo.lock checksum mismatch for {ident}")
    with tempfile.TemporaryDirectory(dir=DEST) as tmp:
        with tarfile.open(fileobj=io.BytesIO(data)) as archive:
            archive.extractall(tmp, filter="data")
        crate = Path(tmp) / ident
        subprocess.run(
            ["git", "apply", "--whitespace=error", f"--directory={crate.relative_to(ROOT).as_posix()}", str(patch)],
            cwd=ROOT, check=True,
        )
        (crate / ".patch-hash").write_text(digest)
        crate.rename(dest)


if __name__ == "__main__":
    DEST.mkdir(parents=True, exist_ok=True)
    locked = tomllib.loads((ROOT / "Cargo.lock").read_text(encoding="utf-8"))["package"]
    for path in tomllib.loads((HERE.parent / "early-auth.toml").read_text())["paths"]:
        package, = (p for p in locked if f"{p['name']}-{p['version']}" == Path(path).name)
        prepare(package)
