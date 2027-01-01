"""Publish a verified Wind workspace, resuming partial releases after registry limits."""

import json
import os
import re
import subprocess
import time
from email.utils import parsedate_to_datetime
from urllib.error import HTTPError
from urllib.request import urlopen


def workspace(tag):
    data = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--locked", "--format-version=1", "--no-deps"]
    ))
    members = {
        p["name"]: p["version"]
        for p in data["packages"]
        if p["id"] in data["workspace_members"] and p["name"].startswith("wind")
    }
    if not members or {f"v{v}" for v in members.values()} != {tag}:
        raise SystemExit(f"Tag {tag!r} must match every Wind package version: {members}")
    return members


def published(name, version):
    # All Wind crate names have at least four characters.
    url = f"https://index.crates.io/{name[:2]}/{name[2:4]}/{name}"
    try:
        with urlopen(url, timeout=30) as response:
            for entry in map(json.loads, response):
                if entry["vers"] == version:
                    if entry["yanked"]:
                        raise SystemExit(f"{name} {version} was yanked. Choose a new version.")
                    return True
    except HTTPError as error:
        error.close()
        if error.code != 404:
            raise
    return False


def publish(members):
    # Cargo handles dependency ordering and waits for sibling crates to be indexed.
    # The previous job step built every packaged artifact without the registry token.
    while True:
        done = [name for name, version in members.items() if published(name, version)]
        if done:
            print("Already published:", ", ".join(done), flush=True)
        if len(done) == len(members):
            return
        command = ["cargo", "publish", "--locked", "--registry", "crates-io", "--no-verify"]
        result = subprocess.run(
            command + [f"--package={name}" for name in members if name not in done],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        print(result.stdout, flush=True)
        if result.returncode == 0:
            return
        retry = re.search(r"try again after (.+? GMT)", result.stdout)
        if "429 Too Many Requests" not in result.stdout or not retry:
            raise SystemExit(result.returncode)
        deadline = parsedate_to_datetime(retry[1]).timestamp()
        delay = max(60, int(deadline - time.time()) + 5)
        print(f"Rate limited by crates.io. Retrying in {delay}s.", flush=True)
        time.sleep(delay)


if __name__ == "__main__":
    if not os.environ.get("CARGO_REGISTRY_TOKEN"):
        raise SystemExit("Configure CARGO_REGISTRY_TOKEN in the repository Actions secrets.")
    publish(workspace(os.environ["GITHUB_REF_NAME"]))
