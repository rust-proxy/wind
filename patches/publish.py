# /// script
# requires-python = ">=3.11"
# dependencies = ["tomli-w==1.2.0"]
# ///
"""Rebuild Wind's fork packages from pinned Git sources in a temporary workspace."""

import argparse
import re
import shutil
import subprocess
import tempfile
import tomllib
from pathlib import Path

import tomli_w

ROOT = Path(__file__).resolve().parent


def read(path):
    return tomllib.loads(path.read_text(encoding="utf-8"))


def checkout(group, spec, dest):
    # Keep the object store outside the Cargo workspace. Avoid checking out
    # generated docs, examples, certificates and other unrelated projects.
    repo = dest.parent / "git"
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    git = ["git", "-C", str(repo), f"--work-tree={dest}", "-c", "core.autocrlf=false"]
    rev = spec["rev"]
    if not re.fullmatch("[0-9a-f]{40}", rev):
        raise ValueError(f"{group}: expected a full Git commit")
    print(f"Fetching {spec['repository']} at {rev}", flush=True)
    subprocess.run([*git, "remote", "add", "origin", spec["repository"]], check=True)
    subprocess.run([*git, "fetch", "-q", "--depth=1", "--filter=blob:none", "origin", rev], check=True)

    files = ["Cargo.toml", "COPYING", "LICENSE-APACHE", "LICENSE-ISC", "LICENSE-MIT", "README.md"]
    targets = ["Cargo.toml", "build.rs", "LICENSE", "README.md", "include/quiche.h", "quiche.svg"]
    tree = subprocess.check_output([*git, "ls-tree", "-r", rev, "--", *files, *spec["crates"]], text=True)
    selected = []
    for line in tree.splitlines():
        mode, path = line.split("\t", 1)
        if not mode.startswith("100"):  # Licenses symlinked upstream are copied below.
            continue
        _, _, relative = path.partition("/")
        if path in files or relative in targets or (relative.startswith("src/") and path.endswith(".rs")):
            selected.append(path)
    # Sparse checkout batches the missing blobs into a single fetch.
    patterns = "".join(f"/{path}\n" for path in selected)
    subprocess.run([*git, "sparse-checkout", "set", "--no-cone", "--stdin"], input=patterns, text=True, check=True)
    subprocess.run([*git, "checkout", "-q", "--detach", rev], check=True)

    for patch in spec["patches"]:
        print(f"Applying {group}/{patch}", flush=True)
        directory = ["--directory", spec["patch-directory"]] if "patch-directory" in spec else []
        subprocess.run(["git", "apply", "--whitespace=error", *directory, str(ROOT / group / patch)], cwd=dest, check=True)


def release_version(spec, upstream):
    if "version" in spec:
        return f"{spec['version']}-{spec['rev'][:7]}.{spec['patch']}"
    return f"{upstream}-{spec['patch']}"


def rewrite_dependencies(manifest, upstream, inherited, versions, registry):
    """Keep Rust import names and bind each sibling to its exact Wind release."""
    for section in [manifest, *manifest.get("target", {}).values()]:
        section.pop("dev-dependencies", None)
        for key in ("dependencies", "build-dependencies"):
            for alias, dep in section.get(key, {}).items():
                if not isinstance(dep, dict):
                    continue
                shared = dep.get("workspace")
                if shared:
                    dep = inherited[alias] = upstream["dependencies"][alias]
                    if isinstance(dep, str) and alias in registry:
                        dep = inherited[alias] = {"version": dep}
                    if not isinstance(dep, dict):
                        continue
                original = dep.get("package", alias)
                if original in registry:
                    dep.pop("path", None)
                    dep.update(package=f"wind-{original}", version=f"={registry[original]}")
                elif original in versions:
                    dep.update(
                        package=f"wind-{original}",
                        version=f"={versions[original]}",
                        path=original if shared else f"../{original}",
                    )
                else:
                    # Other upstream workspace members (e.g. qlog) come from crates.io.
                    dep.pop("path", None)


def prepare(group, spec, dest):
    checkout(group, spec, dest)
    upstream = read(dest / "Cargo.toml")["workspace"]
    crates = {name: read(dest / name / "Cargo.toml") for name in spec["crates"]}
    versions = {name: release_version(spec, m["package"]["version"]) for name, m in crates.items()}
    # Preserve Cargo's own inheritance of features, defaults, MSRV and lints.
    workspace = {k: upstream[k] for k in ("resolver", "package", "lints") if k in upstream}
    workspace["members"] = list(crates)
    inherited = workspace["dependencies"] = {}

    for name, manifest in crates.items():
        crate = dest / name
        package = manifest["package"]
        if package["name"] != name:
            raise ValueError(f"Unexpected package in {crate}")
        version = versions[name]
        print(f"Preparing wind-{name} {version}", flush=True)
        package.setdefault("metadata", {})["wind"] = {
            "source-revision": spec["rev"],
            "source-package": name,
            "source-version": package["version"],
            "patch": spec["patch"],
        }
        url = f"{spec['repository']}/tree/{spec['rev']}/{name}"
        package.update(name=f"wind-{name}", version=version, readme="README.md",
                       repository="https://github.com/rust-proxy/wind",
                       description=f"Wind fork of {name}. {package['description']}")
        package.pop("documentation", None)
        manifest.setdefault("lib", {})["name"] = name.replace("-", "_")
        for key in ("test", "example", "bench"):
            manifest.pop(key, None)

        rewrite_dependencies(manifest, upstream, inherited, versions, spec.get("registry", {}))
        for license_file in ("COPYING", "LICENSE-APACHE", "LICENSE-ISC", "LICENSE-MIT"):
            if (dest / license_file).exists():
                shutil.copyfile(dest / license_file, crate / license_file)
        readme = crate / "README.md"
        original_readme = dest / "README.md" if name in ("quinn", "rustls") else readme
        text = f"# wind-{name}\n\n{package['description']}\n\n[Upstream]({url}) · "
        text += "[Wind patches](https://github.com/rust-proxy/wind/tree/main/patches)\n\n"
        text += f'~~~toml\n[dependencies]\n{name} = {{ package = "wind-{name}", version = "={version}" }}\n~~~\n'
        if original_readme.exists():
            text += "\n---\n\n" + original_readme.read_text(encoding="utf-8")
        readme.write_text(text, encoding="utf-8", newline="\n")
        (crate / "Cargo.toml").write_bytes(tomli_w.dumps(manifest).encode())
    (dest / "Cargo.toml").write_bytes(tomli_w.dumps({"workspace": workspace}).encode())
    return versions


def main():
    specs = read(ROOT / "manifest.toml")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("group", choices=specs, nargs="?", help="default: check all groups")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--publish", action="store_true", help="upload the selected group to crates.io")
    mode.add_argument("--locked", action="store_true", help="also check versions against Wind's Cargo.lock")
    parser.add_argument("-p", "--package", action="append", help="select a wind-* package within the group")
    args = parser.parse_args()
    if (args.publish or args.package) and not args.group:
        parser.error("--publish and -p require an explicit group")
    if args.package:
        unknown = set(args.package) - {f"wind-{name}" for name in specs[args.group]["crates"]}
        if unknown:
            parser.error(f"unknown package(s): {sorted(unknown)}")
    for group in [args.group] if args.group else specs:
        with tempfile.TemporaryDirectory(prefix="wind-") as tmp:
            dest = Path(tmp) / "source"
            dest.mkdir()
            versions = prepare(group, specs[group], dest)
            if args.locked:
                locked = read(ROOT.parent / "Cargo.lock")["package"]
                for name, version in versions.items():
                    matches = [p for p in locked if p["name"] == f"wind-{name}"]
                    if (len(matches) != 1 or matches[0]["version"] != version or
                            matches[0].get("source") != "registry+https://github.com/rust-lang/crates.io-index"):
                        raise SystemExit(f"Cargo.lock must use wind-{name} {version} from crates.io")
            command = "publish" if args.publish else "package"
            selection = [f"--package={p}" for p in args.package] if args.package else ["--workspace"]
            subprocess.run(["cargo", command, *selection, "--registry", "crates-io"], cwd=dest, check=True)


if __name__ == "__main__":
    main()
