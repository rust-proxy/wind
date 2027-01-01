"""Check Wind's package boundaries without downloading or building dependencies."""

import graphlib
import hashlib
import json
import re
import subprocess
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def manifest(path):
    return tomllib.loads(path.read_text(encoding="utf-8"))


class WorkspaceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        metadata = json.loads(subprocess.check_output(
            ["cargo", "metadata", "--locked", "--format-version=1", "--no-deps"], cwd=ROOT
        ))
        cls.packages = {p["name"]: p for p in metadata["packages"] if p["id"] in metadata["workspace_members"]}
        cls.workspace = manifest(ROOT / "Cargo.toml")["workspace"]
        cls.config = manifest(ROOT / ".cargo/config.toml")

    def test_layers_including_dev_build_optional_and_target_dependencies(self):
        # Cargo resolves renames and workspace inheritance even with --no-deps.
        graph = {
            name: {d["name"] for d in p["dependencies"] if d["name"] in self.packages}
            for name, p in self.packages.items()
        }
        self.assertFalse(graph["wind-rule"], graph["wind-rule"])
        self.assertFalse(graph["buffer-lake"], graph["buffer-lake"])
        self.assertEqual(graph["wind-core"], {"wind-rule", "buffer-lake"})
        graphlib.TopologicalSorter(graph).prepare()

    def test_optional_backends(self):
        for name, gated in {
            "wind-tuic": {"quinn", "rustls", "reqwest", "h3", "moka"},
            "wind-quic": {"quinn", "rustls", "tokio-quiche", "boring", "boring-sys", "h3"},
            "wind-hysteria2": {"wind-quic", "h3"},
            "wind-acme": {"aster_acme", "rustls", "axum"},
            "wind-geodata": {"geosite-rs", "maxminddb", "zstd", "flate2"},
        }.items():
            for dep in self.packages[name]["dependencies"]:
                key = dep["rename"] or dep["name"]
                if dep["kind"] is None and key in gated:
                    self.assertTrue(dep["optional"], f"{name}: {key} must remain optional")
                if dep["kind"] is None and dep["name"] == "wind-quic":
                    self.assertFalse(dep["uses_default_features"], f"{name} implicitly enables quiche")

    def test_release_versions(self):
        version = self.workspace["package"]["version"]
        for name, package in self.packages.items():
            if name.startswith("wind"):
                self.assertEqual(package["version"], version, name)
            else:
                package_manifest = manifest(Path(package["manifest_path"]))["package"]
                self.assertEqual(package_manifest["version"], package["version"], name)
        for key, dep in self.workspace["dependencies"].items():
            name = dep.get("package", key) if isinstance(dep, dict) else key
            if name in self.packages:
                self.assertIsInstance(dep, dict, key)
                self.assertEqual(dep.get("version"), "=" + self.packages[name]["version"], key)
                self.assertEqual((ROOT / dep["path"] / "Cargo.toml").resolve(), Path(self.packages[name]["manifest_path"]))

    def test_bootstrap_scope(self):
        required = set()
        for package in self.packages.values():
            for target in package["targets"]:
                source = Path(target["src_path"]).read_text(encoding="utf-8")
                if re.search(r"(?m)^\s*(?:#!\[)?feature\([^)]*\b(?:default_field_values|trait_alias)\b", source):
                    required.add(target["name"])
        self.assertEqual(set(self.config["env"]["RUSTC_BOOTSTRAP"].split(",")), required)

    def test_verification_roots(self):
        command = self.config["alias"]["verify-wind"]
        self.assertIn("--no-default-features", command)
        self.assertIn("--no-cheating", command[command.index("--") + 1:])
        roots = [command[i + 1] for i, arg in enumerate(command) if arg == "-p"]
        verified = []
        for name, package in self.packages.items():
            settings = (package["metadata"] or {}).get("verus", {})
            if settings.get("verify"):
                verified.append(name)
                deps = manifest(Path(package["manifest_path"]))["dependencies"]
                self.assertTrue(deps["vstd"]["workspace"], name)
        self.assertCountEqual(roots, verified)

        index = (ROOT / "VERSU.md").read_text(encoding="utf-8")
        documented = set(re.findall(r"\]\(crates/([^/]+)/", index))
        self.assertFalse(set(verified) - documented, set(verified) - documented)

    def test_local_reference_links(self):
        for relative in subprocess.check_output(["git", "ls-files", "-z", "*.md"], cwd=ROOT, text=True).split("\0"):
            file = ROOT / relative
            if not file.is_file():
                continue
            for link in re.findall(r"\]\(([^#):]+)(?:#[^)]*)?\)", file.read_text(encoding="utf-8")):
                self.assertTrue((file.parent / link).exists(), f"{file}: {link}")

    def test_snapshot_schema_version(self):
        # Freeze the on-disk schema, ignoring Vest line comments and whitespace.
        src = ROOT / "crates/wind-geodata/src"
        schema = (src / "snapshot.vest").read_text(encoding="utf-8")
        tokens = re.sub(r"//[^\n]*|\s+", "", schema)
        version = re.search(r"const VERSION: u32 = (\d+);", (src / "cache.rs").read_text(encoding="utf-8"))
        self.assertIsNotNone(version)
        self.assertEqual(
            (int(version[1]), hashlib.sha256(tokens.encode()).hexdigest()),
            (5, "d06e613670d98a98b8baac61730df20610f9b3160b8e59a477863202b589095b"),
            "Review snapshot compatibility and bump VERSION for layout changes",
        )
