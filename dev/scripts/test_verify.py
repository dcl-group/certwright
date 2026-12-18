"""Exercise the dependency guard with real, offline Cargo metadata."""

import json
import os
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from verify import (
    BOUNDARIES,
    CLIENT,
    MOCK,
    isolated_build_env,
    verify_archive,
    verify_declarations,
    verify_lock,
    verify_policy,
    verify_resolution,
    verify_tree,
)

EDGE = 'certwright-mock = { path = "../mock" }'
VALID = "[dev-dependencies]\n" + EDGE


def package(name):
    return f'[package]\nname = "{name}"\nversion = "0.1.0"\nedition = "2024"\n'


class MockPolicy(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="certwright-policy-")
        self.addCleanup(temp.cleanup)
        root = Path(temp.name).resolve()
        self.dev = root / "dev"
        self.local = {CLIENT: self.dev / CLIENT, MOCK: self.dev / "mock"}
        for name, folder in [*self.local.items(), (MOCK, root / "other"), ("extra", root / "extra")]:
            (folder / "src").mkdir(parents=True)
            (folder / "src/lib.rs").touch()
            (folder / "Cargo.toml").write_text(package(name), encoding="utf-8")
        (self.dev / "Cargo.toml").write_text(
            '[workspace]\nmembers = ["certwright", "mock"]\nresolver = "3"\n', encoding="utf-8"
        )

    def metadata(self, declaration, *args):
        manifest = self.local[CLIENT] / "Cargo.toml"
        manifest.write_text(package(CLIENT) + declaration + "\n", encoding="utf-8")
        return json.loads(
            subprocess.check_output(
                ["cargo", "metadata", "--offline", "--format-version=1", *args], cwd=self.dev
            )
        )

    def test_scaffold_and_repository_edge(self):
        baseline = self.metadata("")
        self.assertFalse(verify_declarations(baseline["packages"], self.dev))
        verify_resolution(baseline, self.local)

        data = self.metadata(VALID)
        self.assertTrue(verify_declarations(data["packages"], self.dev))
        verify_resolution(data, self.local, (CLIENT, MOCK, "dev"))
        with self.assertRaises(ValueError):
            verify_declarations(data["packages"])  # No exception inside an archive.
        with self.assertRaises(ValueError):
            verify_lock(self.dev, {CLIENT})  # A workspace lock cannot ship with the client.

    def test_reject_substitutions_before_fetch(self):
        variants = {
            "normal": VALID.replace("dev-dependencies", "dependencies"),
            "build": VALID.replace("dev-dependencies", "build-dependencies"),
            "wrong path": VALID.replace("../mock", "../../other"),
            "git": '[dev-dependencies]\ncertwright-mock = { git = "https://example.invalid/mock" }',
            "registry wildcard": '[dev-dependencies]\ncertwright-mock = "*"',
            "renamed": '[dev-dependencies]\npeer = { package = "certwright-mock", path = "../mock" }',
            "explicit wildcard": VALID.replace("path =", 'version = "*", path ='),
            "target specific": "[target.'cfg(unix)'.dev-dependencies]\n" + EDGE,
            "extra path": VALID + '\nextra = { path = "../../extra" }',
            "versioned path": VALID.replace("path =", 'version = "0.1", path ='),
            "versioned registry": '[dev-dependencies]\ncertwright-mock = "0.1"',
            "versioned git": VALID + '\nextra = { git = "https://example.invalid/x", version = "1" }',
            "other wildcard": VALID + '\nextra = "*"',
            "extra path with version": VALID + '\nextra = { path = "../../extra", version = "0.1" }',
            "additional target": VALID + "\n[target.'cfg(windows)'.dev-dependencies]\n" + EDGE,
        }
        for label, declaration in variants.items():
            with self.subTest(label=label):
                data = self.metadata(declaration, "--no-deps", "--frozen")
                with self.assertRaises(ValueError):
                    verify_declarations(data["packages"], self.dev)

    def test_resolved_edge_must_agree(self):
        data = self.metadata(VALID)
        edge = (CLIENT, MOCK, "dev")
        with self.assertRaises(ValueError):
            verify_resolution(data, self.local)
        dep = next(dep for node in data["resolve"]["nodes"] for dep in node["deps"])
        dep["dep_kinds"].append({"kind": "build", "target": None})
        with self.assertRaises(ValueError):
            verify_resolution(data, self.local, edge)
        dep["dep_kinds"].pop()
        dep["dep_kinds"][0]["target"] = "cfg(unix)"
        with self.assertRaises(ValueError):
            verify_resolution(data, self.local, edge)

    def test_redirected_sibling(self):
        data = self.metadata(VALID)
        sibling = self.local[MOCK]
        sibling.rename(self.dev.parent / "moved")
        sibling.symlink_to(self.dev.parent / "other", target_is_directory=True)
        with self.assertRaises(ValueError):
            verify_resolution(data, self.local, (CLIENT, MOCK, "dev"))

    def test_workspace_tests_cannot_ship(self):
        data = self.metadata(VALID)
        client = next(p for p in data["packages"] if p["name"] == CLIENT)
        archive = self.dev / "client.crate"
        with tarfile.open(archive, "w:gz") as crate:
            crate.addfile(tarfile.TarInfo("certwright-0.1.0/tests/peer.rs"))
        with self.assertRaisesRegex(ValueError, "Unexpected file"):
            verify_archive(archive, client, self.dev / "extracted", Mock(), set())

    def test_isolate_outputs_and_intermediate_artifacts(self):
        shared = self.dev.parent / "shared"
        with patch.dict(
            os.environ,
            {
                "CARGO_TARGET_DIR": str(shared / "target"),
                "CARGO_BUILD_TARGET_DIR": str(shared / "alternative"),
                "CARGO_BUILD_BUILD_DIR": str(shared / "build"),
            },
        ):
            subprocess.run(
                ["cargo", "check", "--quiet", "--offline"],
                cwd=self.dev,
                env=isolated_build_env(self.dev),
                check=True,
            )
        self.assertTrue((self.dev / "target").is_dir())
        self.assertFalse(shared.exists())

    def test_deny_policy_tracks_the_edge(self):
        packages = self.metadata(VALID)["packages"]
        rules = [{"crate": name, "deny-multiple-versions": True} for name in sorted(BOUNDARIES)]
        policy = {
            "bans": {"wildcards": "deny", "deny": rules},
            "licenses": {"unused-license-exception": "deny"},
        }
        with self.assertRaises(ValueError):
            verify_policy(policy, packages, True)
        policy["bans"]["allow-wildcard-paths"] = True
        verify_policy(policy, packages, True)
        for rule in rules:
            rule["deny-multiple-versions"] = False
            with self.subTest(rule=rule), self.assertRaisesRegex(ValueError, "duplicate-version"):
                verify_policy(policy, packages, True)
            rule["deny-multiple-versions"] = True
        with self.assertRaises(ValueError):
            verify_policy(policy, packages, False)
        policy["licenses"]["unused-license-exception"] = "allow"
        with self.assertRaises(ValueError):
            verify_policy(policy, packages, True)
        policy["licenses"]["unused-license-exception"] = "deny"
        policy["bans"]["wildcards"] = "allow"
        with self.assertRaises(ValueError):
            verify_policy(policy, packages, True)

    def test_duplicate_versions_at_protocol_boundaries(self):
        for name in BOUNDARIES:
            version = f"{name} v1.0.0|aws_lc_rs"
            duplicate = f"{version}\n{version} (*)"
            self.assertEqual(verify_tree(Mock(return_value=duplicate.encode()), self.dev), {name})
            changed = f"{duplicate}\n{name} v2.0.0|aws_lc_rs"
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "Multiple active versions"):
                verify_tree(Mock(return_value=changed.encode()), self.dev)
        self.assertEqual(verify_tree(Mock(return_value=b"syn v1|\nsyn v2|"), self.dev), {"syn"})

    def test_active_providers_and_minimal_build(self):
        for line in (b"ring v1|", b"rustls v1|ring", b"rcgen v1|default,ring"):
            with self.subTest(line=line), self.assertRaises(ValueError):
                verify_tree(Mock(return_value=line), self.dev)
        with self.assertRaises(ValueError):
            verify_tree(Mock(return_value=b"tokio v1|rt"), self.dev, minimal=True)


if __name__ == "__main__":
    unittest.main()
