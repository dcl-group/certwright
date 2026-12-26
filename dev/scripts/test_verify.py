"""Exercise the dependency guard with real, offline Cargo metadata."""

import json
import os
import shutil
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
    PROVIDER,
    REQUIRED,
    TRANSPORT,
    WORKSPACE,
    feature_matrix,
    isolated_build_env,
    normal_dependencies,
    prepare_consumer,
    read_toml,
    runnable_cases,
    verify_archive,
    verify_client_examples,
    verify_declarations,
    verify_lock,
    verify_policy,
    verify_publication,
    verify_resolution,
    verify_tree,
    verify_workflows,
)

EDGE = 'certwright-mock = { path = "../mock" }'
VALID = "[dev-dependencies]\n" + EDGE


def package(name):
    return f'[package]\nname = "{name}"\nversion = "0.1.0"\nedition = "2024"\n'


class RegistryPolicy(unittest.TestCase):
    def test_development_packages_disable_publication(self):
        for name in (CLIENT, MOCK):
            verify_publication({"name": name, "publish": False})
            verify_publication({"name": name, "publish": []})
            for value in (None, True, 0, ["crates-io"], ["other"], ["crates-io", "other"]):
                with self.subTest(name=name, publish=value), self.assertRaises(ValueError):
                    verify_publication({"name": name, "publish": value})
            with self.assertRaises(ValueError):
                verify_publication({"name": name})
        with self.assertRaises(ValueError):
            verify_publication({"name": "certwright-fuzz", "publish": ["crates-io"]})
        self.assertIs(read_toml(WORKSPACE / "fuzz/Cargo.toml")["package"]["publish"], False)


class LicensePolicy(unittest.TestCase):
    def test_both_workspaces_use_the_approved_licenses(self):
        approved = {
            "MIT",
            "MIT-0",
            "Apache-2.0",
            "Apache-2.0 WITH LLVM-exception",
            "BSD-2-Clause",
            "BSD-3-Clause",
            "ISC",
            "Unicode-3.0",
            "Zlib",
            "BSL-1.0",
        }
        for root in (WORKSPACE, WORKSPACE / "fuzz"):
            with self.subTest(workspace=root.name):
                rules = read_toml(root / "deny.toml")["licenses"]
                self.assertCountEqual(rules["allow"], approved)
                self.assertEqual(rules["unused-allowed-license"], "allow")
                self.assertEqual(rules["unused-license-exception"], "deny")

    def test_only_the_locked_fuzz_engine_has_an_exception(self):
        main = read_toml(WORKSPACE / "deny.toml")["licenses"]
        self.assertEqual(main.get("exceptions", []), [])
        fuzz = WORKSPACE / "fuzz"
        packages = read_toml(fuzz / "Cargo.lock")["package"]
        (version,) = [p["version"] for p in packages if p["name"] == "libfuzzer-sys"]
        self.assertEqual(
            read_toml(fuzz / "deny.toml")["licenses"]["exceptions"],
            [{"crate": f"libfuzzer-sys@={version}", "allow": ["NCSA"]}],
        )


class MockPolicy(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="certwright-policy-")
        self.addCleanup(temp.cleanup)
        root = Path(temp.name).resolve()
        self.dev = root / "dev"
        self.local = {CLIENT: self.dev / CLIENT, MOCK: self.dev / "mock"}
        for name, folder in [
            *self.local.items(),
            (MOCK, root / "other"),
            ("extra", root / "extra"),
        ]:
            (folder / "src").mkdir(parents=True)
            (folder / "src/lib.rs").touch()
            (folder / "Cargo.toml").write_text(package(name), encoding="utf-8")
        (self.dev / "Cargo.toml").write_text(
            '[workspace]\nmembers = ["certwright", "mock"]\nresolver = "3"\n',
            encoding="utf-8",
        )

    def metadata(self, declaration, *args):
        manifest = self.local[CLIENT] / "Cargo.toml"
        manifest.write_text(package(CLIENT) + declaration + "\n", encoding="utf-8")
        return json.loads(
            subprocess.check_output(
                ["cargo", "metadata", "--offline", "--format-version=1", *args],
                cwd=self.dev,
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
            verify_lock(
                self.dev, {CLIENT}
            )  # A workspace lock cannot ship with the client.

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
            "versioned git": VALID
            + '\nextra = { git = "https://example.invalid/x", version = "1" }',
            "other wildcard": VALID + '\nextra = "*"',
            "extra path with version": VALID
            + '\nextra = { path = "../../extra", version = "0.1" }',
            "additional target": VALID
            + "\n[target.'cfg(windows)'.dev-dependencies]\n"
            + EDGE,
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

    def test_paired_consumer_requires_both_exact_edges(self):
        consumer = self.dev.parent / "extra"
        manifest = consumer / "Cargo.toml"
        manifest.write_text(
            package("extra")
            + '[dependencies]\ncertwright = { path = "../dev/certwright" }\n'
            + '[dev-dependencies]\ncertwright-mock = { path = "../dev/mock" }\n',
            encoding="utf-8",
        )
        data = json.loads(
            subprocess.check_output(
                ["cargo", "metadata", "--offline", "--format-version=1"], cwd=consumer
            )
        )
        local = {**self.local, "extra": consumer}
        primary, peer = ("extra", CLIENT, None), ("extra", MOCK, "dev")
        verify_resolution(data, local, primary, peer)
        verify_resolution(data, local, peer, primary)
        for edges in (
            (primary,),
            (peer,),
            (primary, primary),
            (primary, ("extra", MOCK, None)),
        ):
            with self.subTest(edges=edges), self.assertRaises(ValueError):
                verify_resolution(data, local, *edges)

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

    def test_archive_requires_exact_source_inventory_and_bytes(self):
        data = self.metadata(VALID)
        client = next(p for p in data["packages"] if p["name"] == CLIENT)
        source = self.local[CLIENT]
        archive = self.dev / "client.crate"
        with tarfile.open(archive, "w:gz") as crate:
            for name in sorted(REQUIRED):
                path = source / ("Cargo.toml" if name == "Cargo.toml.orig" else name)
                if name == "Cargo.lock":
                    path = self.dev / name
                elif not path.exists():
                    path.touch()
                crate.add(path, arcname=f"certwright-0.1.0/{name}")
        extra = source / "src/extra.rs"
        extra.touch()
        with self.assertRaisesRegex(ValueError, "Source inventory"):
            verify_archive(archive, client, self.dev / "missing", Mock(), set())
        extra.unlink()
        (source / "src/lib.rs").write_text("// Changed\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "Source bytes"):
            verify_archive(archive, client, self.dev / "changed", Mock(), set())

    def test_consumer_forwards_each_feature_without_a_provider_dependency(self):
        self.metadata(VALID)
        root = self.local[CLIENT]
        (root / "examples").mkdir()
        (root / "examples/directory.rs").write_text("fn main() {}\n", encoding="utf-8")
        shutil.copyfile(self.dev / "Cargo.lock", root / "Cargo.lock")
        package = {
            "features": {"default": [], "aws-lc-rs": [], "https": ["aws-lc-rs"]},
            "rust_version": "1.99.0",
            "license": "MIT OR Apache-2.0",
        }
        consumer = prepare_consumer(root, package)
        manifest = read_toml(consumer / "Cargo.toml")
        self.assertEqual(manifest["package"]["license"], package["license"])
        self.assertEqual(manifest["package"]["rust-version"], package["rust_version"])
        self.assertEqual(
            manifest["dependencies"],
            {CLIENT: {"path": "../certwright", "default-features": False}},
        )
        self.assertEqual(
            manifest["features"],
            {name: [f"certwright/{name}"] for name in package["features"]},
        )
        self.assertNotIn("dev-dependencies", manifest)
        self.assertNotIn("build-dependencies", manifest)

    def test_client_examples_keep_their_minimum_features(self):
        names = {"account", "minimal", "scheduler", "restart"}
        examples = {"directory": {}}
        examples.update({n: {"required-features": ["aws-lc-rs"]} for n in names})
        examples["mtc"] = {"required-features": ["aws-lc-rs", "mtc"]}
        verify_client_examples(examples)
        for name in examples:
            altered = examples.copy()
            del altered[name]
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "example"):
                verify_client_examples(altered)
            altered[name] = {"required-features": ["https"]}
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "example"):
                verify_client_examples(altered)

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
        rules = [
            {"crate": name, "deny-multiple-versions": True}
            for name in sorted(BOUNDARIES)
        ]
        policy = {
            "bans": {"wildcards": "deny", "deny": rules},
            "licenses": {"unused-license-exception": "deny"},
        }
        with self.assertRaises(ValueError):
            verify_policy(policy, packages, True)
        policy["bans"]["allow-wildcard-paths"] = True
        verify_policy(policy, packages, True)
        locked = {("example", "1.0.0", "checksum")}
        with patch.dict(
            policy["licenses"], {"exceptions": [{"crate": "example@=1.0.0"}]}
        ):
            verify_policy(policy, packages, True, locked)
            for requirement in (
                "example",
                "example@1",
                "example@=1.0.1",
                "other@=1.0.0",
            ):
                policy["licenses"]["exceptions"][0]["crate"] = requirement
                with (
                    self.subTest(requirement=requirement),
                    self.assertRaisesRegex(ValueError, "exact locked"),
                ):
                    verify_policy(policy, packages, True, locked)
        for rule in rules:
            rule["deny-multiple-versions"] = False
            with (
                self.subTest(rule=rule),
                self.assertRaisesRegex(ValueError, "duplicate-version"),
            ):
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
            features = {
                "aws-lc-rs": "aws-lc-sys",
                "aws-lc-sys": "",
                "rustls-webpki": "aws-lc-rs",
            }.get(name, "aws_lc_rs")
            version = f"{name} v1.0.0|{features}"
            duplicate = f"{version}\n{version} (*)"
            self.assertEqual(
                verify_tree(Mock(return_value=duplicate.encode()), self.dev), {name}
            )
            changed = f"{duplicate}\n{name} v2.0.0|aws_lc_rs"
            with (
                self.subTest(name=name),
                self.assertRaisesRegex(ValueError, "Multiple active versions"),
            ):
                verify_tree(Mock(return_value=changed.encode()), self.dev)
        self.assertEqual(
            verify_tree(Mock(return_value=b"syn v1|\nsyn v2|"), self.dev), {"syn"}
        )

    def test_active_providers_and_minimal_build(self):
        for line in (
            b"ring v1|",
            b"rustls v1|ring",
            b"rcgen v1|default,ring",
            b"rustls v1|aws_lc_rs,ring",
            b"rustls-webpki v1|ring",
            b"aws-lc-rs v1|default",
            b"aws-lc-rs v1|aws-lc-sys,fips",
            b"aws-lc-sys v1|bindgen",
            b"aws-lc-fips-sys v1|",
            b"hyper v1|client,http1,http2",
            b"hyper-util v1|client-legacy,tokio",
        ):
            with self.subTest(line=line), self.assertRaises(ValueError):
                verify_tree(Mock(return_value=line), self.dev)

    def test_workflow_inventory_excludes_ignored_cases(self):
        tests = self.local[CLIENT] / "tests"
        tests.mkdir()
        (tests / "orders.rs").write_text(
            "#[test]\nfn active() {}\n#[test]\n#[ignore]\nfn paused() {}\n",
            encoding="utf-8",
        )
        self.metadata("")

        def cargo(*command, cwd, capture):
            self.assertTrue(capture)
            return subprocess.check_output(
                ["cargo", *command], cwd=cwd, env=isolated_build_env(cwd)
            )

        args = ("test", "--frozen", "--quiet", "--test", "orders", "--all-features")
        listing = cargo(*args, "--", "--list", cwd=self.dev, capture=True)
        self.assertIn(b"paused: test", listing.splitlines())
        runnable = runnable_cases(cargo, self.dev, args)
        self.assertEqual(runnable, {"active: test"})
        verify_workflows(runnable, ("active: test",))
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            verify_workflows(runnable, ("active: test", "active: test"))
        with self.assertRaisesRegex(ValueError, "Expected"):
            verify_workflows(runnable, ("active: test", "paused: test"))

    def test_feature_matrix(self):
        features = {"default": [], "aws-lc-rs": [], "https": []}
        self.assertEqual(
            list(feature_matrix(features)),
            [
                ((), {"default"}),
                (("--no-default-features",), set()),
                (("--no-default-features", "--features", "aws-lc-rs"), {"aws-lc-rs"}),
                (
                    ("--no-default-features", "--features", "https"),
                    {"https", "aws-lc-rs"},
                ),
                (("--all-features",), set(features)),
            ],
        )
        self.assertIn(
            (
                ("--no-default-features", "--features", "https,mtc"),
                {"https", "aws-lc-rs", "mtc"},
            ),
            list(feature_matrix({**features, "mtc": []})),
        )
        self.assertIn(
            (("--no-default-features", "--features", "aws-lc-rs,mtc"), {"aws-lc-rs", "mtc"}),
            list(feature_matrix({**features, "mtc": []})),
        )

    def test_client_graph_requires_each_capability_independently(self):
        core = {
            "base64ct",
            "der",
            "idna",
            "iri-string",
            "jiff",
            "serde",
            "serde_json",
            "zeroize",
        }
        features = {
            "aws-lc-rs": "aws-lc-sys",
            "rustls": "aws_lc_rs",
            "rustls-webpki": "aws-lc-rs",
        }
        self.assertEqual(PROVIDER, {"aws-lc-rs", "aws-lc-sys"})
        self.assertTrue(
            {"tokio", "rustls", "tokio-rustls", "hyper", "hyper-util"} <= TRANSPORT
        )

        def check(enabled, names, actual=None):
            root = enabled if actual is None else actual
            lines = [f"certwright v1|{','.join(sorted(root))}"]
            lines.extend(f"{name} v1|{features.get(name, '')}" for name in names)
            cargo = Mock(return_value="\n".join(lines).encode())
            verify_tree(
                cargo, self.dev, "--edges=normal,build", client_features=enabled
            )

        for enabled, extra in [
            (set(), set()),
            ({"default"}, set()),
            ({"aws-lc-rs"}, PROVIDER),
            ({"mtc"}, set()),
            ({"aws-lc-rs", "mtc"}, PROVIDER),
            ({"https", "aws-lc-rs", "mtc"}, PROVIDER | TRANSPORT),
            ({"https", "aws-lc-rs"}, PROVIDER | TRANSPORT),
            ({"default", "https", "aws-lc-rs"}, PROVIDER | TRANSPORT),
        ]:
            names = core | extra
            check(enabled, names)
            for name in (
                core | PROVIDER | TRANSPORT | {MOCK, "rcgen", "yasna", "tokio-macros"}
            ):
                with (
                    self.subTest(enabled=enabled, name=name),
                    self.assertRaises(ValueError),
                ):
                    check(enabled, names ^ {name})
            # A transitive AWS-LC dependency cannot substitute for the client feature.
            with self.subTest(enabled=enabled), self.assertRaises(ValueError):
                check(enabled, names, enabled ^ {"aws-lc-rs"})
        with (
            patch.dict(features, {"aws-lc-rs": "aws-lc-sys,prebuilt-nasm"}),
            self.assertRaises(ValueError),
        ):
            check({"aws-lc-rs"}, core | PROVIDER)

    def test_direct_dependency_contract(self):
        packages = json.loads(
            subprocess.check_output(
                ["cargo", "metadata", "--no-deps", "--format-version=1", "--frozen"],
                cwd=WORKSPACE,
                env=isolated_build_env(self.dev),
            )
        )["packages"]
        for package in packages:
            deps = normal_dependencies(package)
            self.assertNotIn(MOCK, deps)
            for name in ("aws-lc-rs", "base64ct", "serde", "serde_json"):
                self.assertIn(name, deps)
            aws = next(d for d in package["dependencies"] if d["name"] == "aws-lc-rs")
            for field, value in [
                ("kind", "build"),
                ("kind", "dev"),
                ("target", "cfg(unix)"),
                ("rename", "provider"),
                ("optional", not aws["optional"]),
                ("features", ["default"]),
                ("uses_default_features", True),
            ]:
                with (
                    self.subTest(package=package["name"], field=field),
                    patch.dict(aws, {field: value}),
                    self.assertRaises(ValueError),
                ):
                    normal_dependencies(package)
            for added in ([], [aws, aws], [{**aws, "name": "unexpected"}]):
                changed = [d for d in package["dependencies"] if d is not aws] + added
                with self.assertRaises(ValueError):
                    normal_dependencies({**package, "dependencies": changed})
        client = next(p for p in packages if p["name"] == CLIENT)
        for name, value in [
            ("https", [f for f in client["features"]["https"] if f != "aws-lc-rs"]),
            ("aws-lc-rs", ["dep:aws-lc-rs", "dep:tokio"]),
            ("mtc", ["https"]),
            ("mtc", ["aws-lc-rs"]),
        ]:
            with (
                patch.dict(client["features"], {name: value}),
                self.assertRaises(ValueError),
            ):
                normal_dependencies(client)


if __name__ == "__main__":
    unittest.main()
