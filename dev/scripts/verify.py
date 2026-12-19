"""Verify the proposed signatures, workspace and actual crate archives with one toolchain."""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
from pathlib import Path, PurePosixPath

WORKSPACE = Path(__file__).resolve().parents[1]
APPENDIX = WORKSPACE.parent / "docs/design/api-contract.rs"
CLIENT = "certwright"
MOCK = "certwright-mock"
CONSUMER = "certwright-consumer"
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
TRANSPORT = {
    "tokio",
    "tokio-rustls",
    "rustls",
    "hyper",
    "hyper-util",
    "http-body-util",
    "aws-lc-rs",
    "aws-lc-sys",
}
BOUNDARIES = {
    "aws-lc-rs", "aws-lc-sys", "rcgen", "rustls", "rustls-pki-types", "rustls-webpki",
    "tokio-rustls", "zeroize", "der", "spki", "x509-cert", "base64ct", "pem-rfc7468", "yasna",
    "httparse", "http", "http-body", "http-body-util", "hyper", "hyper-util",
}
BANNED = {"ring", "openssl", "openssl-sys", "openssl-src", "native-tls", "rsa"}
REQUIRED = {
    "Cargo.toml",
    "Cargo.toml.orig",
    "Cargo.lock",
    "README.md",
    "LICENSE-MIT",
    "LICENSE-APACHE",
    "src/lib.rs",
}
OFFLINE_EXAMPLES = {"directory", "minimal", "scheduler", "restart"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read_toml(path):
    with path.open("rb") as file:
        return tomllib.load(file)


def metadata(cargo, cwd, *flags, lock="--frozen"):
    return json.loads(cargo("metadata", lock, "--format-version=1", *flags, cwd=cwd, capture=True))


def isolated_build_env(root):
    # Cargo can place intermediate artifacts in a separate shared build directory.
    target = str(root / "target")
    return {**os.environ, "CARGO_TARGET_DIR": target, "CARGO_BUILD_BUILD_DIR": target}


def verify_declarations(packages, workspace=None):
    """Reject alternate sources and wildcards before fetching anything."""
    found = False
    for package in packages:
        for dep in package["dependencies"]:
            if (
                dep["source"] == REGISTRY
                and "*" not in dep["req"]
                and {dep["name"], dep["rename"]}.isdisjoint({CLIENT, MOCK})
            ):
                continue
            require(
                workspace is not None
                and not found
                and package["name"] == CLIENT
                and dep["name"] == MOCK
                and dep["source"] is None
                and dep["req"] == "*"
                and dep["kind"] == "dev"
                and dep["target"] is None
                and dep["rename"] is None
                and dep.get("path") == str(workspace / "mock"),
                "Only the client's unconditional development dependency on ../mock is allowed",
            )
            # Cargo reports the same requirement for an omitted version and an explicit "*".
            manifest = read_toml(workspace / CLIENT / "Cargo.toml")
            require(
                manifest.get("dev-dependencies", {}).get(MOCK) == {"path": "../mock"},
                "Declare the mock directly with only the sibling path",
            )
            found = True
    return found


def verify_resolution(metadata, local, edge=None):
    """Check actual package identities, canonical paths and every resolved local edge."""
    ids = {}
    for package in metadata["packages"]:
        name = package["name"]
        if package["source"] is None:
            path = Path(package["manifest_path"])
            require(
                name in local
                and name not in ids
                and path == path.resolve(strict=True) == local[name] / "Cargo.toml",
                "Unexpected local package or redirected manifest",
            )
            ids[name] = package["id"]
        else:
            require(
                package["source"] == REGISTRY and name not in {CLIENT, MOCK},
                "Unexpected registry package or source",
            )
    require(ids.keys() == local.keys(), "Missing local package")
    expected = []
    if edge:
        parent, child, kind = edge
        expected.append((ids[parent], ids[child], child.replace("-", "_"), [{"kind": kind, "target": None}]))
    actual = [
        (node["id"], dep["pkg"], dep["name"], dep["dep_kinds"])
        for node in metadata["resolve"]["nodes"]
        for dep in node["deps"]
        if dep["pkg"] in ids.values()
    ]
    require(actual == expected, "Unexpected resolved local dependency")


def verify_policy(policy, packages, mock_edge):
    bans = policy["bans"]
    require(
        bans.get("wildcards") == "deny" and bans.get("allow-wildcard-paths", False) is mock_edge,
        "The path exception must be enabled only with the repository mock dependency",
    )
    guarded = {rule["crate"] for rule in bans.get("deny", []) if rule.get("deny-multiple-versions")}
    require(BOUNDARIES <= guarded, "Missing duplicate-version policy for a protocol boundary")
    if any(package["dependencies"] for package in packages):
        require(
            policy["licenses"].get("unused-license-exception") == "deny",
            "Remove unused license exceptions and enforce denial with the first dependency",
        )


def verify_tree(cargo, cwd, *flags, minimal=False):
    # Cargo.lock and full metadata can include dormant optional providers.
    tree = cargo(
        "tree", "--frozen", "--target=all", "--prefix=none", "--format={p}|{f}", *flags, cwd=cwd, capture=True
    ).decode()
    names = set()
    versions = {}
    for line in tree.splitlines():
        if not line:
            continue
        package, features = line.rsplit("|", 1)
        name, version, *_ = package.split()
        names.add(name)
        if name in BOUNDARIES:
            require(versions.setdefault(name, version) == version, f"Multiple active versions of {name}")
        if name in {"rustls", "rcgen"}:
            require("aws_lc_rs" in features.removesuffix(" (*)").split(","), f"Expected AWS-LC for {name}")
    require(names.isdisjoint(BANNED), "Unexpected active cryptography or TLS dependency")
    if minimal:
        require(
            names.isdisjoint(TRANSPORT | {MOCK, "rcgen"}),
            "Minimal client includes a bundled transport, provider or test dependency",
        )
    return names


def verify_lock(root, local):
    """Allow only the expected local packages and crates.io releases."""
    packages = read_toml(root / "Cargo.lock")["package"]
    registry = set()
    paths = []
    for package in packages:
        name = package["name"]
        if "source" not in package:
            paths.append(name)
        else:
            require(
                package["source"] == REGISTRY and name not in {CLIENT, MOCK},
                "Unexpected package or source in the standalone lockfile",
            )
            registry.add((name, package["version"], package["checksum"]))
    require(sorted(paths) == sorted(local), "Unexpected path package in the standalone lockfile")
    return registry


def verify_consumer(root, package, cargo, locked):
    """Use only the extracted client and its locked registry versions, entirely offline."""
    consumer = root.parent / "consumer"
    (consumer / "src").mkdir(parents=True)
    # Compile a real call and a downstream transport against the extracted public API.
    # Example targets inside a package can accidentally rely on dev-dependencies.
    shutil.copyfile(root / "examples/directory.rs", consumer / "src/main.rs")
    features = [f"certwright/{name}" for name in package["features"] if name != "default"]
    (consumer / "Cargo.toml").write_text(
        f'[workspace]\n[package]\nname = "{CONSUMER}"\nversion = "0.0.0"\nedition = "2024"\n'
        f'rust-version = "{package["rust_version"]}"\npublish = false\n'
        f'[dependencies]\ncertwright = {{ path = "../{root.name}", default-features = false }}\n'
        f"[features]\nall-client-features = {json.dumps(features)}\n",
        encoding="utf-8",
    )
    # Let Cargo add the consumer and prune unused dev dependencies without re-resolving
    # against whatever newer versions happen to be cached on this machine.
    shutil.copyfile(root / "Cargo.lock", consumer / "Cargo.lock")
    graph = metadata(cargo, consumer, "--all-features", lock="--offline")
    verify_resolution(graph, {CLIENT: root, CONSUMER: consumer}, (CONSUMER, CLIENT, None))
    require(
        verify_lock(consumer, {CLIENT, CONSUMER}) <= locked,
        "Consumer dependencies diverged from the packaged lockfile",
    )
    for flags in ("--no-default-features", "--all-features"):
        minimal = flags == "--no-default-features"
        active = verify_tree(cargo, consumer, "--edges=normal,build", flags, minimal=minimal)
        if not minimal and "https" in package["features"]:
            require(TRANSPORT <= active, "Packaged HTTPS is missing its transport or provider")
        cargo("run", "--frozen", flags, cwd=consumer)


def verify_mock_consumer(root, package, cargo, locked):
    """Run repository tests from an external project against the unchanged mock extract."""
    consumer = root.parent / "mock-consumer"
    name = "certwright-mock-consumer"
    (consumer / "src").mkdir(parents=True)
    (consumer / "src/lib.rs").write_text("//! Offline checks of the packaged mock.\n", encoding="utf-8")
    tests = Path(package["manifest_path"]).parent / "tests"
    targets = {target["name"] for target in package["targets"] if "test" in target["kind"]}
    require({"transport", "limits"} <= targets, "The mock consumer needs both public test suites")
    for path in tests.rglob("*.rs"):
        require(path.resolve() == path, "Unexpected test source redirection")
        copy = consumer / "tests" / path.relative_to(tests)
        copy.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, copy)
    # The independent test client imports rustls directly. Use precisely the packaged feature set.
    tls = read_toml(root / "Cargo.toml")["dependencies"]["rustls"]
    require(tls["default-features"] is False, "Unexpected rustls default features")
    (consumer / "Cargo.toml").write_text(
        f'[workspace]\n[package]\nname = "{name}"\nversion = "0.0.0"\nedition = "2024"\n'
        f'rust-version = "{package["rust_version"]}"\npublish = false\n'
        f'[dev-dependencies]\n{MOCK} = {{ path = "../{root.name}", default-features = false }}\n'
        f'rustls = {{ version = "{tls["version"]}", default-features = false, '
        f'features = {json.dumps(tls["features"])} }}\n',
        encoding="utf-8",
    )
    shutil.copyfile(root / "Cargo.lock", consumer / "Cargo.lock")
    graph = metadata(cargo, consumer, "--all-features", lock="--offline")
    verify_resolution(graph, {MOCK: root, name: consumer}, (name, MOCK, "dev"))
    require(verify_lock(consumer, {MOCK, name}) <= locked, "Mock consumer changed registry versions")
    active = verify_tree(cargo, consumer, "--edges=normal,build,dev", "--all-features")
    require(CLIENT not in active, "The mock consumer must be independent of the client")
    print("Checking repository integration tests against the extracted mock", flush=True)
    flags = [flag for target in sorted(targets) for flag in ("--test", target)]
    cargo("test", "--frozen", *flags, cwd=consumer)


def verify_archive(archive, package, output, cargo, workspace_lock):
    """Check the allowlist before extracting regular files outside the workspace."""
    name = f"{package['name']}-{package['version']}"
    source = Path(package["manifest_path"]).parent
    examples = {target["name"]: target for target in package["targets"] if "example" in target["kind"]}
    files = set()
    with tarfile.open(archive, mode="r:gz") as crate:
        for member in crate:
            path = PurePosixPath(member.name)
            require(
                member.isfile() and path.parts[:1] == (name,) and ".." not in path.parts,
                f"Unexpected archive entry in {name}",
            )
            relative = str(path.relative_to(name))
            require(relative not in files, f"Duplicate archive entry in {name}")
            rust_input = relative.endswith(".rs") and (
                relative.startswith("src/")
                or (package["name"] == CLIENT and relative.startswith("examples/"))
            )
            require(
                relative in REQUIRED or relative == ".cargo_vcs_info.json" or rust_input,
                f"Unexpected file in {name}. Review the package allowlist.",
            )
            files.add(relative)
        require(REQUIRED <= files, f"Missing required file in {name}")
        crate.extractall(output, filter="data")

    root = output / name
    for filename in ["LICENSE-APACHE", "LICENSE-MIT"]:
        require(
            (root / filename).read_bytes() == (WORKSPACE.parent / filename).read_bytes(),
            f"License mismatch in {name}",
        )
    manifest = read_toml(root / "Cargo.toml")
    require(manifest["package"]["name"] == package["name"], "Package name mismatch")
    require(manifest["package"]["version"] == package["version"], "Package version mismatch")
    require(
        manifest["package"].get("repository") == package["repository"],
        f"Repository URL changed during packaging of {name}",
    )
    require(
        manifest["package"].get("publish") in (False, []),
        f"Publication guard lost during packaging of {name}",
    )
    require("workspace" not in manifest, "Expected a standalone normalized manifest")
    require(manifest["features"] == package["features"], f"Features changed in {name}")
    require(
        {item["name"] for item in manifest.get("example", [])} == set(examples),
        f"Example targets changed during packaging of {name}",
    )
    for target in examples.values():
        relative = Path(target["src_path"]).relative_to(source)
        require((root / relative).is_file(), f"Missing example in {name}")
    if package["name"] == CLIENT:
        require("directory" in examples, "The client must ship the offline directory example")

    print(f"Checking {name} with {len(files)} files and {len(examples)} examples", flush=True)
    locked = verify_lock(root, {package["name"]})
    require(locked <= workspace_lock, f"Registry versions changed during packaging of {name}")
    graph = metadata(cargo, root, "--all-features")
    verify_resolution(graph, {package["name"]: root})
    verify_declarations([p for p in graph["packages"] if p["id"] in graph["workspace_members"]])
    verify_tree(cargo, root, "--all-features", "--edges=normal,build,dev")
    for flags in ("--no-default-features", "--all-features"):
        cargo("check", "--frozen", "--all-targets", flags, cwd=root)
        cargo("test", "--frozen", flags, cwd=root)
    for example in sorted(OFFLINE_EXAMPLES.intersection(examples)):
        features = examples[example].get("required-features", [])
        flags = ["--features", ",".join(features)] if features else []
        cargo("run", "--frozen", "--example", example, "--no-default-features", *flags, cwd=root)
    if package["name"] == CLIENT:
        verify_consumer(root, package, cargo, locked)
    else:
        verify_mock_consumer(root, package, cargo, locked)


def verify_uri_corpus(toolchain, output):
    """Pin the independent path inputs and expected results without storing the generated rows."""
    source = WORKSPACE / "certwright/tests/support/uri_reference.rs"
    program = output / ("uri-reference.exe" if os.name == "nt" else "uri-reference")
    subprocess.run(
        ["rustc", toolchain, "--edition=2024", "-Dwarnings", "-O", source, "-o", program],
        check=True,
    )
    with subprocess.Popen([program], stdout=subprocess.PIPE) as process:
        digest = hashlib.file_digest(process.stdout, "sha256").hexdigest()
        require(process.wait() == 0, "URI corpus generation failed")
    require(
        digest == "e5a72c09b5af6a715b03d0ac7d491c3c1c3950f93891941f327692848974e08d",
        f"Review the changed URI corpus and its reference results ({digest})",
    )
    print(f"URI corpus SHA-256 {digest}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("toolchain")
    parser.add_argument("--allow-dirty", action="store_true", help="Local package preview only")
    options = parser.parse_args()
    toolchain = "+" + options.toolchain

    def cargo(*args, cwd=WORKSPACE, capture=False):
        return subprocess.run(
            ["cargo", toolchain, *args],
            cwd=cwd,
            check=True,
            env=None if cwd == WORKSPACE else isolated_build_env(cwd),
            stdout=subprocess.PIPE if capture else None,
        ).stdout

    with tempfile.TemporaryDirectory(prefix="certwright-check-") as directory:
        output = Path(directory).resolve()
        verify_uri_corpus(toolchain, output)
        subprocess.run(
            [sys.executable, "-B", WORKSPACE / "scripts/test_verify.py"],
            env={**os.environ, "RUSTUP_TOOLCHAIN": options.toolchain},
            check=True,
        )
        subprocess.run(
            [
                "rustc",
                toolchain,
                "--edition=2024",
                "-Dwarnings",
                "--crate-type=lib",
                "--emit=metadata",
                APPENDIX,
                "-o",
                output / "api.rmeta",
            ],
            check=True,
        )
        workspace_metadata = metadata(cargo, WORKSPACE, "--no-deps")
        packages = workspace_metadata["packages"]
        local = {CLIENT: WORKSPACE / CLIENT, MOCK: WORKSPACE / "mock"}
        require(
            len(packages) == len(local) and {p["name"] for p in packages} == local.keys(),
            "Review the package verification matrix for this workspace",
        )
        workspace = read_toml(WORKSPACE / "Cargo.toml")
        repository = workspace["workspace"]["package"].get("repository")
        require(
            repository and all(p["repository"] == repository for p in packages),
            "Both packages must use the workspace repository URL",
        )
        require(
            all(p["publish"] == [] and p["features"].get("default") == [] for p in packages),
            "Both packages must disable publication and have empty default features",
        )
        mock_edge = verify_declarations(packages, WORKSPACE)
        verify_policy(read_toml(WORKSPACE / "deny.toml"), packages, mock_edge)
        locked = verify_lock(WORKSPACE, local)
        cargo("fetch", "--locked")
        resolved = metadata(cargo, WORKSPACE, "--all-features")
        verify_resolution(resolved, local, (CLIENT, MOCK, "dev") if mock_edge else None)
        verify_tree(cargo, WORKSPACE, "--workspace", "--all-features", "--edges=normal,build,dev")
        verify_tree(
            cargo, WORKSPACE, "-p", CLIENT, "--no-default-features", "--edges=normal,build", minimal=True
        )

        for flags in ("--no-default-features", "--all-features"):
            cargo("check", "--workspace", "--frozen", "--all-targets", flags)
            cargo("test", "--workspace", "--frozen", flags)

        # Simulate feature unification with another JSON consumer in the same graph.
        cargo(
            "test", "--frozen", "-p", CLIENT, "--lib", "--no-default-features",
            "--features", "serde_json/arbitrary_precision,serde_json/raw_value,serde_json/float_roundtrip",
            "protocol::tests::json",
        )

        for package in packages:
            features = set(package["features"]) - {"default"}
            selections = sorted(features)
            if {"https", "mtc"} <= features:
                selections.append("https,mtc")
            for selection in selections:
                flags = ["--frozen", "-p", package["name"], "--no-default-features", "--features", selection]
                cargo("check", "--all-targets", *flags)
                cargo("test", *flags)

        dirty_flag = ["--allow-dirty"] if options.allow_dirty else []
        cargo("package", "--workspace", "--frozen", *dirty_flag)
        for package in packages:
            filename = f"{package['name']}-{package['version']}.crate"
            archive = Path(workspace_metadata["target_directory"]) / "package" / filename
            verify_archive(archive, package, output / package["name"], cargo, locked)


if __name__ == "__main__":
    main()
