"""Verify the proposed signatures, workspace and actual crate archives with one toolchain."""

import argparse
import base64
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
# Direct registry requirements after Cargo applies workspace inheritance. The handler for
# the one local development edge is separate. Design §13.1 distinguishes provider and I/O.
PORTABLE = {
    "base64ct": set(),
    "der": {"oid"},
    "idna": {"alloc", "compiled_data"},
    "iri-string": {"alloc"},
    "jiff": set(),
    "serde": {"alloc"},
    "serde_json": {"alloc"},
    "zeroize": {"alloc"},
}
AWS_LC = {"aws-lc-rs": {"aws-lc-sys"}}
HTTPS = {
    "http-body-util": set(),
    "hyper": {"client", "http1"},
    "hyper-util": {"tokio"},
    "rustls": {"std", "aws_lc_rs", "tls12"},
    "tokio": {"io-util", "net", "rt", "time"},
    "tokio-rustls": set(),
}
MOCK_DEPS = {
    **AWS_LC,
    **{name: PORTABLE[name] for name in ("base64ct", "serde", "serde_json", "zeroize")},
    "httparse": {"std"},
    "rcgen": {"aws_lc_rs", "zeroize"},
    "rustls": HTTPS["rustls"],
    "tokio": HTTPS["tokio"] | {"macros", "sync"},
    "tokio-rustls": {"aws_lc_rs", "tls12"},
}
PROVIDER = {"aws-lc-rs", "aws-lc-sys"}
TRANSPORT = HTTPS.keys() | {
    "http",
    "http-body",
    "httparse",
    "mio",
    "rustls-pki-types",
    "rustls-webpki",
    "socket2",
}
BOUNDARIES = {
    "aws-lc-rs",
    "aws-lc-sys",
    "rcgen",
    "rustls",
    "rustls-pki-types",
    "rustls-webpki",
    "tokio-rustls",
    "zeroize",
    "der",
    "spki",
    "x509-cert",
    "base64ct",
    "pem-rfc7468",
    "yasna",
    "httparse",
    "http",
    "http-body",
    "http-body-util",
    "hyper",
    "hyper-util",
}
BANNED = {
    "ring",
    "openssl",
    "openssl-sys",
    "openssl-src",
    "native-tls",
    "rsa",
    "aws-lc-fips-sys",
}
REQUIRED = {
    "Cargo.toml",
    "Cargo.toml.orig",
    "Cargo.lock",
    "README.md",
    "LICENSE-MIT",
    "LICENSE-APACHE",
    "src/lib.rs",
}
OTHER_OFFLINE_EXAMPLES = {"account", "minimal", "scheduler", "restart", "mtc"}
# Exercise the same public workflows against unified JSON features and both archives.
PAIRED_SUITES = (
    "exchange",
    "https",
    "accounts",
    "account_recovery",
    "orders",
    "mtc_consumer",
    "mtc_recovery",
    "mtc_properties",
    "order_recovery",
    "order_concurrency",
    "finalization",
    "revocation",
    "parallel_orders",
    "restart",
    "replacement_recovery",
    "trust_rotation",
)
PAIRED_FLAGS = tuple(flag for suite in PAIRED_SUITES for flag in ("--test", suite))


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read_toml(path):
    with path.open("rb") as file:
        return tomllib.load(file)


def verify_publication(package):
    """Keep both development packages closed until an authorized release change."""
    publication = package.get("publish")
    require(
        package["name"] in (CLIENT, MOCK)
        and (publication is False or publication == []),
        "Development packages must disable publication in metadata and archives",
    )


def metadata(cargo, cwd, *flags, lock="--frozen"):
    return json.loads(
        cargo("metadata", lock, "--format-version=1", *flags, cwd=cwd, capture=True)
    )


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


def normal_dependencies(package):
    """Compare direct features and kinds before fetching, then compare normalized requirements."""
    client = package["name"] == CLIENT
    expected = PORTABLE | AWS_LC | HTTPS if client else MOCK_DEPS
    optional = AWS_LC.keys() | HTTPS.keys() if client else set()
    if client:
        features = package["features"]
        require(features.get("mtc") == [], "MTC must remain independent of provider and transport")
        require(
            features.get("aws-lc-rs") == ["dep:aws-lc-rs"]
            and sorted(features.get("https", []))
            == ["aws-lc-rs", *sorted(f"dep:{n}" for n in HTTPS)],
            "The provider must be independent and HTTPS must enable it explicitly",
        )
    requirements = {}
    for dep in package["dependencies"]:
        name = dep["name"]
        if dep["source"] is None:  # Already checked by verify_declarations.
            continue
        require(
            name in expected
            and name not in requirements
            and dep["kind"] is None
            and dep["target"] is None
            and dep["rename"] is None
            and dep["optional"] == (name in optional)
            and not dep["uses_default_features"]
            and sorted(dep["features"]) == sorted(expected[name]),
            f"Review the direct dependency on {name} in {package['name']}",
        )
        requirements[name] = dep["req"]
    require(
        requirements.keys() == expected.keys(),
        f"Missing dependencies in {package['name']}",
    )
    return requirements


def feature_matrix(features):
    """Cargo flags and the exact features expected on the selected package."""
    yield (), {"default"}
    yield ("--no-default-features",), set()
    selections = sorted(set(features) - {"default"})
    if {"aws-lc-rs", "mtc"} <= features.keys():
        selections.append("aws-lc-rs,mtc")
    if {"https", "mtc"} <= features.keys():
        selections.append("https,mtc")
    for selection in selections:
        enabled = set(selection.split(","))
        if "https" in enabled:
            enabled.add("aws-lc-rs")
        yield ("--no-default-features", "--features", selection), enabled
    yield ("--all-features",), set(features)


def verify_resolution(metadata, local, edge=None, *additional_edges):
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
    for link in (edge, *additional_edges):
        if link is None:
            continue
        parent, child, kind = link
        expected.append(
            (
                ids[parent],
                ids[child],
                child.replace("-", "_"),
                [{"kind": kind, "target": None}],
            )
        )
    actual = [
        (node["id"], dep["pkg"], dep["name"], dep["dep_kinds"])
        for node in metadata["resolve"]["nodes"]
        for dep in node["deps"]
        if dep["pkg"] in ids.values()
    ]
    require(
        sorted(actual, key=lambda link: link[:3])
        == sorted(expected, key=lambda link: link[:3]),
        "Unexpected resolved local dependency",
    )


def verify_policy(policy, packages, mock_edge, locked=()):
    bans = policy["bans"]
    require(
        bans.get("wildcards") == "deny"
        and bans.get("allow-wildcard-paths", False) is mock_edge,
        "The path exception must be enabled only with the repository mock dependency",
    )
    guarded = {
        rule["crate"]
        for rule in bans.get("deny", [])
        if rule.get("deny-multiple-versions")
    }
    require(
        BOUNDARIES <= guarded,
        "Missing duplicate-version policy for a protocol boundary",
    )
    if any(package["dependencies"] for package in packages):
        require(
            policy["licenses"].get("unused-license-exception") == "deny",
            "Remove unused license exceptions and enforce denial with the first dependency",
        )
    versions = {f"{name}@={version}" for name, version, _ in locked}
    require(
        all(
            rule["crate"] in versions
            for rule in policy["licenses"].get("exceptions", [])
        ),
        "License exceptions must identify exact locked versions",
    )


def verify_tree(cargo, cwd, *flags, client_features=None):
    # Cargo.lock and full metadata can include dormant optional providers.
    tree = cargo(
        "tree",
        "--frozen",
        "--target=all",
        "--prefix=none",
        "--format={p}|{f}",
        *flags,
        cwd=cwd,
        capture=True,
    ).decode()
    names = set()
    versions = {}
    for line in tree.splitlines():
        if not line:
            continue
        package, raw = line.rsplit("|", 1)
        features = set(raw.removesuffix(" (*)").split(",")) - {""}
        name, version, *_ = package.split()
        names.add(name)
        if name in BOUNDARIES:
            require(
                versions.setdefault(name, version) == version,
                f"Multiple active versions of {name}",
            )
        if name == CLIENT and client_features is not None:
            require(features == client_features, "Unexpected active client features")
        if name in PROVIDER:
            required = AWS_LC.get(name, set())
            # Only the TLS stack requests the optional prebuilt assembler objects.
            allowed = required
            if client_features is None or "https" in client_features:
                allowed = required | {"prebuilt-nasm"}
            require(
                required <= features <= allowed,
                f"Unexpected provider features for {name}",
            )
        if name in {"rustls", "rcgen", "rustls-webpki"}:
            backend = "aws-lc-rs" if name == "rustls-webpki" else "aws_lc_rs"
            require(
                backend in features and "ring" not in features,
                f"Expected only AWS-LC for {name}",
            )
        if name in {"hyper", "hyper-util"}:
            require(
                features.isdisjoint({"http2", "client-legacy"}),
                "Unexpected HTTP client features",
            )
    require(
        names.isdisjoint(BANNED), "Unexpected active cryptography or TLS dependency"
    )
    if client_features is not None:
        require(
            CLIENT in names and PORTABLE.keys() <= names,
            "Client graph is missing a portable dependency",
        )
        require(
            names.isdisjoint({MOCK, "rcgen", "yasna", "tokio-macros"}),
            "Client graph includes a test dependency",
        )
        require(
            names & PROVIDER == (PROVIDER if "aws-lc-rs" in client_features else set()),
            "Client graph does not match the requested provider",
        )
        require(
            names & TRANSPORT == (TRANSPORT if "https" in client_features else set()),
            "Client graph does not match the requested HTTPS transport",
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
    require(
        sorted(paths) == sorted(local),
        "Unexpected path package in the standalone lockfile",
    )
    return registry


def verify_build(cargo, root, package):
    """Keep normal/build edges separate from workspace test feature unification."""
    name = package["name"]
    for flags, enabled in feature_matrix(package["features"]):
        if root == WORKSPACE and "--features" not in flags:
            if name == MOCK:
                continue  # Covered by the workspace runs below.
            selection = ("--workspace",)
        else:
            selection = ("-p", name)
        print(
            f"Checking {' '.join(selection)} with {' '.join(flags) or 'defaults'}",
            flush=True,
        )
        verify_tree(cargo, root, *selection, *flags, "--edges=normal,build,dev")
        if name == CLIENT:
            verify_tree(
                cargo,
                root,
                "-p",
                CLIENT,
                *flags,
                "--edges=normal,build",
                client_features=enabled,
            )
        cargo("check", "--frozen", "--all-targets", *selection, *flags, cwd=root)
        cargo("test", "--frozen", *selection, *flags, cwd=root)
        if root != WORKSPACE and name == CLIENT:
            cargo("run", "--frozen", "--example", "directory", *flags, cwd=root)


def consumer_inputs(tests):
    """Copy only fixed public inputs, without giving the consumer a path into the repository."""
    vectors = WORKSPACE.parent / "docs/vectors"
    flow = json.loads((vectors / "flow.json").read_bytes())
    keys = json.loads((vectors / "keys.json").read_bytes())
    request = flow["requests"]["finalize"]

    def decode(text):
        return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))

    # RFC 8555 §7.4 and design §5.4. Keep the original signature segments and PKCS #10 DER.
    csr = json.loads(decode(request["payload"]))["csr"]
    for name, value in {
        "csr": csr,
        "csr-digest": flow["csrDigest"],
        "leaf": keys["p384"]["spki"],
        "leaf-digest": flow["spkiDigest"],
        "account": keys["p256"]["spki"],
        "account-digest": keys["p256"]["fingerprint"],
        "signature": request["signature"],
        "issuer": flow["issuerDer"],
    }.items():
        (tests / name).write_bytes(decode(value))
    (tests / "input").write_text(
        f"{request['protected']}.{request['payload']}", encoding="ascii"
    )
    (tests / "jwk").write_text(json.dumps(flow["jwk"]), encoding="ascii")


def consumer_header(name, package, *, version="0.0.0"):
    """Keep the repository's license and MSRV on the copied examples and tests."""
    return (
        f'[workspace]\n[package]\nname = "{name}"\nversion = "{version}"\nedition = "2024"\n'
        f'rust-version = "{package["rust_version"]}"\nlicense = "{package["license"]}"\npublish = false\n'
    )


def prepare_consumer(root, package):
    """Create a standalone test application with only the extracted client as a dependency."""
    consumer = root.parent / "consumer"
    (consumer / "src").mkdir(parents=True)
    # Compile a real call and a downstream transport against the extracted public API.
    # Example targets inside a package can accidentally rely on dev-dependencies.
    shutil.copyfile(root / "examples/directory.rs", consumer / "src/main.rs")
    tests = consumer / "tests"
    tests.mkdir()
    shutil.copyfile(WORKSPACE / "scripts/consumer.rs", tests / "consumer.rs")
    consumer_inputs(tests)
    # Forward each feature separately. Enabling HTTPS must suffice for the provider API.
    features = "".join(
        f'{name} = ["certwright/{name}"]\n' for name in package["features"]
    )
    (consumer / "Cargo.toml").write_text(
        f"{consumer_header(CONSUMER, package)}"
        f'[dependencies]\ncertwright = {{ path = "../{root.name}", default-features = false }}\n'
        f"[features]\n{features}",
        encoding="utf-8",
    )
    # Let Cargo add the consumer and prune unused dev dependencies without re-resolving
    # against whatever newer versions happen to be cached on this machine.
    shutil.copyfile(root / "Cargo.lock", consumer / "Cargo.lock")
    return consumer


def verify_consumer(root, package, cargo, locked):
    """Use only the extracted client and its locked registry versions, entirely offline."""
    consumer = prepare_consumer(root, package)
    graph = metadata(cargo, consumer, "--all-features", lock="--offline")
    verify_resolution(
        graph, {CLIENT: root, CONSUMER: consumer}, (CONSUMER, CLIENT, None)
    )
    require(
        verify_lock(consumer, {CLIENT, CONSUMER}) <= locked,
        "Consumer dependencies diverged from the packaged lockfile",
    )
    for flags, enabled in feature_matrix(package["features"]):
        verify_tree(
            cargo, consumer, "--edges=normal,build", *flags, client_features=enabled
        )
        cargo("run", "--frozen", *flags, cwd=consumer)
        cargo("test", "--frozen", "--test", "consumer", *flags, cwd=consumer)


def verify_mock_consumer(root, package, cargo, locked):
    """Run repository tests from an external project against the unchanged mock extract."""
    consumer = root.parent / "mock-consumer"
    name = "certwright-mock-consumer"
    (consumer / "src").mkdir(parents=True)
    (consumer / "src/lib.rs").write_text(
        "//! Offline checks of the packaged mock.\n", encoding="utf-8"
    )
    tests = Path(package["manifest_path"]).parent / "tests"
    targets = {
        target["name"] for target in package["targets"] if "test" in target["kind"]
    }
    require(
        {"transport", "limits", "signed"} <= targets,
        "The mock consumer needs the transport, limits and signed request suites",
    )
    for path in tests.rglob("*.rs"):
        require(path.resolve() == path, "Unexpected test source redirection")
        copy = consumer / "tests" / path.relative_to(tests)
        copy.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, copy)
    # The independent test client imports rustls directly. Use precisely the packaged feature set.
    tls = read_toml(root / "Cargo.toml")["dependencies"]["rustls"]
    require(tls["default-features"] is False, "Unexpected rustls default features")
    (consumer / "Cargo.toml").write_text(
        f"{consumer_header(name, package)}"
        f'[dev-dependencies]\n{MOCK} = {{ path = "../{root.name}", default-features = false }}\n'
        f'rustls = {{ version = "{tls["version"]}", default-features = false, '
        f"features = {json.dumps(tls['features'])} }}\n",
        encoding="utf-8",
    )
    shutil.copyfile(root / "Cargo.lock", consumer / "Cargo.lock")
    graph = metadata(cargo, consumer, "--all-features", lock="--offline")
    verify_resolution(graph, {MOCK: root, name: consumer}, (name, MOCK, "dev"))
    require(
        verify_lock(consumer, {MOCK, name}) <= locked,
        "Mock consumer changed registry versions",
    )
    active = verify_tree(cargo, consumer, "--edges=normal,build,dev", "--all-features")
    require(CLIENT not in active, "The mock consumer must be independent of the client")
    print(
        "Checking repository integration tests against the extracted mock", flush=True
    )
    flags = [flag for target in sorted(targets) for flag in ("--test", target)]
    cargo("test", "--frozen", *flags, cwd=consumer)


def verify_client_examples(examples):
    """Keep all promised examples runnable without the HTTPS dependency closure."""
    require(
        "directory" in examples and not examples["directory"].get("required-features"),
        "Expected the no-feature discovery example",
    )
    for name in sorted(OTHER_OFFLINE_EXAMPLES):
        features = ["aws-lc-rs", "mtc"] if name == "mtc" else ["aws-lc-rs"]
        require(
            name in examples and examples[name].get("required-features") == features,
            f"Expected the offline {name} example with {features}",
        )


def verify_archive(archive, package, output, cargo, workspace_lock):
    """Check the allowlist before extracting regular files outside the workspace."""
    name = f"{package['name']}-{package['version']}"
    source = Path(package["manifest_path"]).parent
    examples = {
        target["name"]: target
        for target in package["targets"]
        if "example" in target["kind"]
    }
    files = set()
    with tarfile.open(archive, mode="r:gz") as crate:
        for member in crate:
            path = PurePosixPath(member.name)
            require(
                member.isfile()
                and path.parts[:1] == (name,)
                and ".." not in path.parts,
                f"Unexpected archive entry in {name}",
            )
            relative = str(path.relative_to(name))
            require(relative not in files, f"Duplicate archive entry in {name}")
            rust_input = relative.endswith(".rs") and (
                relative.startswith("src/")
                or (package["name"] == CLIENT and relative.startswith("examples/"))
            )
            require(
                relative in REQUIRED
                or relative == ".cargo_vcs_info.json"
                or rust_input,
                f"Unexpected file in {name}. Review the package allowlist.",
            )
            files.add(relative)
        require(REQUIRED <= files, f"Missing required file in {name}")
        crate.extractall(output, filter="data")

    root = output / name
    expected = set(REQUIRED)
    folders = ["src", "examples"] if package["name"] == CLIENT else ["src"]
    for folder in folders:
        expected.update(
            path.relative_to(source).as_posix()
            for path in (source / folder).rglob("*.rs")
        )
    require(
        files - {".cargo_vcs_info.json"} == expected,
        f"Source inventory changed in {name}",
    )
    for filename in expected - {"Cargo.toml", "Cargo.lock"}:
        original = "Cargo.toml" if filename == "Cargo.toml.orig" else filename
        require(
            (root / filename).read_bytes() == (source / original).read_bytes(),
            f"Source bytes changed during packaging of {name}",
        )
    for filename in ["LICENSE-APACHE", "LICENSE-MIT"]:
        require(
            (root / filename).read_bytes()
            == (WORKSPACE.parent / filename).read_bytes(),
            f"License mismatch in {name}",
        )
    manifest = read_toml(root / "Cargo.toml")
    require(manifest["package"]["name"] == package["name"], "Package name mismatch")
    require(
        manifest["package"]["version"] == package["version"], "Package version mismatch"
    )
    require(
        manifest["package"]["rust-version"] == package["rust_version"]
        and manifest["package"]["edition"] == package["edition"]
        and manifest["package"]["license"] == package["license"],
        f"Rust or license metadata changed during packaging of {name}",
    )
    require(
        manifest["package"].get("repository") == package["repository"],
        f"Repository URL changed during packaging of {name}",
    )
    verify_publication(manifest["package"])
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
        verify_client_examples(examples)

    print(
        f"Checking {name} with {len(files)} files and {len(examples)} example targets",
        flush=True,
    )
    locked = verify_lock(root, {package["name"]})
    require(
        locked <= workspace_lock,
        f"Registry versions changed during packaging of {name}",
    )
    graph = metadata(cargo, root, "--all-features")
    verify_resolution(graph, {package["name"]: root})
    extracted = next(p for p in graph["packages"] if p["name"] == package["name"])
    verify_declarations([extracted])
    require(
        normal_dependencies(extracted) == normal_dependencies(package),
        f"Dependency requirements changed during packaging of {name}",
    )
    verify_build(cargo, root, extracted)
    for example in sorted(OTHER_OFFLINE_EXAMPLES.intersection(examples)):
        features = examples[example].get("required-features", [])
        flags = ["--features", ",".join(features)] if features else []
        cargo(
            "run",
            "--frozen",
            "--example",
            example,
            "--no-default-features",
            *flags,
            cwd=root,
        )
    if package["name"] == CLIENT:
        verify_consumer(root, package, cargo, locked)
    else:
        verify_mock_consumer(root, package, cargo, locked)
    return root


def runnable_cases(cargo, consumer, args):
    """Exclude ignored test cases that Cargo still reports in a plain listing."""

    def names(*flags):
        listing = cargo(*args, "--", "--list", *flags, cwd=consumer, capture=True)
        return {
            name for name in listing.decode().splitlines() if name.endswith(": test")
        }

    return names() - names("--ignored")


def verify_workflows(runnable, required):
    """Keep the required names distinct and check the non-ignored listing."""
    names = set(required)
    require(len(names) == len(required), "Duplicate required workflow case")
    require(names <= runnable, "Expected the public workflow and recovery suites")


def verify_pair(output, roots, package, cargo, locked):
    """Run the public workflows in a consumer with both extracted packages."""
    name = "certwright-pair"
    consumer = output / "dev" / name
    tests = consumer / "tests"
    tests.mkdir(parents=True)
    # Exercise the shipped application modules, including the private store and signer.
    # Only the peer, issuer, launcher and assertions come from repository tests.
    restart = roots[CLIENT] / "examples/restart"
    shutil.copytree(
        restart, consumer / "examples/restart", ignore=shutil.ignore_patterns("main.rs")
    )
    (consumer / "examples/mtc").mkdir()
    shutil.copyfile(
        roots[CLIENT] / "examples/mtc/fixture.rs", consumer / "examples/mtc/fixture.rs"
    )
    directory = WORKSPACE / CLIENT / "tests"
    (tests / "support").mkdir()
    for helper in ("directory_cases.rs", "ari.rs", "connection.rs"):
        shutil.copyfile(directory / "support" / helper, tests / "support" / helper)
    # Keep the repository-relative fixture paths. No test can read the original checkout.
    vectors = output / "docs/vectors"
    vectors.mkdir(parents=True)
    for vector in ("classic.json", "properties.json"):
        shutil.copyfile(WORKSPACE.parent / "docs/vectors" / vector, vectors / vector)
    for suite in PAIRED_SUITES:
        shutil.copyfile(directory / f"{suite}.rs", tests / f"{suite}.rs")
        for path in (directory / suite).rglob("*.rs"):
            target = tests / path.relative_to(directory)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, target)
    # Forward the shipped client's HTTPS, provider and MTC flags. Use the same feature sets
    # for the direct test imports, with no ambient development dependencies.
    parts = [
        # The HTTPS peer checks the client version in User-Agent against CARGO_PKG_VERSION.
        consumer_header(name, package, version=package["version"]),
        f'[features]\nhttps = ["{CLIENT}/https", "aws-lc-rs"]\n'
        f'mtc = ["{CLIENT}/mtc"]\n'
        f'aws-lc-rs = ["{CLIENT}/aws-lc-rs"]\n[dependencies]\n',
    ]
    for dependency in (CLIENT, MOCK):
        path = roots[dependency].relative_to(output).as_posix()
        if dependency == MOCK:
            parts.append("[dev-dependencies]\n")
        parts.append(
            f'{dependency} = {{ path = "../../{path}", default-features = false }}\n'
        )
    declared = read_toml(roots[CLIENT] / "Cargo.toml")["dependencies"]
    for dependency in ("aws-lc-rs", "base64ct", "rustls", "serde_json", "tokio", "zeroize"):
        spec = declared[dependency]
        require(
            spec["default-features"] is False, "Unexpected test dependency defaults"
        )
        parts.append(
            f'{dependency} = {{ version = "{spec["version"]}", default-features = false, '
            f"features = {json.dumps(spec.get('features', []))} }}\n"
        )
    (consumer / "Cargo.toml").write_text("".join(parts), encoding="utf-8")
    shutil.copyfile(WORKSPACE / "Cargo.lock", consumer / "Cargo.lock")
    graph = metadata(cargo, consumer, "--all-features", lock="--offline")
    local = {**roots, name: consumer}
    verify_resolution(graph, local, (name, CLIENT, None), (name, MOCK, "dev"))
    require(
        verify_lock(consumer, local) <= locked,
        "Paired consumer changed a registry release",
    )
    active = verify_tree(cargo, consumer, "--edges=normal,build,dev", "--all-features")
    require(
        {CLIENT, MOCK} | PROVIDER | TRANSPORT <= active, "Incomplete paired consumer"
    )
    args = ("test", "--frozen", "--all-features", *PAIRED_FLAGS)
    # A missing feature or accidental cfg must not turn a required suite into a zero-test pass.
    names = runnable_cases(cargo, consumer, args)
    verify_workflows(
        names,
        (
            "creation_needs_an_explicit_role_commit_before_a_bound_read: test",
            "either::a_scope_only_adapter_cannot_opt_in_to_required_hybrid_by_accident: test",
            "creation::profile_refusal_requires_the_profiled_request_and_a_matching_problem: test",
            "finalize::invalid_profile_settles_the_pin_but_never_supplies_a_fallback: test",
            "mtc::restart::invalid_profile_stops_mtc_creation_and_finalization_without_downgrade: test",
            "alternates::ledger::cancelling_an_alternate_after_headers_closes_only_that_destination: test",
            "alternates::ledger::an_expired_alternate_closes_only_that_destination_and_keeps_its_charge: test",
            "mtc::visits::an_interrupted_202_closes_every_alias_even_with_spare_credit: test",
            "mtc::visits::stopping_after_settlement_cannot_reopen_a_decoded_202_or_200: test",
            "mtc::visits::loss_of_the_settlement_reply_cannot_authorize_the_next_poll: test",
            "alternates::ledger::an_interruption_at_settlement_keeps_the_exact_charge_and_closes_the_visit: test",
            "mtc::restart::an_empty_rebind_retires_both_the_old_approval_and_a_queued_poll: test",
            "mtc::restart::rebind::a_fully_reserved_graph_must_pass_all_digest_checks_before_retirement: test",
            "mtc::restart::rebind::a_late_rebind_failure_preserves_the_original_monotonic_floor: test",
            "mtc::restart::rebind::a_current_certificate_from_an_observer_plan_can_rebind_exactly_once: test",
            "mtc::restart::rebind::a_delayed_rebind_cannot_overwrite_a_newer_committed_generation: test",
            "mtc::restart::timers::a_rebind_cannot_shorten_a_later_caller_decision: test",
            "mtc::restart::timers::a_lost_replacement_receipt_preserves_the_last_committed_poll_origin: test",
            "mtc::restart::timers::a_reconciled_replacement_keeps_its_observed_time_across_a_utc_jump: test",
            "tls::preference_allows_compatible_peers_and_reports_the_actual_selection: test",
            "tls::only_the_exact_configuration_names_select_a_policy: test",
            "tls::required_hybrid_stops_incompatible_peers_before_http_without_reconnecting: test",
            "tls::http_write_evidence_follows_the_selected_adapter_and_provider: test",
            "tls::probe::each_policy_reports_the_actual_handshake_without_http_or_reconnect: test",
            "tls::probe::literal_peers_skip_resolution_and_sni: test",
            "tls::probe::missing_alpn_retains_the_authenticated_pair_but_untrusted_peers_do_not: test",
            "tls::probe::only_the_selected_https_adapter_can_probe_the_approved_ari_route: test",
            "tls::probe::local_checks_and_every_resolved_address_still_govern_the_probe: test",
            "tls::probe::cancellation_during_the_handshake_settles_without_http: test",
            "tls::probe::journal::admission_debit_and_settlement_remain_distinct_without_http: test",
            "tls::probe::journal::a_waiter_can_cancel_probe_delivery_during_slot_release: test",
            "renewal::a_waiter_can_retire_the_predecessor_before_window_delivery: test",
            "renewal::a_non_canceling_signal_can_retire_the_predecessor_at_handoff: test",
            "tls::probe::journal::probes_neither_publish_a_directory_nor_bypass_an_existing_hold: test",
            "tls::probe::a_refused_tcp_candidate_allows_one_tls_connection_on_the_same_lookup: test",
            "connection::a_tls_probe_applies_the_connection_deadline_to_its_only_lookup: test",
            "connection::dropping_a_tls_probe_releases_the_lookup_but_keeps_the_unsettled_debit: test",
            "suspension::origin::a_late_tls_refusal_preserves_the_other_providers_hold: test",
            "tls::strict_policy_is_immutable_across_both_transport_branches: test",
            "tls::requiring_hybrid_keeps_anchor_and_address_checks: test",
            "tls::strict_custom_adapters_must_report_the_exact_pair_once: test",
            "caller_signed_ml_dsa_44_order_preserves_the_explicit_format_policy: test",
            "all_pinned_binary_vectors: test",
            "graph::round_trip_keeps_every_body_property_and_charge_with_one_shared_timer: test",
            "graph::nonce_settlements_are_checked_per_operation_even_for_a_pending_path: test",
            "alternates::recovery::ledger::a_dispatched_alternate_requires_zero_settlement_on_its_own_nonce_children: test",
            "graph::stores::two_stores_recover_on_both_sides_of_the_shared_path_commit: test",
            "mtc::one_optional_timer_spends_exact_bytes_and_no_additional_path_slot: test",
            "mtc::restart::fresh_client_recovers_the_original_timer_and_polls_once_on_the_same_slot: test",
            "mtc::restart::a_fresh_client_recovers_both_completed_artifacts_without_refetching: test",
            "mtc::restart::retry::one_due_poll_retries_only_after_acknowledged_rejection_and_settlement: test",
            "mtc::races::a_new_ordinary_constraint_withdraws_an_in_flight_signature_before_debit: test",
            "mtc::races::a_later_scheduling_decision_withdraws_an_earlier_poll_during_signing: test",
            "mtc::races::a_later_decision_after_debit_stops_the_poll_and_nonce_before_handoff: test",
            "mtc::races::a_later_decision_during_resolution_stops_the_poll_and_nonce_before_connecting: test",
            "mtc::races::an_edge_rejected_only_after_settlement_does_not_claim_a_completed_target: test",
            "mtc::races::rollback_at_receipt_cannot_publish_an_unrestorable_response: test",
            "mtc::constraints::mixed_index::a_mixed_index_cannot_leave_an_optional_visit_for_a_202_or_a_different_leaf: test",
            "mtc::constraints::agreement_requires_the_same_authenticated_issuer_log_entry_contents_key_and_fetch: test",
            "mtc::constraints::contradictory_ordinary_sources_cannot_authorize_even_the_first_fetch: test",
            "mtc::a_new_ordinary_edge_preserves_the_original_wait_and_then_requires_status_200: test",
            "either::both_body_types_keep_one_dispatch_and_the_selected_policy: test",
            "either::either_preflight_can_stop_before_allocation: test",
            "either::read_uses_the_narrowed_problem_limit_or_no_grant_at_all: test",
            "either::a_refusal_keeps_only_the_permitted_evidence_and_never_grants_a_read: test",
            "either::a_lost_header_acknowledgment_drops_the_body_and_blocks_later_work: test",
            "either::hard_drop_releases_the_suspended_owner_at_each_wait_and_preserves_the_debit: test",
            "either::start_and_read_failures_are_final_for_the_dispatch: test",
            "either::a_local_adapter_and_the_https_connector_share_one_client_type: test",
            "missing_roots_and_invalid_der_fail_before_resolution: test",
            "an_unusable_prepared_key_cannot_authorize_the_peer: test",
            "prepared_anchors_retain_their_name_constraints: test",
            "trust_and_hostname_failures_never_advance_to_another_candidate: test",
            "a_tcp_failure_can_advance_within_the_original_resolution: test",
            "connection::a_resolver_certificate_error_is_not_an_acme_peer_rejection: test",
            "connection::a_dropped_handshake_is_a_transport_failure: test",
            "cancellation::canceling_a_pending_handshake_preserves_the_debit: test",
            "cancellation::only_a_settled_pre_http_stop_allows_a_fresh_directory_read: test",
            "registration::certificate_rejection_preserves_the_nonce_or_registration_debit_and_pin_state: test",
            "binding::a_generic_refusal_and_lookup_miss_leave_the_eab_registration_pending: test",
            "contacts::a_second_omission_leaves_the_last_contact_clear_unconfirmed: test",
            "lookup::an_exact_parent_problem_requires_settlement_and_keeps_the_pending_role: test",
            "a_miss_before_acceptance_cannot_authorize_another_registration: test",
            "an_unconfirmed_update_is_reconciled_by_one_explicit_authenticated_read: test",
            "an_accepted_dns01_trigger_survives_fresh_reads_and_new_propagation_evidence: test",
            "inspection_after_worker_loss_preserves_each_debit_and_one_failed_name: test",
            "a_live_finalization_retries_bad_nonce_only_with_durable_acknowledgment: test",
            "worker_loss_after_bad_nonce_requires_cleanup_and_a_new_finalization_decision: test",
            "a_dispatched_bad_nonce_successor_keeps_its_own_fence_after_worker_loss: test",
            "losing_the_successor_reply_preserves_the_committed_outcome_and_pin_state: test",
            "primary::worker_loss_before_primary_commit_keeps_the_download_charge_without_a_candidate: test",
            "a_later_ready_read_cannot_release_an_interrupted_csr_submission: test",
            "losing_the_quarantine_reply_cannot_restore_the_original_location: test",
            "a_delayed_invalid_read_withdraws_the_winning_ready_view_and_blocks_submission: test",
            "a_delayed_ready_read_cannot_reopen_an_invalid_order: test",
            "a_delayed_processing_read_preserves_the_issued_certificate_and_download: test",
            "a_delayed_valid_read_requires_an_explicit_new_poll_for_download: test",
            "a_delayed_immutable_target_substitution_still_quarantines_the_creation: test",
            "a_concurrent_certificate_change_takes_precedence_over_a_weaker_echo_failure: test",
            "expiry::a_delayed_unknown_status_suspends_a_ready_view_until_a_fresh_read: test",
            "expiry::a_delayed_shorter_expiry_suspends_the_winning_ready_view: test",
            "staggered::different_concurrent_defaults_withdraw_ready_until_a_consistent_read: test",
            "staggered::agreeing_concurrent_defaults_leave_the_winning_ready_view_usable: test",
            "staggered::an_overlapping_omission_preserves_late_bounds_for_independent_reads: test",
            "staggered::distinct_positive_bounds_on_staggered_reads_still_quarantine: test",
            "settlement::a_late_ready_settlement_cannot_reopen_an_invalid_order: test",
            "settlement::a_late_processing_settlement_preserves_the_newer_certificate: test",
            "settlement::a_late_ready_settlement_preserves_the_newer_ready_revision: test",
            "settlement::a_late_ready_settlement_cannot_lift_a_provisional_profile_suspension: test",
            "settlement::a_denied_download_route_still_closes_submission_across_reversed_settlements: test",
            "creation::a_denied_certificate_preserves_the_creation_for_reconciliation_only: test",
            "read::a_denied_certificate_route_retires_ready_without_granting_a_download: test",
            "finalize::a_denied_certificate_route_preserves_issuance_after_submission: test",
            "authorization::a_delayed_authorization_shortens_the_finalization_window: test",
            "authorization::a_delayed_unknown_authorization_pauses_finalization: test",
            "authorization::a_delayed_malformed_authorization_pauses_finalization: test",
            "authorization::agreeing_authorization_reads_keep_the_newer_result_usable: test",
            "authorization::a_shorter_authorization_withdraws_a_signed_finalization_before_dispatch: test",
            "authorization::a_shorter_authorization_during_dispatch_prevents_the_finalization_debit: test",
            "authorization::withdrawal_after_the_debit_settles_without_handing_over_the_csr: test",
            "authorization::diagnostic_debit_follows_the_live_revision_on_parent_and_nonce_child: test",
            "authorization::a_nonce_grant_requires_the_current_order_and_inspection: test",
            "sibling::a_delayed_unknown_challenge_pauses_siblings_after_a_parent_refresh: test",
            "sibling::an_overlapping_unknown_sibling_retires_the_prior_approval: test",
            "sibling::overlapping_siblings_retain_elapsed_expiry_through_an_omission: test",
            "sibling::an_expired_sibling_learned_during_signing_prevents_the_trigger_debit: test",
            "sibling::a_new_earlier_sibling_expiry_restricts_the_existing_trigger_plan: test",
            "sibling::a_sibling_outliving_the_order_keeps_the_signed_trigger_eligible: test",
            "sibling::an_unknown_sibling_status_suspends_a_signed_trigger: test",
            "sibling::a_terminal_sibling_during_signing_prevents_the_trigger_debit: test",
            "sibling::a_late_member_expiry_withdraws_a_direct_read_before_handoff: test",
            "windows::a_delayed_settlement_caps_a_direct_read_and_its_nonce: test",
            "windows::a_delayed_settlement_caps_a_trigger_and_its_nonce: test",
            "windows::a_delayed_settlement_caps_a_submission_and_its_nonce: test",
            "windows::a_delayed_settlement_also_retires_unsubmitted_sibling_approvals: test",
            "windows::a_delayed_suspension_retires_a_recorded_member_read_and_its_nonce: test",
            "losing_the_order_header_reply_requires_fresh_permission_to_read_the_original_order: test",
            "dns::diagnostics::issuance_diagnostics_omit_the_approved_value_and_remote_problem: test",
            "dns::inspection::an_invalid_order_identifies_one_failed_name_across_repeated_inspections: test",
            "dns::inspection::a_caa_problem_and_an_expired_member_remain_distinct_after_order_expiry: test",
            "dns::inspection::inspection_requires_a_current_invalid_parent_and_the_original_account: test",
            "dns::inspection::a_conflicting_name_or_location_cannot_supply_a_failure_for_the_wrong_name: test",
            "dns::inspection::an_unavailable_member_costs_one_signed_read_and_proves_no_validation_result: test",
            "dns::inspection::an_interrupted_inspection_preserves_the_debit_without_reading_the_body: test",
            "dns::inspection::inspecting_a_shared_valid_member_cannot_authorize_finalization: test",
            "dns::inspection::a_fresh_active_read_can_resolve_an_ambiguous_inspection: test",
            "dns::inspection::a_fresh_active_read_cannot_erase_a_proven_failure: test",
            "dns::inspection::inspection_never_selects_a_pending_challenge_or_follows_its_target: test",
            "dns::an_unusable_or_out_of_scope_authorization_never_triggers_a_challenge: test",
            "dns::selection::an_unusable_choice_still_binds_the_member_before_diagnosis: test",
            "dns::selection::an_unusable_choice_preserves_the_shared_deadline_after_a_refresh_without_expiry: test",
            "dns::selection::an_unresolved_choice_cannot_extend_a_previously_known_deadline: test",
            "dns::selection::a_denied_challenge_route_cannot_lift_a_suspension_or_extend_its_deadline: test",
            "dns::selection::direct_challenge_reads_honor_a_retained_deadline_with_or_without_a_nonce: test",
            "dns::a_terminal_sibling_stops_dns_material_approval_and_submission_on_this_order: test",
            "dns::eligibility::a_denied_challenge_route_still_preserves_a_terminal_sibling: test",
            "dns::eligibility::a_denied_pending_route_tightens_the_window_for_an_independent_sibling: test",
            "dns::eligibility::an_expired_sibling_leaves_the_selected_challenge_readable: test",
            "dns::eligibility::unresolved_siblings_require_a_new_authorization_read_and_approval: test",
            "dns::eligibility::a_missing_optional_expiry_does_not_extend_a_sibling_window_at_dispatch: test",
            "dns::handoff::a_utc_step_after_debit_limits_member_work_and_its_nonce: test",
            "dns::handoff::a_utc_step_during_resolution_keeps_the_handoff_evidence: test",
            "dns::handoff::expiry_before_the_fallback_get_charges_only_the_completed_head: test",
            "dns::handoff::ready_omission_inherits_the_previous_order_window: test",
            "dns::eligibility::an_unknown_direct_state_suspends_siblings_until_the_parent_is_refreshed: test",
            "dns::an_invalid_direct_challenge_withdraws_an_earlier_sibling_approval: test",
            "dns::an_ineligible_authorization_prevents_submission_even_after_a_ready_read: test",
            "dns::eligibility::a_ready_order_honors_a_reused_authorization_expiry_with_an_unread_sibling: test",
            "finalize::the_original_signed_csr_can_yield_processing_or_immediate_issuance: test",
            "read::early_processing_or_valid_requires_reconciliation_before_certificate_access: test",
            "read::a_provisional_reference_does_not_hide_an_already_observed_immutable_target: test",
            "read::older_statuses_cannot_reopen_an_issued_failed_or_processing_order: test",
            "preflight::a_ready_read_cannot_erase_the_known_order_expiry_by_omission: test",
            "read::an_order_problem_survives_cancellation_during_settlement_without_authorizing_retry: test",
            "read::an_invalid_validity_interval_cannot_establish_a_conflicting_order: test",
            "creation::refresh::same_map_refresh_stops_profiled_creation_and_its_nonce_children: test",
            "creation::refresh::same_map_refresh_preserves_unprofiled_creation_and_its_nonce_children: test",
            "creation::refresh::same_map_refresh_stops_local_pebble_download_and_its_nonce_children: test",
            "creation::refresh::same_map_refresh_preserves_ordinary_download_and_its_nonce_children: test",
            "download::bodyless::a_primary_204_keeps_the_path_and_returns_the_byte_grant: test",
            "download::bodyless::a_primary_304_keeps_the_path_without_charging_the_hypothetical_length: test",
            "download::bodyless::a_nonce_get_304_keeps_two_http_debits_without_a_path_or_body_charge: test",
            "download::bodyless::returning_the_byte_grant_never_refunds_an_http_debit: test",
            "download::bodyless::a_refused_204_or_an_unread_202_forfeits_the_primary_grant: test",
            "download::bodyless::a_lost_primary_304_acknowledgment_cannot_release_the_grant: test",
            "download::nonce::stopping_at_the_acknowledged_get_preserves_the_grant_but_discards_the_nonce: test",
            "download::nonce::an_unusable_nonce_does_not_spend_a_bodyless_get_grant: test",
            "download::nonce::a_lost_acknowledgment_or_refused_204_cannot_release_the_get_grant: test",
            "download::nonce::an_exhausted_collection_cannot_allocate_the_nonce_fallback: test",
            "download::the_nonce_can_spend_the_last_collection_attempt_without_a_path_request: test",
            "ledger::budget::a_cooperative_stop_fences_the_parent_while_the_inquiry_is_pending: test",
            "ledger::budget::a_dropped_inquiry_leaves_the_admission_for_caller_recovery: test",
            "ledger::budget::an_available_reply_cannot_replace_the_atomic_dispatch_check: test",
            "listing::the_last_search_credit_stops_both_parent_kinds_before_signing: test",
            "listing::shared_budget_decisions_are_distinct_and_fence_the_admitted_parent: test",
            "listing::settled::a_settled_page_error_releases_only_the_page_marker: test",
            "listing::settled::a_settled_inspection_error_releases_only_the_candidate_marker: test",
            "listing::settled::an_incomplete_success_remains_busy_and_uncertain_holds_block_the_scope: test",
            "listing::settled::settling_a_page_or_inspection_preserves_the_other_unresolved_marker: test",
            "collection::history::a_fresh_order_read_preserves_the_original_download_and_nonce_charges: test",
            "collection::history::a_changed_nonce_endpoint_keeps_both_cold_operations_on_the_same_certificate: test",
            "collection::the_ledger_namespace_must_match_the_creation_even_with_matching_dispatches: test",
            "finalize::operator_confirmation_does_not_replace_a_fresh_ready_read_or_change_the_csr: test",
            "finalize::an_incomplete_operator_challenge_still_blocks_submission_after_a_ready_read: test",
            "dns::apex_and_wildcard_share_a_txt_set_through_distinct_signed_challenges_and_issuance: test",
            "download::an_unread_or_interrupted_primary_forfeits_the_entire_grant: test",
            "finalize::an_unknown_submission_survives_a_fresh_ready_observation: test",
            "listing::restored_cursor_and_past_candidate_share_one_search_budget_and_grant_no_order: test",
            "records::identical_order_representations_do_not_make_live_parent_revisions_interchangeable: test",
            "collection::the_two_dispatch_sets_must_agree_in_both_directions_and_fit_every_grant: test",
            "collection::media_receipt_body_and_decision_are_independent_inputs: test",
            "read::an_interrupted_order_read_with_an_unexpected_location_suspends_the_prior_ready_revision: test",
            "finalize::a_conflicting_finalize_header_suspends_the_order_and_preserves_the_submission_fence: test",
            "dns::an_unusable_challenge_head_withdraws_approval_even_if_the_body_never_arrives: test",
            "dns::an_acknowledgment_with_a_different_parent_keeps_its_trigger_debit: test",
            "a_fresh_unfunded_replacement_has_the_same_diagnostic_for_reads_and_submissions: test",
            "one_rejection_transfers_the_exact_submission_to_one_fresh_successor: test",
            "races::the_retry_remains_exclusive_through_settlement_pinning_and_transfer: test",
            "races::retry_admission_and_dispatch_recheck_the_latest_ready_revision: test",
            "closure::cancellation_closes_only_the_unconsumed_reservation: test",
            "closure::an_uncertain_close_blocks_competitors_until_reconciled: test",
            "closure::losing_the_transfer_reply_preserves_the_journaled_successor: test",
            "closure::rejection_of_the_predecessor_cannot_clear_an_uncertain_successor: test",
            "renewal::an_unsigned_check_preserves_the_path_and_does_not_supply_a_nonce_or_hold: test",
            "renewal::a_separate_unsigned_client_needs_no_registry_or_signer_and_retires_stale_endpoints: test",
            "renewal::unusable_polling_advice_preserves_the_valid_urgent_window: test",
            "renewal::a_redirect_error_or_invalid_window_never_polls_or_changes_the_directory: test",
            "renewal::missing_endpoint_or_aki_stops_before_admission: test",
            "renewal::a_prior_provider_generation_cannot_renew_through_an_identical_directory_url: test",
            "renewal::the_authenticated_expiration_must_equal_the_leaf_not_after: test",
            "renewal::a_withdrawn_or_expired_certificate_prevents_the_get_at_dispatch: test",
            "renewal::a_delayed_dispatch_receipt_keeps_the_debit_without_handing_over_the_get: test",
            "renewal::replace::replacement_uses_the_same_predecessor_through_finalization_and_resume: test",
            "renewal::replace::a_missing_or_inconsistent_echo_requires_an_independent_bound_read: test",
            "renewal::replace::a_missing_finalize_echo_keeps_the_submission_uncertain: test",
            "renewal::replace::wildcard_coverage_or_another_account_cannot_authorize_replacement: test",
            "renewal::replace::a_withdrawal_or_expiry_before_the_replacement_debit_prevents_the_post: test",
            "renewal::replace::both_nonce_and_replacement_receipts_expire_before_handoff: test",
            "renewal::replace::only_definitive_replacement_rejections_allow_a_separately_budgeted_creation: test",
            "renewal::replace::uncertainty_cannot_remove_the_hint_or_reuse_it_for_an_overlapping_set: test",
            "only_defined_revocation_codes_can_be_selected: test",
            "active_issuer_signs_the_exact_der_and_only_the_explicit_reason: test",
            "retirement_requires_a_distinct_refresh_and_binds_the_exact_issuance: test",
            "eligibility::malformed_der_and_a_different_certificate_for_the_same_names_stop_locally: test",
            "eligibility::raw_der_and_worst_case_jws_limits_are_independent: test",
            "eligibility::identity_generation_fingerprint_and_exact_url_must_match_the_record: test",
            "eligibility::a_different_signer_cannot_use_an_approved_issuance: test",
            "eligibility::missing_approval_or_a_different_issuance_fails_before_nonce_acquisition: test",
            "eligibility::disabled_support_missing_endpoint_and_a_republished_map_use_no_key: test",
            "eligibility::retirement_between_the_last_role_read_and_debit_stops_a_child_or_signed_parent: test",
            "eligibility::purge_before_fallback_stops_the_retired_read_without_a_signature: test",
            "eligibility::a_purged_role_cannot_use_a_freshly_refreshed_retired_view: test",
            "eligibility::the_retired_grant_and_volatile_history_bind_both_digest_and_issuance_identity: test",
            "outcomes::only_an_acknowledged_and_settled_top_level_refusal_is_terminal: test",
            "outcomes::a_disallowed_reason_returns_the_original_problem_without_fallback: test",
            "outcomes::wrong_status_media_nested_and_ambiguous_problems_never_complete_revocation: test",
            "outcomes::an_already_revoked_problem_on_nonce_get_never_settles_the_waiting_mutation: test",
            "outcomes::bad_nonce_retries_need_new_signed_admission_and_the_rejections_own_nonce: test",
            "outcomes::revocation_requires_fresh_approval_after_a_durable_bad_nonce: test",
            "outcomes::an_operator_challenge_stops_a_second_revocation_before_key_access: test",
            "status::active_account_deactivation_also_blocks_narrowing_and_any_later_retired_refresh: test",
            "status::adverse_retired_observation_invalidates_prior_views_even_if_settlement_is_lost: test",
            "status::a_conflicting_retired_location_quarantines_the_claim_before_the_body: test",
            "status::missing_or_ambiguous_status_and_invalid_contacts_never_yield_retired_authority: test",
            "cuts::approval_withdrawal_after_nonce_or_inside_dispatch_prevents_the_post: test",
            "cuts::cancellation_after_debit_keeps_the_charge_and_needs_no_handoff_settlement: test",
            "cuts::canceling_at_a_successful_head_leaves_the_write_unresolved_across_operation_ids: test",
            "cuts::a_dropped_head_commit_keeps_its_debit_and_blocks_another_intent: test",
            "cuts::lost_reply_and_truncated_problem_leave_a_possible_write_without_replay: test",
            "cuts::lost_rejection_or_settlement_acknowledgment_never_yields_a_terminal_result: test",
            "cuts::a_lost_successful_settlement_acknowledgment_preserves_the_known_effect: test",
            "cuts::cancel_or_fail_a_pending_approval_after_head_before_signing: test",
            "creation::refresh::same_map_refresh_stops_replacement_creation_and_both_nonce_methods: test",
            "a_truncated_submission_fences_only_its_order_and_keeps_its_pin: test",
            "authorization::a_shared_terminal_failure_survives_reversed_settlement_and_a_fresh_read: test",
            "authorization::a_delayed_inspection_restricts_a_shared_member_without_restoring_its_parent: test",
            "authorization::a_delayed_ambiguous_inspection_requires_an_independent_refresh: test",
            "authorization::a_superseded_inspection_cannot_replace_a_newer_refresh_at_admission: test",
            "membership::an_incompatible_shared_name_withdraws_existing_and_new_dns_permissions: test",
            "membership::a_matching_shared_name_preserves_an_independent_dns_approval: test",
            "membership::the_shared_member_must_still_match_at_the_trigger_debit: test",
            "membership::the_shared_member_must_still_match_at_trigger_admission: test",
            "membership::the_nonce_observes_an_earlier_inspection_settled_after_a_refresh: test",
            "authorization::a_shorter_shared_window_limits_both_nonce_and_submission: test",
            "authorization::a_terminal_private_member_leaves_the_other_submission_live: test",
            "authorization::agreeing_reads_keep_the_shared_member_usable: test",
            "authorization::an_elapsed_shared_deadline_blocks_both_orders_until_refresh: test",
            "authorization::an_unknown_shared_status_requires_an_independent_refresh: test",
            "independent_submission_keeps_its_pin_and_nonce_after_the_other_order_issues: test",
            "alternates::a_foreign_account_or_retired_role_cannot_use_an_old_edge: test",
            "alternates::alternate_failures_preserve_the_original_and_never_schedule_work: test",
            "alternates::alternate_requires_the_original_grant_format_and_live_order: test",
            "alternates::different_leaf_keeps_its_slot_and_charge_and_cannot_replace_the_primary: test",
            "alternates::ledger::a_volatile_bad_nonce_keeps_the_charge_and_stops_before_retry: test",
            "alternates::ledger::alternate_nonce_children_share_the_primary_grant_and_can_exhaust_it: test",
            "alternates::ledger::an_admitted_branch_cannot_close_a_new_cross_branch_cycle: test",
            "alternates::ledger::an_outstanding_visit_excludes_replays_and_defers_unfunded_siblings: test",
            "alternates::ledger::dropping_a_delivery_leaves_the_dispatch_fenced_in_the_journal: test",
            "alternates::ledger::interrupted_alternates_grant_no_edges_and_forfeit_unread_bytes: test",
            "alternates::ledger::the_full_graph_retains_512_edges_but_never_fetches_a_seventeenth_target: test",
            "alternates::ledger::the_original_expiry_is_checked_at_entry_and_when_spending_the_permit: test",
            "alternates::ledger::unread_attempts_exhaust_exactly_eight_mib_without_a_ninth_read: test",
            "alternates::relative_links_inherit_the_actual_alternate_authority_and_scheme_spelling: test",
            "alternates::retry::only_durable_acknowledgment_and_fresh_credit_allow_the_same_alternate_to_retry: test",
            "alternates::recovery::a_late_diamond_restores_one_representation_per_destination_and_all_incoming_edges: test",
            "alternates::recovery::continuation::a_new_client_rebinds_only_unfinished_destinations_and_never_renews_any_grant: test",
            "alternates::recovery::continuation::a_new_nonce_endpoint_during_reconstruction_withdraws_the_local_selection: test",
            "alternates::recovery::continuation::a_resumed_download_preserves_the_outstanding_sibling_reservation: test",
            "alternates::recovery::continuation::an_imported_order_or_stale_current_nonce_cannot_replace_the_live_verification: test",
            "alternates::recovery::continuation::recovered_credit_and_fresh_observations_gate_rebinding_before_admission: test",
            "alternates::recovery::joins::a_consistent_cross_branch_cycle_or_premature_source_cannot_join_the_graph: test",
            "alternates::recovery::joins::each_fetch_requires_one_exact_artifact_blob_and_independent_media_receipt: test",
            "alternates::recovery::joins::even_consistent_digest_size_charge_and_receipt_rewrites_cannot_change_the_leaf: test",
            "alternates::recovery::joins::every_selected_path_including_a_failed_visit_is_joined_to_its_original_grant: test",
            "alternates::recovery::joins::independent_acceptance_changes_require_new_artifact_and_reverse_revisions: test",
            "alternates::recovery::joins::matching_record_ids_cannot_hide_a_different_certificate_observation: test",
            "alternates::recovery::joins::missing_reversed_or_duplicate_attempt_debit_and_fetch_joins_are_rejected: test",
            "alternates::recovery::joins::the_active_route_and_link_limits_cover_every_source_including_inert_links: test",
            "alternates::recovery::joins::the_whole_receipt_and_original_order_determine_the_exact_accepted_edges: test",
            "alternates::recovery::ledger::a_rejected_alternate_sequence_cannot_exceed_six_signed_dispatches_per_operation: test",
            "alternates::recovery::ledger::collection_attempt_byte_and_path_limits_are_independent_across_all_original_charges: test",
            "alternates::recovery::ledger::interrupted_failed_and_repeated_reads_keep_all_debits_and_one_path_slot: test",
            "alternates::recovery::ledger::loss_before_an_alternate_commit_preserves_the_charge_and_supplies_no_new_source: test",
            "alternates::recovery::ledger::nonce_only_alternate_work_still_requires_the_approved_source_and_never_charges_a_slot: test",
            "alternates::recovery::ledger::primary_only_bytes_survive_the_full_history_api_on_both_sides_of_commit: test",
            "alternates::recovery::limits::one_mib_includes_whitespace_for_both_path_and_collection_documents: test",
            "alternates::recovery::limits::the_complete_512_edge_collection_fits_exact_json_limits_and_rejects_edge_513: test",
            "alternates::recovery::syntax::collection_bytes_pin_ordered_complete_references_and_reject_pending_work: test",
            "alternates::recovery::syntax::inert_or_unbound_edges_cannot_be_projected_as_ordinary_references: test",
            "alternates::recovery::syntax::path_documents_preserve_exact_spellings_all_relations_and_the_advertising_attempt: test",
            "alternates::shared_destinations_preserve_both_incoming_edges_and_one_fetch: test",
            "alternates::unusable_link_lists_never_leave_partial_authority: test",
            "acknowledged_revocation_or_an_uncertain_write_never_submits_twice: test",
            "cancelled_before_handoff_keeps_the_http_debit_and_returns_only_unused_bytes: test",
            "explicit_roots_and_connector_policies_are_scoped_at_one_directory: test",
            "alternates::an_explicit_second_path_survives_restart_without_a_second_issuance: test",
            "alternates::an_unacknowledged_alternate_can_only_return_as_a_committed_artifact: test",
            "alternates::cancellation_and_a_different_leaf_preserve_the_first_artifact_and_all_debits: test",
            "alternates::caller_acceptance_and_the_artifact_revision_commit_together: test",
            "holds::a_missing_body_decision_needs_a_floor_and_missing_advice_blocks_the_job: test",
            "holds::a_revocation_without_a_response_stays_uncertain_after_a_new_lease: test",
            "holds::a_saved_hold_survives_worker_loss_and_expires_at_its_original_deadline: test",
            "independent_decisions_check_original_leaf_and_trust_configuration_before_io: test",
            "local_restoration_and_discovery_keep_separate_intents_across_worker_loss: test",
            "lost_dispatch_reply_requires_a_positive_recovery_floor_and_forfeits_the_grant: test",
            "only_a_committed_primary_satisfies_a_new_worker: test",
            "providers_at_one_url_keep_confirmations_keys_and_nonces_separate: test",
            "restart_worker: test",
            "bounds::two_workers_share_the_last_mib_across_process_loss: test",
            "restrictions::a_conflicting_account_header_stops_both_revocation_roles_after_restart: test",
            "restrictions::an_unknown_account_status_requires_a_fresh_confirmation: test",
            "restrictions::invalid_order_settlement_blocks_a_contradictory_later_download: test",
            "restrictions::matching_settled_order_history_allows_a_separate_read_after_interruption: test",
            "restrictions::settled_order_fields_remain_binding_before_certificate_publication: test",
            "restrictions::terminal_account_status_survives_loss_of_the_settlement_reply: test",
            "replacement_worker: test",
            "an_unanswered_ordinary_order_after_refusal_defers_reads_and_blocks_both_creations: test",
            "an_expired_recovery_floor_does_not_clear_a_later_account_hold: test",
            "only_a_saved_refusal_and_a_fresh_grant_allow_an_ordinary_order: test",
            "lost_acceptance_or_incomplete_refusal_blocks_orders_even_after_the_hold: test",
            "a_saved_location_allows_only_a_bound_read_with_the_original_echo: test",
            "a_saved_ordinary_location_reconciles_only_the_second_creation: test",
            "ordinary_settlement_binds_the_first_known_order_fields: test",
            "replacement_settlement_preserves_only_checked_order_fields: test",
            "replacement_results_distinguish_checked_orders_from_unresolved_creations: test",
            "an_interrupted_read_retains_its_comparison_and_quarantine: test",
            "revocation::a_new_approval_can_follow_only_a_proven_unsent_revocation: test",
            "revocation::only_a_settled_terminal_refusal_closes_the_recovered_job: test",
            "rotating_back_to_the_original_roots_cannot_revive_a_signed_permit: test",
            "rotation_cancels_a_recorded_update_before_handoff_and_keeps_its_debit: test",
            "service::vault::tests::a_reordered_or_modified_record_cannot_supply_history: test",
            "service::vault::tests::only_the_current_writer_can_advance_the_exact_file_boundary: test",
            "spending_the_last_download_attempt_or_reaching_expiry_stops_before_discovery: test",
        ),
    )
    print("Checking public workflows against both extracted packages", flush=True)
    cargo(*args, cwd=consumer)


def verify_uri_corpus(toolchain, output):
    """Pin the independent path inputs and expected results without storing the generated rows."""
    source = WORKSPACE / "certwright/tests/support/uri_reference.rs"
    program = output / ("uri-reference.exe" if os.name == "nt" else "uri-reference")
    subprocess.run(
        [
            "rustc",
            toolchain,
            "--edition=2024",
            "-Dwarnings",
            "-O",
            source,
            "-o",
            program,
        ],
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
    parser.add_argument(
        "--allow-dirty", action="store_true", help="Local package preview only"
    )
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
        subprocess.run(
            [sys.executable, "-I", "-B", WORKSPACE / "scripts/pebble/test_cleanup.py"],
            check=True,
        )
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
            len(packages) == len(local)
            and {p["name"] for p in packages} == local.keys(),
            "Review the package verification matrix for this workspace",
        )
        workspace = read_toml(WORKSPACE / "Cargo.toml")
        repository = workspace["workspace"]["package"].get("repository")
        require(
            repository and all(p["repository"] == repository for p in packages),
            "Both packages must use the workspace repository URL",
        )
        for package in packages:
            verify_publication(package)
            require(
                package["features"].get("default") == [],
                "Both packages must have empty default features",
            )
        require(
            read_toml(WORKSPACE / "fuzz/Cargo.toml")["package"].get("publish") is False,
            "The isolated test workspace must disable publication",
        )
        mock_edge = verify_declarations(packages, WORKSPACE)
        for package in packages:
            normal_dependencies(package)
        locked = verify_lock(WORKSPACE, local)
        verify_policy(read_toml(WORKSPACE / "deny.toml"), packages, mock_edge, locked)
        cargo("fetch", "--locked")
        resolved = metadata(cargo, WORKSPACE, "--all-features")
        verify_resolution(resolved, local, (CLIENT, MOCK, "dev") if mock_edge else None)
        for package in packages:
            verify_build(cargo, WORKSPACE, package)

        # Exercise structural budgets and all resource records under unified JSON features.
        print("Checking unified JSON features", flush=True)
        unified = "serde_json/arbitrary_precision,serde_json/raw_value,serde_json/float_roundtrip"
        command = ("test", "--frozen", "-p", CLIENT, "--no-default-features")
        cargo(
            *command,
            "--features",
            unified,
            "--lib",
            "--test",
            "resume",
            "--test",
            "issuance_records",
            "--test",
            "ari_identifier",
            "--test",
            "contacts",
            "--test",
            "approval",
        )
        cargo(*command, "--features", f"https,mtc,{unified}", *PAIRED_FLAGS)

        dirty_flag = ["--allow-dirty"] if options.allow_dirty else []
        cargo("package", "--workspace", "--frozen", *dirty_flag)
        roots = {}
        for package in packages:
            filename = f"{package['name']}-{package['version']}.crate"
            archive = (
                Path(workspace_metadata["target_directory"]) / "package" / filename
            )
            roots[package["name"]] = verify_archive(
                archive, package, output / package["name"], cargo, locked
            )
        client = next(p for p in packages if p["name"] == CLIENT)
        verify_pair(output, roots, client, cargo, locked)


if __name__ == "__main__":
    main()
