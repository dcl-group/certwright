"""Exercise an offline provider-only application and its test-only packaged mock."""

import argparse
import base64
import hashlib
import json
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

# Isolated Python omits the script directory. Import the repository's package checks.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import verify

NAME = "certwright-provider-consumer"
SOURCE = verify.WORKSPACE / "scripts/provider_consumer.rs"


def order_inputs(inputs):
    """Generate bounded synthetic replies for one explicit operation at a time."""

    def compact(value):
        return json.dumps(value, separators=(",", ":")).encode("ascii")

    # RFC 8555 §§7.1.3, 7.4 and ACME Profiles draft 03 §4. Match the public CSR.
    apex = {"type": "dns", "value": "example.org"}
    identifiers = [apex, {"type": "dns", "value": "*.example.org"}]
    request = {"identifiers": identifiers, "profile": "test"}
    (inputs / "create").write_bytes(
        base64.urlsafe_b64encode(compact(request)).rstrip(b"=")
    )
    origin = "https://127.0.0.1"
    expires = "2030-01-01T00:00:00Z"
    order = {
        **request,
        "expires": expires,
        "authorizations": [f"{origin}/auth/%41", f"{origin}/auth/wild"],
        "finalize": f"{origin}/finalize/%31",
    }
    for status in ("pending", "ready", "processing", "valid"):
        reply = {**order, "status": status}
        if status == "valid":
            reply["certificate"] = f"{origin}/certificate/%31"
            # Design §10.1. The ledger hashes the exact approved URL independently.
            (inputs / "target-digest").write_bytes(
                hashlib.sha256(reply["certificate"].encode("ascii")).digest()
            )
        (inputs / f"order-{status}").write_bytes(compact(reply))

    # RFC 8555 §§7.1.4–7.1.6 and 8.4. The wildcard's literal token has 25 symbols.
    challenge = {
        "type": "dns-01",
        "url": f"{origin}/challenge/wild",
        "token": "abcdefghijklmnopqrstuvwx9",
    }
    authorization = {"identifier": apex, "wildcard": True, "expires": expires}
    pending = {**challenge, "status": "pending"}
    processing = {**challenge, "status": "processing"}
    valid = {**challenge, "status": "valid", "validated": "1970-01-01T00:00:00Z"}
    (inputs / "processing").write_bytes(compact(processing))
    (inputs / "validated").write_bytes(compact(valid))
    for status, answer in (("pending", pending), ("valid", valid)):
        reply = {**authorization, "status": status, "challenges": [answer]}
        (inputs / f"wild-{status}").write_bytes(compact(reply))
    prior = {
        **valid,
        "url": f"{origin}/challenge/apex",
        "token": "abcdefghijklmnopqrstuv",
    }
    reused = {
        "identifier": apex,
        "expires": expires,
        "status": "valid",
        "challenges": [prior],
    }
    (inputs / "reused").write_bytes(compact(reused))


def issuance_inputs(inputs):
    """Keep the original synthetic PKCS #10 and matching leaf and issuer in the host."""
    inputs.mkdir()
    verify.consumer_inputs(inputs)
    order_inputs(inputs)
    flow = json.loads((verify.WORKSPACE.parent / "docs/vectors/flow.json").read_bytes())
    # RFC 8555 §§7.4 and 7.4.2. Use the already signed vector's exact payload segment.
    (inputs / "finalize").write_text(
        flow["requests"]["finalize"]["payload"], encoding="ascii"
    )
    leaf = flow["leafDer"]
    der = base64.urlsafe_b64decode(leaf + "=" * (-len(leaf) % 4))
    (inputs / "issued").write_bytes(der)

    # RFC 7468 §§3 and 5, RFC 8555 §9.1 and erratum 5983. Adjacent, leaf first.
    def pem(certificate):
        body = base64.b64encode(certificate)
        lines = b"\n".join(body[i : i + 64] for i in range(0, len(body), 64))
        return (
            b"-----BEGIN CERTIFICATE-----\n" + lines + b"\n-----END CERTIFICATE-----\n"
        )

    chain = pem(der) + pem((inputs / "issuer").read_bytes())
    (inputs / "chain.pem").write_bytes(chain)
    (inputs / "chain-digest").write_bytes(hashlib.sha256(chain).digest())


def extract(root, package):
    name = f"{package['name']}-{package['version']}"
    source = Path(package["manifest_path"]).parent
    folders = ["src", "examples"] if package["name"] == verify.CLIENT else ["src"]
    expected = verify.REQUIRED | {
        path.relative_to(source).as_posix()
        for folder in folders
        for path in (source / folder).rglob("*.rs")
    }
    files = set()
    with tarfile.open(root / "target/package" / f"{name}.crate") as archive:
        for member in archive:
            path = Path(member.name)
            if not member.isfile() or path.parts[:1] != (name,) or ".." in path.parts:
                raise SystemExit("Unexpected crate archive entry")
            relative = path.relative_to(name).as_posix()
            if relative in files:
                raise SystemExit("Duplicate crate archive entry")
            files.add(relative)
        if files - {".cargo_vcs_info.json"} != expected:
            raise SystemExit("Unexpected packaged source inventory")
        archive.extractall(root, filter="data")
    extracted = root / name
    for path in expected - {"Cargo.toml", "Cargo.lock"}:
        original = "Cargo.toml" if path == "Cargo.toml.orig" else path
        if (extracted / path).read_bytes() != (source / original).read_bytes():
            raise SystemExit("Packaged source differs from the workspace")
    return extracted


def prepare(root, packages):
    client = extract(root, packages[verify.CLIENT])
    mock = extract(root, packages[verify.MOCK])
    client_lock = verify.verify_lock(client, {verify.CLIENT})
    mock_lock = verify.verify_lock(mock, {verify.MOCK})
    locked = client_lock | mock_lock
    if not locked <= verify.verify_lock(verify.WORKSPACE, packages):
        raise SystemExit("Packaged dependencies differ from the workspace lock")
    providers = {p for p in locked if p[0] == "aws-lc-rs"}
    aws = verify.read_toml(client / "Cargo.toml")["dependencies"]["aws-lc-rs"]
    if len(providers) != 1 or not providers <= client_lock & mock_lock:
        raise SystemExit("Expected the same AWS-LC release in both archives")
    if aws.get("default-features") is not False:
        raise SystemExit("Expected AWS-LC default features to be disabled")
    ((_, version, _),) = providers

    consumer = root / NAME
    modules = consumer / "src/provider_consumer"
    modules.mkdir(parents=True)
    shutil.copyfile(SOURCE, consumer / "src/main.rs")
    for module in ("account.rs", "checkpoints.rs", "issuance.rs", "replies.rs"):
        shutil.copyfile(SOURCE.with_suffix("") / module, modules / module)
    issuance_inputs(modules / "inputs")
    header = verify.consumer_header(NAME, packages[verify.CLIENT])
    (consumer / "Cargo.toml").write_text(
        f"{header}[dependencies]\n"
        f'certwright = {{ path = "../{client.name}", default-features = false, '
        'features = ["aws-lc-rs"] }\n'
        f'aws-lc-rs = {{ version = "={version}", default-features = false, '
        f"features = {json.dumps(aws['features'])} }}\n"
        "[dev-dependencies]\n"
        f'certwright-mock = {{ path = "../{mock.name}", default-features = false }}\n',
        encoding="utf-8",
    )
    # Seed both dependency sets. Only the disposable project needs a new lock entry.
    shutil.copyfile(verify.WORKSPACE / "Cargo.lock", consumer / "Cargo.lock")
    local = {verify.CLIENT: client, verify.MOCK: mock, NAME: consumer}
    return local, locked


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("toolchain", choices=("1.99.0", "1.101.0", "stable"))
    parser.add_argument("--lint", action="store_true")
    args = parser.parse_args()
    toolchain = f"+{args.toolchain}"
    with tempfile.TemporaryDirectory(prefix="certwright-provider-") as work:
        root = Path(work).resolve()
        env = verify.isolated_build_env(root)
        env.update(
            CARGO_NET_OFFLINE="true", CARGO_BUILD_JOBS="1", RUSTUP_AUTO_INSTALL="0"
        )

        def cargo(*flags, cwd=verify.WORKSPACE, capture=False):
            return subprocess.run(
                ["cargo", toolchain, *flags],
                cwd=cwd,
                env=env,
                check=True,
                stdout=subprocess.PIPE if capture else None,
            ).stdout

        workspace = verify.metadata(cargo, verify.WORKSPACE, "--no-deps")
        cargo("package", "--quiet", "--workspace", "--frozen", "--no-verify")
        local, locked = prepare(root, {p["name"]: p for p in workspace["packages"]})
        consumer = local[NAME]
        graph = verify.metadata(cargo, consumer, lock="--offline")
        verify.verify_resolution(
            graph, local, (NAME, verify.CLIENT, None), (NAME, verify.MOCK, "dev")
        )
        if not verify.verify_lock(consumer, local) <= locked:
            raise SystemExit("Unexpected provider consumer dependency or source")
        client = next(p for p in graph["packages"] if p["name"] == verify.CLIENT)
        node = next(n for n in graph["resolve"]["nodes"] if n["id"] == client["id"])
        # Check the whole application before enabling the mock's test-only TLS dependencies.
        active = verify.verify_tree(
            cargo, consumer, "--edges=normal,build", client_features={"aws-lc-rs"}
        )
        if node["features"] != ["aws-lc-rs"] or NAME not in active:
            raise SystemExit("Expected only the standalone client provider feature")
        tests = verify.verify_tree(cargo, consumer, "--edges=normal,build,dev")
        if verify.MOCK not in tests:
            raise SystemExit("Expected the extracted mock in the test graph")
        if args.lint:
            subprocess.run(
                ["rustfmt", toolchain, "--edition=2024", "--check", SOURCE],
                env=env,
                check=True,
            )
            cargo(
                "clippy",
                "--frozen",
                "--all-targets",
                "--",
                "-D",
                "warnings",
                "-D",
                "clippy::pedantic",
                cwd=consumer,
            )
        cargo("run", "--frozen", cwd=consumer)
        test = ("test", "--frozen", "--bin", NAME)
        inventory = cargo(*test, "--", "--list", cwd=consumer, capture=True)
        if (
            b"signed_mock_step_accepts_provider_handles: test"
            not in inventory.splitlines()
        ):
            raise SystemExit("Missing packaged mock consumer test")
        cargo(*test, cwd=consumer)


if __name__ == "__main__":
    main()
