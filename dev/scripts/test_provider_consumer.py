"""Exercise the offline AWS-LC account client against fresh client and mock archives."""

import argparse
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
ACCOUNT = SOURCE.with_suffix("") / "account.rs"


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
    (consumer / "src/provider_consumer").mkdir(parents=True)
    shutil.copyfile(SOURCE, consumer / "src/main.rs")
    shutil.copyfile(ACCOUNT, consumer / "src/provider_consumer/account.rs")
    header = verify.consumer_header(NAME, packages[verify.CLIENT])
    (consumer / "Cargo.toml").write_text(
        f"{header}[dependencies]\n"
        f'certwright = {{ path = "../{client.name}", default-features = false, '
        'features = ["aws-lc-rs"] }\n'
        f'certwright-mock = {{ path = "../{mock.name}", default-features = false }}\n'
        f'aws-lc-rs = {{ version = "={version}", default-features = false, '
        f"features = {json.dumps(aws['features'])} }}\n",
        encoding="utf-8",
    )
    # Seed both dependency sets. Only the disposable project needs a new lock entry.
    shutil.copyfile(verify.WORKSPACE / "Cargo.lock", consumer / "Cargo.lock")
    local = {verify.CLIENT: client, verify.MOCK: mock, NAME: consumer}
    return local, locked


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("toolchain", choices=("1.99.0", "1.100.1", "stable"))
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
            graph, local, (NAME, verify.CLIENT, None), (NAME, verify.MOCK, None)
        )
        if not verify.verify_lock(consumer, local) <= locked:
            raise SystemExit("Unexpected provider consumer dependency or source")
        client = next(p for p in graph["packages"] if p["name"] == verify.CLIENT)
        node = next(n for n in graph["resolve"]["nodes"] if n["id"] == client["id"])
        # The mock needs TLS. Check the client's own active edges before compiling.
        active = verify.verify_tree(
            cargo, consumer, "-p", verify.CLIENT, "--edges=normal,build"
        )
        if (
            node["features"] != ["aws-lc-rs"]
            or not verify.PROVIDER <= active
            or active & (verify.TRANSPORT | {verify.MOCK})
        ):
            raise SystemExit("Expected only the standalone client provider feature")
        if args.lint:
            subprocess.run(
                ["rustfmt", toolchain, "--edition=2024", "--check", SOURCE],
                env=env,
                check=True,
            )
            cargo(
                "clippy",
                "--frozen",
                "--",
                "-D",
                "warnings",
                "-D",
                "clippy::pedantic",
                cwd=consumer,
            )
        cargo("run", "--frozen", cwd=consumer)


if __name__ == "__main__":
    main()
