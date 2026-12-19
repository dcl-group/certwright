"""Materialize only a pinned Git archive and the public packages in its frozen lockfile."""

import hashlib
import io
import json
import re
import subprocess
import tarfile
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REGISTRY = "index.crates.io-1949cf8c6b5b557f"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def source(revision, stage, env):
    """Match every archived file to its Git blob and use this revision's runner."""

    def git(*args):
        return subprocess.check_output(
            ["git", "-c", "core.attributesFile=/dev/null", *args],
            cwd=ROOT,
            env=env,
            timeout=90,
        )

    require(
        re.fullmatch(r"HEAD|[a-f0-9]{7,64}", revision), "Expected a local commit ID"
    )
    commit = git("rev-parse", "--verify", revision + "^{commit}").decode().strip()
    require(
        re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}", commit), "Unexpected Git object ID"
    )
    blobs = {}
    for entry in git("ls-tree", "-r", "-z", commit).split(b"\0"):
        if not entry:
            continue
        meta, name = entry.decode().split("\t", 1)
        mode, kind, oid = meta.split()
        require(
            kind == "blob" and mode in ("100644", "100755"), "Unsupported source entry"
        )
        require(
            not name.startswith("/")
            and ".." not in name.split("/")
            and not set("\n\r\\").intersection(name),
            "Unsupported archive path",
        )
        blobs[name] = oid
    count = len(blobs)
    require("dev/Cargo.lock" in blobs, "This revision has no workspace lockfile")
    for filename in ("host.sh", "inputs.py", "run.py", "proof.py"):
        require(
            "dev/scripts/pebble/" + filename in blobs,
            "Runner missing at requested revision",
        )
    archive = stage / "source.tar"
    git("archive", "--format=tar", "--output", str(archive), commit)
    inventory = stage / "inputs.sha256"
    lock = None
    with tarfile.open(archive, "r:") as inputs, inventory.open("w") as checks:
        for member in inputs:
            if member.isdir():
                continue
            require(
                member.isfile() and member.name in blobs, "Unexpected archive member"
            )
            data = inputs.extractfile(member).read()
            oid = blobs.pop(member.name)
            algorithm = "sha1" if len(oid) == 40 else "sha256"
            actual = hashlib.new(
                algorithm, f"blob {len(data)}\0".encode() + data
            ).hexdigest()
            require(actual == oid, "Archive differs from Git")
            checks.write(f"{hashlib.sha256(data).hexdigest()}  {member.name}\n")
            if member.name == "dev/Cargo.lock":
                lock = tomllib.loads(data.decode())
            if member.name.startswith("dev/scripts/pebble/") and member.name.endswith(
                (".py", ".sh")
            ):
                require(
                    (ROOT / member.name).read_bytes() == data,
                    "Use the requested revision's driver",
                )
            if member.name == "dev/scripts/pebble/host.sh":
                (stage / "host.sh").write_bytes(data)
    require(not blobs and lock is not None, "Incomplete archive")
    print(
        f"Commit {commit}, {count} checked files, manifest SHA-256 {digest(inventory)}",
        flush=True,
    )
    return lock


def entry(roots, package):
    """Use a local crate archive and the matching public sparse index entry."""
    require(
        package["source"] == "registry+https://github.com/rust-lang/crates.io-index",
        "Only the public crates.io registry is supported",
    )
    name, version = package["name"], package["version"]
    require(
        re.fullmatch(r"[a-zA-Z0-9_-]+", name)
        and re.fullmatch(r"[a-zA-Z0-9.+-]+", version),
        "Invalid package identity in the lockfile",
    )
    n = name.lower()
    prefix = (
        str(len(n))
        if len(n) < 3
        else f"3/{n[0]}"
        if len(n) == 3
        else f"{n[:2]}/{n[2:4]}"
    )
    index = Path("index", REGISTRY, ".cache", prefix, n)
    crate = Path("cache", REGISTRY, f"{name}-{version}.crate")
    for root in roots:
        if not (root / crate).is_file() or not (root / index).is_file():
            continue
        for path in (crate, index):
            require(
                (root / path).resolve().is_relative_to(root),
                "Cache entry escaped its root",
            )
        data = (root / crate).read_bytes()
        require(
            hashlib.sha256(data).hexdigest() == package["checksum"],
            "Archive checksum mismatch",
        )
        sparse = (root / index).read_bytes()
        return crate, data, index, sparse
    raise ValueError(
        f"No offline cache for {crate.name}. Supply an additional --registry."
    )


def add(archive, path, data):
    member = tarfile.TarInfo(path)
    member.size = len(data)
    member.mode = 0o600
    archive.addfile(member, io.BytesIO(data))


def registry(lock, stage, roots):
    """Keep local source replacements, settings, credentials and unrelated packages outside."""
    roots = [path.resolve(strict=True) for path in roots]
    config = Path("index", REGISTRY, "config.json")
    files = {
        config: b'{"dl":"https://static.crates.io/crates","api":"https://crates.io"}'
    }
    packages = [item for item in lock["package"] if "source" in item]
    entries = []
    for package in packages:
        crate, data, index, sparse = entry(roots, package)
        files[crate] = data
        files[index] = sparse
        entries.append((index, package))
    # Verify the final combined sparse index, including repeated crates across versions.
    for index, package in entries:
        name, version = package["name"], package["version"]
        sparse = files[index]
        records = sparse[5:].split(b"\0")
        offset = records[1::2].index(version.encode())
        record = json.loads(records[2 * offset + 2])
        require(
            (record["name"], record["vers"], record["cksum"])
            == (name, version, package["checksum"]),
            "Sparse index mismatch",
        )
    path = stage / "registry.tar"
    with tarfile.open(path, "w") as archive:
        for rel, data in sorted(files.items()):
            add(archive, f"registry/{rel}", data)
    print(
        f"Verified {len(packages)} locked public archives, cache SHA-256 {digest(path)}",
        flush=True,
    )
