"""Run the pinned Pebble DNS-01 test without external interfaces, accounts or credentials."""

import argparse
import base64
import contextlib
import hashlib
import io
import json
import os
import re
import runpy
import subprocess
import tarfile
import tempfile
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
inputs = runpy.run_path(str(HERE / "inputs.py"))
proof = runpy.run_path(str(HERE / "proof.py"))
require = inputs["require"]

# Local images only. Check both the multi-platform index and the selected Debian image.
BASE = "sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e"
IMAGE = "sha256:311f7a192fd9a92b165a86b32fa3aae9005b11849bfb1db2d4fd784559ee464f"
SERVER = "sha256:0c81f05db371f436c97fb894bd6d2ab8fc9c8e2ce40f8bef8a8e15941bcd75ef"
DNS = "sha256:0152c8cb506e2ecba2900ed47d23932e27e3e6575a7d2c8ef93c7719ee3dea4c"
VERSION = "5caaab384f267491d407b1ecaf2286cb69078fc4"
RESTRICT = [
    "--pull=never",
    "--read-only",
    "--cap-drop=ALL",
    "--security-opt=no-new-privileges",
    "--user=65534:65534",
    "--log-driver=none",
    "--pids-limit=256",
]

TOOLCHAINS = ("1.99.0", "1.100.1")


def environment(empty):
    # No host credential helpers, repository overrides, proxy settings or remote contexts.
    return {
        "PATH": os.environ["PATH"],
        "HOME": str(empty),
        "DOCKER_CONFIG": str(empty),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_ATTR_NOSYSTEM": "1",
        "GIT_NO_REPLACE_OBJECTS": "1",
        "GIT_NO_LAZY_FETCH": "1",
        "GIT_OPTIONAL_LOCKS": "0",
        "LC_ALL": "C",
    }


def mount(src, dst):
    require("," not in str(src), "Mount paths cannot contain commas")
    return ["--mount", f"type=bind,src={src},dst={dst},readonly"]


def pinned(value):
    if not re.fullmatch(r"sha256:[a-f0-9]{64}", value):
        raise argparse.ArgumentTypeError("Use a full immutable image digest")
    return value


class Engine:
    """Local Docker with no image pulls, published ports, daemon mounts or host networking."""

    def __init__(self, socket, env):
        require(
            socket.is_absolute() and socket.is_socket(),
            "Supply the local Docker Unix socket",
        )
        self.command = ["docker", "--host", "unix://" + str(socket)]
        self.env = env

    def call(self, *args, data=b"", timeout=60):
        # Never pass account output, challenge values or remote error bodies through the driver.
        try:
            result = subprocess.run(
                [*self.command, *args],
                input=data,
                capture_output=True,
                check=False,
                timeout=timeout,
                env=self.env,
            )
        except subprocess.TimeoutExpired:
            raise RuntimeError(f"Local Docker {args[0]} timed out") from None
        require(
            result.returncode == 0,
            f"Local Docker {args[0]} failed with status {result.returncode}",
        )
        return result.stdout

    def validate(self, client):
        actual = (
            self.call(
                "image",
                "inspect",
                "--platform=linux/amd64",
                "--format",
                "{{.Id}}",
                client,
            )
            .decode()
            .strip()
        )
        require(
            actual == (IMAGE if client == BASE else client), "Unexpected client image"
        )
        for peer in (SERVER, DNS):
            data = json.loads(self.call("image", "inspect", peer))[0]
            labels = data["Config"]["Labels"]
            require(
                data["Id"] == peer
                and labels["org.opencontainers.image.revision"] == VERSION
                and labels["org.opencontainers.image.source"]
                == "https://github.com/letsencrypt/pebble",
                "Unexpected Pebble fixture",
            )
        print(f"Client Linux/amd64 {actual}, Pebble v2.10.3 at {VERSION}", flush=True)

    @contextlib.contextmanager
    def container(self, network, *args, start=True):
        label = "certwright.fixture=" + uuid.uuid4().hex
        try:
            cid = (
                self.call(
                    "create", *RESTRICT, "--label", label, "--network=" + network, *args
                )
                .decode()
                .strip()
            )
            require(re.fullmatch(r"[a-f0-9]{64}", cid), "Missing container ID")
            if start:
                self.call("start", cid)
            state = json.loads(self.call("inspect", cid))[0]
            config = state["HostConfig"]
            require(
                state["Id"] == cid
                and config["NetworkMode"] == network
                and not config.get("PortBindings")
                and state["State"]["Running"] == start,
                "Unexpected fixture state or network",
            )
            yield cid
        finally:
            # Also remove a successful create whose response was lost.
            selector = ("ps", "--no-trunc", "-aq", "--filter", "label=" + label)
            for value in self.call(*selector).decode().splitlines():
                require(re.fullmatch(r"[a-f0-9]{64}", value), "Unknown cleanup ID")
                self.call("rm", "--force", value)
            require(not self.call(*selector).strip(), "Disposable container remains")


def fixture_root(engine, stage):
    # Test-only Pebble v2.10.3 CA for its HTTPS listeners. Issuing roots are separate.
    with engine.container("none", SERVER, "-version", start=False) as cid:
        cert = stage.parent / "root.pem"
        engine.call("cp", cid + ":/test/certs/pebble.minica.pem", str(cert))
        require(
            inputs["digest"](cert)
            == "0c502e52627ff7de972c7e9e065640103b4589b4e2d23d3fcf21bef1e3c8c67c",
            "Unexpected HTTPS fixture root",
        )
        der, _ = proof["openssl"]("x509", "-outform", "DER", data=cert.read_bytes())
        require(
            hashlib.sha256(der).hexdigest()
            == "51eb79799d8ed32a3dc86854bf2cfa36a022a32e4a776e8eaa5caa98dffab5bf",
            "Unexpected HTTPS fixture DER",
        )
        (stage / "root.der").write_bytes(der)


def serve_config(port, external):
    # Synthetic test provider only. The server and consumer each provision their own copy.
    fixture = {
        "listenAddress": "127.0.0.1:" + str(port),
        "managementListenAddress": "127.0.0.1:" + str(port + 1000),
        "certificate": "test/certs/localhost/cert.pem",
        "privateKey": "test/certs/localhost/key.pem",
        "httpPort": 5002,
        "tlsPort": 5001,
        "keyAlgorithm": "ecdsa",
        "externalAccountBindingRequired": external,
        "profiles": {
            "default": {"description": "ordinary", "validityPeriod": 7776000},
            "shortlived": {"description": "short", "validityPeriod": 518400},
        },
    }
    if external:
        fixture["externalAccountMACKeys"] = {
            "fixture-only": base64.urlsafe_b64encode(bytes([0x55]) * 32)
            .rstrip(b"=")
            .decode()
        }
    return json.dumps({"pebble": fixture}).encode()


@contextlib.contextmanager
def peers(engine, host, work):
    # v2.10.3, docs/vectors/pebble.json. Keep real validation enabled in every case.
    shared = "container:" + host
    resources = ("--cpus=1", "--memory=512m")
    with contextlib.ExitStack() as stack:
        stack.enter_context(
            engine.container(
                shared,
                *resources,
                DNS,
                "-dnsserver=127.0.0.1:8053",
                "-management=127.0.0.1:8055",
                "-http01=",
                "-https01=",
                "-tlsalpn01=",
                "-doh=",
            )
        )
        for port in (14000, 14001, 14002):
            path = work / f"fixture-{port}.json"
            path.write_bytes(serve_config(port, port == 14001))
            path.chmod(0o644)
            stack.enter_context(
                engine.container(
                    shared,
                    *resources,
                    *mount(path, "/config.json"),
                    "-e",
                    "PEBBLE_WFE_NONCEREJECT=0",
                    "-e",
                    "PEBBLE_AUTHZREUSE=" + ("100" if port == 14002 else "0"),
                    "-e",
                    "PEBBLE_VA_NOSLEEP=1",
                    SERVER,
                    "-config",
                    "/config.json",
                    "-strict",
                    "-dnsserver",
                    "127.0.0.1:8053",
                )
            )
        yield


def host_arguments(stage, bundle):
    args = [
        "--init",
        "-i",
        "--platform=linux/amd64",
        "--hostname=issuance",
        "--cpus=2",
        "--memory=9g",
        "--tmpfs",
        "/work:rw,exec,nosuid,nodev,size=7g,mode=1777",
        "--tmpfs",
        "/tmp:rw,exec,nosuid,nodev,size=1g,mode=1777",
        "--entrypoint=/usr/bin/timeout",
        *mount(stage, "/input"),
        *mount(stage / "hosts", "/etc/hosts"),
        *mount(stage / "resolv.conf", "/etc/resolv.conf"),
    ]
    if bundle:
        args += mount(bundle.resolve(), "/bundle.tar.gz")
    return args


def archive(requests):
    blob = io.BytesIO()
    with tarfile.open(fileobj=blob, mode="w") as tar:
        for path, data in requests.items():
            inputs["add"](tar, path, data)
    return blob.getvalue()


def results(engine, host):
    """Read the fixed public certificate set, without extracting paths onto the host."""
    raw = engine.call("exec", host, "/bin/tar", "-C", "/work/evidence", "-cf", "-", ".")
    out = {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as tar:
        for member in tar:
            if member.isdir() and member.name == ".":
                continue
            name = member.name.removeprefix("./")
            require(
                member.isfile()
                and "/" not in name
                and name not in out
                and 0 < member.size <= 1024 * 1024
                and len(out) < 18,
                "Unexpected evidence entry",
            )
            out[name] = tar.extractfile(member).read()
    return out


def exercise(engine, stage, rust, options):
    args = host_arguments(stage, options.tools)
    print(f"Preparing a fresh isolated Rust {rust} consumer.", flush=True)
    with engine.container(
        "none", *args, options.client_image, "--kill-after=5s", "2400", "/bin/cat"
    ) as host:
        base = [
            "exec",
            "-i",
            "--user=65534:65534",
            host,
            "/usr/bin/env",
            "-i",
            "PATH=/usr/bin:/bin",
            "/usr/bin/timeout",
            "--kill-after=5s",
        ]
        engine.call(
            *base, "1800", "/bin/bash", "/input/host.sh", rust, "prepare", timeout=1820
        )
        requests, public = proof["requests"]()
        with peers(engine, host, stage.parent):
            print(
                "Three strict Pebble fixtures and DNS share only the private loopback.",
                flush=True,
            )
            out = engine.call(
                *base,
                "240",
                "/bin/bash",
                "/input/host.sh",
                rust,
                "run",
                data=archive(requests),
                timeout=260,
            )
        proof["verify"](results(engine, host), public)
        # Expose only aggregate, locally generated counters. Never print raw test output.
        lines = re.findall(
            rb"(?:case [1-6] (?:validated|rejected) with \d+ issuer TXT queries, owner cleared|\d+ settled exchanges, \d+ triggers and \d+ primary downloads)",
            out,
        )
        require(
            len(lines) == 8 and b"test result: ok. 1 passed" in out,
            "Missing test evidence",
        )
        for line in lines:
            print(line.decode())
    print(f"Rust {rust} passed. Removed all disposable containers.", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--revision", default="HEAD")
    parser.add_argument("--rust", action="append", choices=TOOLCHAINS)
    parser.add_argument(
        "--registry",
        type=Path,
        action="append",
        help="Local Cargo registry directory, repeatable",
    )
    parser.add_argument("--socket", type=Path, default=Path("/var/run/docker.sock"))
    parser.add_argument("--client-image", type=pinned, default=BASE)
    parser.add_argument(
        "--tools", type=Path, help="Preprovisioned Linux toolchain tar.gz"
    )
    parser.add_argument("--tools-sha256")
    options = parser.parse_args()
    if options.tools:
        require(
            inputs["digest"](options.tools) == options.tools_sha256,
            "Check the trusted tool bundle digest",
        )
    elif options.client_image == BASE or options.tools_sha256:
        parser.error(
            "Supply --tools with --tools-sha256 or a locally prepared --client-image"
        )
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as temp:
        work = Path(temp).resolve()
        empty = work / "empty"
        empty.mkdir()
        stage = work / "input"
        stage.mkdir()
        env = environment(empty)
        engine = Engine(options.socket, env)
        engine.validate(options.client_image)
        lock = inputs["source"](options.revision, stage, env)
        inputs["registry"](
            lock, stage, options.registry or [Path.home() / ".cargo/registry"]
        )
        fixture_root(engine, stage)
        (stage / "hosts").write_text(
            "127.0.0.1 localhost\n::1 localhost ip6-localhost\n"
        )
        (stage / "resolv.conf").write_bytes(b"")
        for path in stage.iterdir():
            path.chmod(0o644)
        stage.chmod(0o755)
        for rust in options.rust or TOOLCHAINS:
            exercise(engine, stage, rust, options)


if __name__ == "__main__":
    main()
