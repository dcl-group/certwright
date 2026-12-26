"""Replay one externally verified synthetic MTC pair on the current commit."""

import argparse
import hashlib
import io
import os
import re
import selectors
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path

SCRIPT = Path(__file__).resolve()
FILES = (
    "cert_66_0.pem", "cert_66_1.pem", "csr.base64url", "entry.hash",
    "landmark.der", "landmark.props", "leaf.spki", "request.der",
    "standalone.der", "standalone.pem", "standalone.props", "tbs.der",
)
LIMIT = 65536
TEST = "mtc::restart::verified::paired_primary_and_landmark_survive_authenticated_restart"
REGISTER = b'\n#[path = "restart/verified.rs"]\nmod verified;\n'


def read_file(name, directory=None):
    # Pin a single regular file. Opening a FIFO must not wait for a writer.
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= LIMIT:
            raise ValueError
        data = os.read(fd, LIMIT + 1)
        if len(data) != info.st_size:
            raise ValueError
        return data
    finally:
        os.close(fd)


def checked_inputs(source, expected):
    directory = os.open(source, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        files = {name: read_file(name, directory) for name in sorted(FILES)}
    finally:
        os.close(directory)
    digest = hashlib.sha256()
    for name, data in files.items():
        digest.update(f"{hashlib.sha256(data).hexdigest()}  {name}\n".encode("ascii"))
    if digest.hexdigest() != expected:
        raise ValueError
    return files


def command(args, cwd, env, limit=LIMIT, *, timeout=900):
    deadline = time.monotonic() + timeout
    output = io.BytesIO()
    with subprocess.Popen(
        args, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, start_new_session=True,
    ) as child:
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(child.stdout, selectors.EVENT_READ)
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise subprocess.TimeoutExpired(args, timeout)
                    # A descendant can inherit the pipe after the command exits.
                    # Check the leader periodically and only drain buffered data on success.
                    if child.poll():
                        break
                    wait = min(remaining, 0.25) if child.returncode is None else 0
                    if not selector.select(wait):
                        if child.returncode is not None:
                            raise ValueError
                        continue
                    space = limit - output.tell()
                    chunk = os.read(child.stdout.fileno(), min(LIMIT, space + 1))
                    if not chunk:
                        break
                    if len(chunk) > space:
                        raise ValueError
                    output.write(chunk)
            # Closing stdout early must not give the process a fresh timeout.
            status = child.wait(timeout=max(0, deadline - time.monotonic()))
        finally:
            # The private session includes build and test children, even if the
            # leader exited first. Popen's context manager reaps the direct child.
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
    if status:
        raise subprocess.CalledProcessError(status, args)
    return output.getvalue()


def prepare(tree, revision, env):
    repo = SCRIPT.parents[3]
    if command(["git", "rev-parse", "--verify", "HEAD"], repo, env) != (revision + "\n").encode():
        raise ValueError
    data = command(["git", "archive", "--format=tar", revision], repo, env, 32 << 20)
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
        if archive.pax_headers.get("comment") != revision:
            raise ValueError
        for member in archive:
            if member.type not in (tarfile.DIRTYPE, tarfile.REGTYPE) or member.size > len(data):
                raise ValueError
            archive.extract(member, tree, filter="data")

    tools = tree / "dev/scripts/mtc"
    if read_file(tools / "run.py") != read_file(SCRIPT):
        raise ValueError
    parent = tree / "dev/certwright/tests/orders/mtc/restart.rs"
    module = read_file(tools / "verified.rs")
    if module != read_file(SCRIPT.with_name("verified.rs")):
        raise ValueError
    with (parent.with_suffix("") / "verified.rs").open("xb") as target:
        target.write(module)
    parent.write_bytes(read_file(parent) + REGISTER)


def check_result(output):
    lines = [line for line in output.splitlines() if line.strip()]
    if (
        len(lines) != 3
        or lines[0] != b"running 1 test"
        or lines[1] != f"test {TEST} ... ok".encode()
        or not re.fullmatch(
            rb"test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured; "
            rb"[0-9]+ filtered out; finished in [0-9]+\.[0-9]+s", lines[2]
        )
    ):
        raise ValueError


def replay(args):
    if not re.fullmatch(r"[0-9a-f]{40}(?:[0-9a-f]{24})?", args.revision) or not re.fullmatch(
        r"[0-9a-f]{64}", args.expected
    ):
        raise ValueError
    files = checked_inputs(args.input, args.expected)
    # Keep installed tool and cache locations, discard inherited runners and build overrides.
    paths = ("PATH", "HOME", "CARGO_HOME", "RUSTUP_HOME")
    env = {k: os.environ[k] for k in paths if k in os.environ}
    env.update(GIT_NO_REPLACE_OBJECTS="1", GIT_NO_LAZY_FETCH="1", GIT_TERMINAL_PROMPT="0")
    with tempfile.TemporaryDirectory(prefix="mtc-replay-") as work:
        root = Path(work).resolve()
        tree, staged = root / "source", root / "pair"
        scratch = root / "tmp"
        scratch.mkdir(mode=0o700)
        env["TMPDIR"] = str(scratch)
        prepare(tree, args.revision, env)
        staged.mkdir(mode=0o700)
        for name, data in files.items():
            (staged / name).write_bytes(data)
        env.update(
            CERTWRIGHT_PAIR=str(staged), CARGO_NET_OFFLINE="true", RUSTUP_AUTO_INSTALL="0",
            CARGO_BUILD_JOBS="3", CARGO_PROFILE_TEST_DEBUG="0", CARGO_INCREMENTAL="0",
            CARGO_TARGET_DIR=str(root / "target"), CARGO_BUILD_BUILD_DIR=str(root / "build"),
        )
        cargo = [
            "cargo", f"+{args.toolchain}", "test", "--frozen", "--offline",
            "-p", "certwright", "--test", "orders", "--features", "https,mtc",
            "--", "--exact", TEST, "--format=pretty", "--color=never",
        ]
        check_result(command(cargo, tree / "dev", env))


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "Invalid arguments. Use --help for usage.\n")


def main(argv=None):
    parser = Parser(prog="run.py", description=__doc__, allow_abbrev=False)
    parser.add_argument("--revision", required=True, help="Full lowercase Git commit ID of HEAD")
    parser.add_argument("--input", type=Path, required=True, help="Verified input directory")
    parser.add_argument("--expected", required=True, help="Trusted lowercase SHA-256 of the set")
    parser.add_argument("--toolchain", required=True, choices=["1.99.0", "1.101.0"])
    args = parser.parse_args(argv)
    try:
        replay(args)
    except (OSError, ValueError, tarfile.TarError, subprocess.SubprocessError):
        print("Offline pair replay failed.", file=sys.stderr)
        return 1
    print(f"One offline pair replay passed. Input SHA-256 {args.expected}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
