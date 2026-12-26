"""Synthetic driver checks with local Python children. No Git, Cargo or network."""

import contextlib
import io
import os
import select
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run

REVISION = "1" * 40
# Fixed digest of the ASCII bytes "synthetic " followed by each base filename.
EXPECTED = "ae24c625007a7ee6375b1b7aca4573cc25d54de96bd73f46dcfc25eda9291c17"
SUCCESS = (
    f"\nrunning 1 test\ntest {run.TEST} ... ok\n\n"
    "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; "
    "150 filtered out; finished in 0.55s\n\n"
).encode()
PARENT = "dev/certwright/tests/orders/mtc/restart.rs"
# The documented python3 launcher may set up a private dynamic loader for
# a relocatable interpreter. Its underlying binary may not run on its own.
PYTHON = shutil.which("python3") or sys.executable

# Both processes hold a private FIFO open. Its reader observes EOF only after
# both have exited, without depending on when the system reaps an orphan.
CHILD = """
import os, signal, sys

mode, watch = sys.argv[1:]
assert os.getsid(0) == os.getpid()
writer = os.open(watch, os.O_WRONLY)
if mode == "invalid":
    os.write(1, b"private-marker")
if mode in ("closed", "invalid"):
    os.close(1)
pid = os.fork()
signal.alarm(15)  # Bound the fixture even if driver cleanup regresses.
if pid == 0:
    signal.pause()
    os._exit(1)
os.write(writer, b"ready")
os.write(2, b"private-marker")
if mode == "overflow":
    sys.stdout.buffer.write(b"x" * 65537)
    sys.stdout.buffer.flush()
elif mode == "failure":
    os._exit(23)
elif mode == "invalid":
    os._exit(0)
signal.pause()
"""


class PairReplay(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.source = self.root / "private-marker"
        self.source.mkdir()
        self.data = {name: b"synthetic " + name.encode() for name in run.FILES}
        for name, value in self.data.items():
            (self.source / name).write_bytes(value)
        self.script = self.root / "repo/dev/scripts/mtc/run.py"
        self.script.parent.mkdir(parents=True)
        self.script.write_bytes(b"driver")
        self.script.with_name("verified.rs").write_bytes(b"module")
        self.args = [
            "--input", str(self.source), "--expected", EXPECTED,
            "--revision", REVISION, "--toolchain", "1.99.0",
        ]

    def test_digest_and_file_boundaries(self):
        self.assertEqual(len(run.FILES), 12)
        self.assertEqual(run.checked_inputs(self.source, EXPECTED), self.data)
        file = self.source / "entry.hash"
        file.write_bytes(b"a" * 65536)
        self.assertEqual(len(run.read_file(file)), 65536)
        for size in (1, 0, 65537):
            file.write_bytes(b"a" * size)
            with self.assertRaises(ValueError):
                run.checked_inputs(self.source, EXPECTED)
            if size != 1:
                with self.assertRaises(ValueError):
                    run.read_file(file)

    def test_rejects_missing_or_nonregular_inputs(self):
        file = self.source / "leaf.spki"
        file.unlink()
        for kind in ("missing", "link", "fifo"):
            if kind == "link":
                other = self.root / "copy"
                other.write_bytes(self.data[file.name])
                file.symlink_to(other)
            elif kind == "fifo":
                file.unlink()
                os.mkfifo(file)
            with self.assertRaises((OSError, ValueError)):
                run.checked_inputs(self.source, EXPECTED)
        alias = self.root / "alias"
        alias.symlink_to(self.source)
        with self.assertRaises(OSError):
            run.checked_inputs(alias, EXPECTED)

    def test_invalid_pins_stop_before_any_command(self):
        for option, value in (("--revision", "HEAD"), ("--expected", "0" * 64)):
            args = self.args.copy()
            args[args.index(option) + 1] = value
            log = io.StringIO()
            with patch.object(run, "command") as command, contextlib.redirect_stderr(log):
                self.assertEqual(run.main(args), 1)
                command.assert_not_called()
            self.assertEqual(log.getvalue(), "Offline pair replay failed.\n")

    def test_requires_exactly_one_passing_test(self):
        run.check_result(SUCCESS)
        for output in (
            b"", b"running 0 tests\n", SUCCESS * 2, SUCCESS + b"private-marker",
            SUCCESS.replace(run.TEST.encode(), b"other"),
            SUCCESS.replace(b"... ok", b"... ignored"),
            SUCCESS.replace(b"1 passed", b"0 passed"),
        ):
            with self.assertRaises(ValueError):
                run.check_result(output)

    def archive(self, revision=REVISION):
        data = io.BytesIO()
        with tarfile.open(fileobj=data, mode="w", pax_headers={"comment": revision}) as archive:
            for name, value in (
                ("dev/scripts/mtc/run.py", b"driver"),
                ("dev/scripts/mtc/verified.rs", b"module"),
                (PARENT, b"parent"),
                (PARENT[:-3] + "/state.rs", b"state"),
            ):
                member = tarfile.TarInfo(name)
                member.size = len(value)
                archive.addfile(member, io.BytesIO(value))
        return data.getvalue()

    def test_private_export_and_exact_command(self):
        (self.source / "extra").write_bytes(b"ignored")
        calls = []

        def simulate(args, cwd, env, limit=run.LIMIT):
            calls.append(args[0])
            self.assertNotIn("RUSTC_WRAPPER", env)
            if args[0] == "git":
                self.assertNotIn("CERTWRIGHT_PAIR", env)
                if args[1] == "rev-parse":
                    # Subsequent staging must use the previously checked bytes.
                    (self.source / "leaf.spki").write_bytes(b"changed")
                    return (REVISION + "\n").encode()
                self.assertEqual(args, ["git", "archive", "--format=tar", REVISION])
                self.assertEqual(limit, 32 << 20)
                return self.archive()
            self.assertEqual(args, [
                "cargo", "+1.99.0", "test", "--frozen", "--offline",
                "-p", "certwright", "--test", "orders", "--features", "https,mtc",
                "--", "--exact", run.TEST, "--format=pretty", "--color=never",
            ])
            pair = Path(env["CERTWRIGHT_PAIR"])
            self.assertEqual({f.name: f.read_bytes() for f in pair.iterdir()}, self.data)
            self.assertEqual(env["CARGO_NET_OFFLINE"], "true")
            self.assertEqual(env["RUSTUP_AUTO_INSTALL"], "0")
            for key in ("CARGO_BUILD_BUILD_DIR", "CARGO_TARGET_DIR", "TMPDIR"):
                self.assertEqual(Path(env[key]).parent, pair.parent)
            parent = cwd.parent / PARENT
            self.assertEqual(parent.read_bytes(), b'parent\n#[path = "restart/verified.rs"]\nmod verified;\n')
            self.assertEqual((parent.with_suffix("") / "verified.rs").read_bytes(), b"module")
            self.addCleanup(lambda: self.assertFalse(pair.parent.exists()))
            return SUCCESS

        output = io.StringIO()
        with (
            patch.object(run, "SCRIPT", self.script),
            patch.dict(os.environ, {"RUSTC_WRAPPER": "private-marker", "CERTWRIGHT_PAIR": "stale"}),
            patch.object(run, "command", simulate),
            contextlib.redirect_stdout(output),
        ):
            self.assertEqual(run.main(self.args), 0)
        self.assertEqual(calls, ["git", "git", "cargo"])
        self.assertEqual(
            output.getvalue(), f"One offline pair replay passed. Input SHA-256 {EXPECTED}\n"
        )

    def test_command_accepts_exact_limit_and_discards_diagnostics(self):
        limit = run.LIMIT * 2
        code = f"import sys; sys.stdout.buffer.write(b'x' * {limit})"
        with patch.object(subprocess, "Popen", wraps=subprocess.Popen) as start:
            data = run.command([PYTHON, "-I", "-B", "-c", code], self.root, {}, limit)
        self.assertTrue(data == b"x" * limit)
        self.assertEqual(start.call_args.kwargs["stdin"], subprocess.DEVNULL)
        self.assertEqual(start.call_args.kwargs["stdout"], subprocess.PIPE)
        self.assertEqual(start.call_args.kwargs["stderr"], subprocess.DEVNULL)

    def check_cleanup(self, mode, expected):
        watch = self.root / mode
        os.mkfifo(watch)
        reader = os.open(watch, os.O_RDONLY | os.O_NONBLOCK)
        self.addCleanup(os.close, reader)
        command = run.command
        observed = []

        def simulate(args, cwd, env, limit=run.LIMIT):
            if args[0] == "git":
                return (REVISION + "\n").encode() if args[1] == "rev-parse" else self.archive()
            self.assertEqual(args[0], "cargo")
            work = Path(env["CERTWRIGHT_PAIR"]).parent
            self.assertEqual(work.parent, self.root.resolve())
            for key in ("CARGO_TARGET_DIR", "CARGO_BUILD_BUILD_DIR", "TMPDIR"):
                directory = Path(env[key])
                self.assertEqual(directory.parent, work)
                directory.mkdir(exist_ok=True)
                (directory / "partial").write_bytes(b"private-marker")
            helper = [PYTHON, "-I", "-B", "-S", "-c", CHILD, mode, str(watch)]
            # Check the reason separately from the intentionally generic CLI result.
            try:
                data = command(helper, cwd, env, limit, timeout=2)
            except (ValueError, subprocess.SubprocessError) as failure:
                observed.append(type(failure))
                raise
            observed.append(data)
            return data

        log = io.StringIO()
        with (
            patch.object(run, "SCRIPT", self.script),
            patch.object(run, "command", simulate),
            patch.object(tempfile, "tempdir", str(self.root)),
            contextlib.redirect_stdout(log),
            contextlib.redirect_stderr(log),
        ):
            self.assertEqual(run.main(self.args), 1)
        self.assertEqual(log.getvalue(), "Offline pair replay failed.\n")
        self.assertEqual(observed, [expected])
        self.assertFalse(list(self.root.glob("mtc-replay-*")))
        self.assertEqual(os.read(reader, 5), b"ready")
        self.assertTrue(select.select([reader], [], [], 2)[0], "child group still running")
        self.assertEqual(os.read(reader, 1), b"")

    def test_excess_output_stops_a_writer_before_exit(self):
        self.check_cleanup("overflow", ValueError)

    def test_timeout_cleans_up_with_open_or_closed_stdout(self):
        for mode in ("silent", "closed"):
            with self.subTest(mode=mode):
                self.check_cleanup(mode, subprocess.TimeoutExpired)

    def test_nonzero_exit_cleans_up_descendant_holding_stdout(self):
        self.check_cleanup("failure", subprocess.CalledProcessError)

    def test_invalid_result_after_success_cleans_up_descendant_without_stdout(self):
        self.check_cleanup("invalid", b"private-marker")

    def test_wrong_revision_changed_module_and_command_errors_are_redacted(self):
        head = (REVISION + "\n").encode()
        with (
            patch.object(run, "SCRIPT", self.script),
            patch.object(tempfile, "tempdir", str(self.root)),
        ):
            for module, answers in (
                (b"module", [b"private-marker"]),
                (b"module", [head, self.archive("2" * 40)]),
                (b"module", [head, self.archive(), b"private-marker"]),
                (b"module", [head, self.archive(), subprocess.CalledProcessError(1, "private-marker")]),
                (b"module", [head, self.archive(), FileNotFoundError("private-marker")]),
                (b"private-marker", [head, self.archive()]),
            ):
                self.script.with_name("verified.rs").write_bytes(module)
                log = io.StringIO()
                with (
                    patch.object(run, "command", side_effect=answers),
                    contextlib.redirect_stdout(log),
                    contextlib.redirect_stderr(log),
                ):
                    self.assertEqual(run.main(self.args), 1)
                self.assertEqual(log.getvalue(), "Offline pair replay failed.\n")
                self.assertFalse(list(self.root.glob("mtc-replay-*")))


if __name__ == "__main__":
    unittest.main()
