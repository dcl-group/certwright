"""Exercise the local fixture lifecycle without a Docker daemon or real delays."""

import json
import runpy
import subprocess
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

Engine = runpy.run_path(str(Path(__file__).with_name("run.py")))["Engine"]
CID = "a" * 64


class FixtureCleanup(unittest.TestCase):
    def setUp(self):
        self.engine = Engine(Mock(), {})
        self.now = 0
        self.visible_at = 0
        self.label = None
        self.removed = False
        self.timed_out = True
        self.list_timeout = False
        self.listed_id = CID
        self.operations = []
        self.enterContext(patch("time.monotonic", side_effect=lambda: self.now))
        self.enterContext(patch("time.sleep", side_effect=self.advance))
        self.enterContext(patch("subprocess.run", side_effect=self.invoke))

    def advance(self, seconds):
        self.assertGreater(seconds, 0)
        self.now += seconds
        self.assertLessEqual(self.now, 60)

    def invoke(self, command, *, timeout, **_):
        self.assertEqual(command[:3], self.engine.command)
        verb, *args = command[3:]
        self.operations.append(verb)
        self.assertLess(len(self.operations), 100)
        self.assertGreater(timeout, 0)
        output = b""
        if verb == "create":
            self.assertIsNone(self.label)
            self.label = args[args.index("--label") + 1]
            self.assertRegex(self.label, r"^certwright\.fixture=[a-f0-9]{32}$")
            if self.timed_out:
                raise subprocess.TimeoutExpired(command, timeout)
            output = CID.encode()
        elif verb == "inspect":
            self.assertEqual(args, [CID])
            state = {
                "Id": CID,
                "HostConfig": {"NetworkMode": "none", "PortBindings": {}},
                "State": {"Running": False},
            }
            output = json.dumps([state]).encode()
        elif verb == "ps":
            self.assertEqual(
                args, ["--no-trunc", "-aq", "--filter", "label=" + self.label]
            )
            if self.timed_out and not self.removed:
                self.assertLessEqual(timeout, 60 - self.now)
            if self.list_timeout:
                raise subprocess.TimeoutExpired(command, timeout)
            if not self.removed and self.now >= self.visible_at:
                output = (self.listed_id + "\n").encode()
        elif verb == "rm":
            self.assertEqual(args, ["--force", CID])
            self.assertFalse(self.removed)
            self.removed = True
        else:
            self.fail("Unexpected Docker operation")
        return subprocess.CompletedProcess(command, 0, stdout=output)

    def test_late_container_is_removed_without_repeating_creation(self):
        self.visible_at = 20
        with self.assertRaisesRegex(RuntimeError, "Local Docker create timed out"):
            with self.engine.container("none", "fixture", start=False):
                self.fail("Unconfirmed container reached the caller")
        self.assertTrue(self.removed)
        self.assertEqual(self.operations[-2:], ["rm", "ps"])

    def test_unconfirmed_cleanup_is_bounded_and_reported(self):
        self.visible_at = 61
        with self.assertRaisesRegex(RuntimeError, "cleanup remains unconfirmed"):
            with self.engine.container("none", "fixture", start=False):
                self.fail("Unconfirmed container reached the caller")
        self.assertEqual(self.now, 60)
        self.assertNotIn("rm", self.operations)

    def test_listing_timeout_retains_the_exact_cleanup_label(self):
        self.list_timeout = True
        with self.assertRaises(RuntimeError) as error:
            with self.engine.container("none", "fixture", start=False):
                self.fail("Unconfirmed container reached the caller")
        self.assertIn("cleanup remains unconfirmed", str(error.exception))
        self.assertIn(self.label, str(error.exception))
        self.assertEqual(self.operations, ["create", "ps"])

    def test_an_invalid_cleanup_id_cannot_be_removed(self):
        self.listed_id = CID[:12]
        with self.assertRaisesRegex(ValueError, "Unknown cleanup ID"):
            with self.engine.container("none", "fixture", start=False):
                self.fail("Unconfirmed container reached the caller")
        self.assertNotIn("rm", self.operations)

    def test_a_caller_failure_reaps_a_known_container_immediately(self):
        self.timed_out = False
        with self.assertRaisesRegex(RuntimeError, "fixture interrupted"):
            with self.engine.container("none", "fixture", start=False) as cid:
                self.assertEqual(cid, CID)
                raise RuntimeError("fixture interrupted")
        self.assertEqual(self.now, 0)
        self.assertEqual(self.operations, ["create", "inspect", "ps", "rm", "ps"])


if __name__ == "__main__":
    unittest.main()
