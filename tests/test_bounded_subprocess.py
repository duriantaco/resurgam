from __future__ import annotations

import hashlib
import sys
import tempfile
import time
import unittest
from pathlib import Path

from resurgam._subprocess import run_bounded_process


class BoundedSubprocessTests(unittest.TestCase):
    def test_large_streams_retain_prefix_and_hash_complete_output(self) -> None:
        stdout = b"A" * (512 * 1024)
        stderr = b"B" * (768 * 1024)
        program = """
import os

def emit(descriptor, value, remaining):
    block = value * 65536
    while remaining:
        chunk = block[:remaining]
        written = os.write(descriptor, chunk)
        remaining -= written

emit(1, b"A", 512 * 1024)
emit(2, b"B", 768 * 1024)
"""

        result = run_bounded_process(
            (sys.executable, "-c", program),
            timeout=10,
            max_capture_bytes=4096,
        )

        self.assertFalse(result.timed_out)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout.prefix, stdout[:4096])
        self.assertEqual(result.stdout.total_bytes, len(stdout))
        self.assertEqual(result.stdout.sha256, hashlib.sha256(stdout).hexdigest())
        self.assertTrue(result.stdout.truncated)
        self.assertEqual(result.stderr.prefix, stderr[:4096])
        self.assertEqual(result.stderr.total_bytes, len(stderr))
        self.assertEqual(result.stderr.sha256, hashlib.sha256(stderr).hexdigest())
        self.assertTrue(result.stderr.truncated)
        self.assertEqual(result.to_dict()["stdout"], result.stdout.to_dict())

    def test_timeout_kills_descendants_in_the_new_process_group(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            sentinel = Path(directory) / "descendant-survived"
            descendant = (
                "import pathlib,time; "
                "time.sleep(0.8); "
                f"pathlib.Path({str(sentinel)!r}).write_text('alive')"
            )
            parent = (
                "import subprocess,sys,time; "
                f"subprocess.Popen([sys.executable, '-c', {descendant!r}]); "
                "print('started', flush=True); "
                "time.sleep(60)"
            )

            result = run_bounded_process(
                (sys.executable, "-c", parent),
                timeout=0.2,
                max_capture_bytes=1024,
            )
            time.sleep(1.0)

            self.assertTrue(result.timed_out)
            self.assertEqual(result.stdout.text(), "started\n")
            self.assertFalse(sentinel.exists())


if __name__ == "__main__":
    unittest.main()
