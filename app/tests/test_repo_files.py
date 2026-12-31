"""Checks on files outside the image: run from a checkout; they are skipped inside the container."""
import os
import re
import unittest

from tidegate.config import DEFAULTS

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
RSPAMD = os.path.join(ROOT, "rspamd", "local.d")


@unittest.skipUnless(os.path.isdir(RSPAMD), "not a checkout")
class ScannerTimeouts(unittest.TestCase):
    @staticmethod
    def number(name, key):
        with open(os.path.join(RSPAMD, name)) as fh:
            return int(re.search(rf"^\s*{key}\s*=\s*(\d+)", fh.read(), re.M).group(1))

    def test_a_virus_scan_that_hangs_is_reported_before_rspamd_gives_up(self):
        scan = self.number("antivirus.conf", "timeout") * (1 + self.number("antivirus.conf", "retransmits"))
        task = self.number("options.inc", "task_timeout")
        self.assertLess(scan, task)
        self.assertLess(task, DEFAULTS["rspamd"]["timeout"])


if __name__ == "__main__":
    unittest.main()
