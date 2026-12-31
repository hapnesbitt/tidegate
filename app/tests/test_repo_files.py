"""Checks on files outside the image: run from a checkout; they are skipped inside the container."""
import importlib.util
import json
import os
import re
import unittest
from types import SimpleNamespace
from unittest import mock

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


PROBE = os.path.join(ROOT, "ops", "textfile_probe.py")


@unittest.skipUnless(os.path.isfile(PROBE), "not a checkout")
class Probe(unittest.TestCase):
    """The first word of the probe's line goes to a status board: OK must mean that all is well."""

    def line(self, host_queue=(), queue=(), up=True, **results):
        spec = importlib.util.spec_from_file_location("textfile_probe", PROBE)
        probe = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(probe)
        stats = {"results": dict({"delivered": 12, "tagged": 0, "warned": 0, "unscanned": 0, "observed": 0, "held": 0}, **results),
                 "held_by_category": {"spam": results.get("held", 0)}, "held_sender_domains": [], "held_now": 0}

        def run(cmd, timeout=60):
            if "stats" in cmd:
                return mock.Mock(returncode=0, stdout=json.dumps(stats))
            if "postconf" in cmd[0]:
                return mock.Mock(returncode=0, stdout="check_recipient_access texthash:/etc/postfix/tidegate_filter")
            items = (queue if up else None) if "exec" in cmd else host_queue
            return items if items is None else mock.Mock(returncode=0, stdout="\n".join(map(json.dumps, items)))

        with mock.patch.object(probe, "run", run):
            args = SimpleNamespace(front_postfix=True, project="tidegate", inbound_domain=["example.com"])
            return probe.probe(args, 1_000_000.0)[1]

    def test_first_word(self):
        old = [{"arrival_time": 1, "queue_name": "deferred", "recipients": [{"address": "a@example.com"}]}]
        self.assertTrue(self.line().startswith("OK: "))
        self.assertTrue(self.line(held=1).startswith("HELD: "))
        self.assertTrue(self.line(unscanned=12, held=1).startswith("UNSCANNED: 12 of 12 "))
        self.assertTrue(self.line(queue=old, unscanned=1).startswith("STUCK: "))
        self.assertTrue(self.line(host_queue=old).startswith("STUCK: "))
        self.assertTrue(self.line(host_queue=None).startswith("DOWN: this server's Postfix queue"))
        self.assertTrue(self.line(up=False).startswith("DOWN: Tidegate's mta"))


if __name__ == "__main__":
    unittest.main()
