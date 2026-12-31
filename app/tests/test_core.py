"""Unit tests: python3 -m unittest discover -s app/tests (inside the image: see tests/lab/run.sh)."""
import os
import re
import tempfile
import time
import tracemalloc
import unittest
from types import SimpleNamespace

from tidegate import banner, filter as mail_filter, headers, impostor, links, render_postfix, starter, verdict, web
from tidegate.config import DEFAULTS, _merge, _namespace, _validate
from tidegate.store import Store, pattern_matches


def cfg(**filter_overrides):
    c = _namespace(_merge(DEFAULTS, {"gateway": {"domains": ["example.com"], "next_hop": "[mail.example.com]:25"},
                                     "filter": filter_overrides}))
    _validate(c)
    return c


def rspamd(score=0.0, action="no action", symbols=()):
    return {"score": score, "action": action, "symbols": {s: {"score": 1.0, "options": []} for s in symbols}}


class WrongMailServer(unittest.TestCase):
    """A wrong mail server setting must keep mail waiting, never bounce it. A real refusal must still bounce."""

    def filter(self, status):
        for line in render_postfix.HOP_STATUS.splitlines():
            if line.startswith("/"):
                pattern, _, result = line[1:].partition("/ ")
                hit = re.match(pattern, status, re.I)       # Postfix regexp tables ignore case
                if hit:
                    return result.replace("$1", hit.group(1))
        return status

    def test_setup_mistakes_wait(self):
        for status in ("5.4.4 Host or domain name not found. Name service error for name=mail.typo.example type=A",
                       "5.4.6 mail for [10.0.0.1]:25 loops back to myself",
                       "5.7.1 <office@myschool.example>: Relay access denied",
                       "5.7.64 TenantAttribution; Relay Access Denied",
                       "5.7.1 Relaying denied"):
            self.assertTrue(self.filter(status).startswith("4."), status)

    def test_real_refusals_still_bounce(self):
        for status in ("5.1.1 no such user", "5.7.1 message refused as spam", "5.2.2 mailbox full", "2.0.0 sent"):
            self.assertEqual(self.filter(status), status)

    def test_rendered(self):
        with tempfile.TemporaryDirectory() as d:
            render_postfix.render(cfg(), d)
            with open(os.path.join(d, "tidegate", "transport")) as fh:
                self.assertIn("example.com relay:[mail.example.com]:25", fh.read())
            with open(os.path.join(d, "master.cf")) as fh:
                self.assertIn("smtp_delivery_status_filter=regexp:/etc/postfix/tidegate/hop_status", fh.read())


class Starter(unittest.TestCase):
    def test_check_server(self):
        self.assertEqual(starter.check_server("no-such-host.invalid", 25), "noname")
        self.assertEqual(starter.check_server("127.0.0.1", 1), "closed")

    def test_samples(self):
        made = starter.samples()
        self.assertEqual(len(made), 5)
        self.assertEqual({m["To"] for m in made}, {starter.SAMPLE_TO})
        self.assertEqual(len({m["Message-ID"] for m in made}), 5)


class Impostor(unittest.TestCase):
    def analyze(self, frm, reply_to=None, symbols=(), vips=("Jane Smith",)):
        return {f.code: f.severity for f in impostor.analyze(
            from_header=frm, reply_to=reply_to, symbols=symbols, own_domains=["example.com"],
            protected_domains=["partner-bank.com"], vip_names=list(vips))}

    def test_lookalikes(self):
        for dom in ("examp1e.com", "exarnple.com", "example.co", "examples.com", "example-billing.com",
                    "xn--exmple-cua.com"):
            self.assertIn("lookalike_from", self.analyze(f"Billing <billing@{dom}>"), dom)

    def test_not_lookalikes(self):
        for dom in ("example.com", "mail.example.com", "gmail.com", "sample.org", "wikipedia.org"):
            self.assertNotIn("lookalike_from", self.analyze(f"Someone <someone@{dom}>"), dom)

    def test_own_domain_spoof_needs_failed_checks(self):
        self.assertEqual(self.analyze("CEO <ceo@example.com>", symbols={"R_SPF_FAIL"}).get("own_domain_spoof"), "high")
        self.assertEqual(self.analyze("CEO <ceo@example.com>", symbols={"DMARC_POLICY_REJECT"}).get("own_domain_spoof"), "high")
        self.assertNotIn("own_domain_spoof", self.analyze("CEO <ceo@example.com>", symbols={"R_SPF_FAIL", "R_DKIM_ALLOW"}))
        self.assertNotIn("own_domain_spoof", self.analyze("CEO <ceo@example.com>", symbols={"DMARC_POLICY_ALLOW"}))

    def test_vip_name(self):
        self.assertEqual(self.analyze("Jane Smith <jsmith.ceo@gmail.com>").get("vip_name_external"), "high")
        self.assertEqual(self.analyze('"Smith, Jane (CEO)" <x@evil.example>').get("vip_name_external"), "high")
        self.assertEqual(self.analyze("=?utf-8?q?Jane_Sm=C3=AFth?= <x@evil.example>").get("vip_name_external"), "high")
        self.assertNotIn("vip_name_external", self.analyze("Jane Smith <jane@example.com>"))
        self.assertNotIn("vip_name_external", self.analyze("Jane Doe <jane@other.example>"))

    def test_address_in_display_name(self):
        self.assertEqual(self.analyze('"ceo@example.com" <x@evil.example>').get("display_name_address"), "high")
        self.assertEqual(self.analyze('"ceo@example.com" <x@service.example>', symbols={"DMARC_POLICY_ALLOW"})
                         .get("display_name_address"), "medium")

    def test_reply_to_freemail(self):
        found = self.analyze("Jane Smith <jane@partner.example>", reply_to="jane.smith.ceo@gmail.com")
        self.assertIn("reply_to_freemail", found)


class Verdicts(unittest.TestCase):
    def test_order(self):
        c = cfg()
        self.assertEqual(verdict.decide(rspamd(20, "reject", {"CLAM_VIRUS"}), [], [], c).label, "quarantine:virus")
        self.assertEqual(verdict.decide(rspamd(20, "reject"), [], [], c).label, "quarantine:spam")
        self.assertEqual(verdict.decide(rspamd(7, "add header"), [], [], c).label, "deliver+tag")
        self.assertEqual(verdict.decide(rspamd(1), [], [], c).label, "deliver")
        high = [impostor.Finding("vip_name_external", "high", "x")]
        self.assertEqual(verdict.decide(rspamd(1), high, [], c).label, "quarantine:impostor")
        medium = [impostor.Finding("lookalike_from", "medium", "x")]
        self.assertEqual(verdict.decide(rspamd(1), medium, [], c).label, "deliver+warn")

    def test_scanner_failure(self):
        self.assertEqual(verdict.decide(rspamd(1, symbols={"CLAM_VIRUS_FAIL"}), [], [], cfg()).action, "defer")
        v = verdict.decide(rspamd(1, symbols={"CLAM_VIRUS_FAIL"}), [], [], cfg(fail_mode="open"))
        self.assertEqual(v.label, "deliver+unscanned")

    def test_observe_mode(self):
        c = cfg(quarantine_categories=["virus", "phish", "impostor"])
        self.assertEqual(verdict.decide(rspamd(30, "reject"), [], [], c).label, "deliver+observe-spam+tag")
        self.assertEqual(verdict.decide(rspamd(30, "reject", {"CLAM_VIRUS"}), [], [], c).label, "quarantine:virus")

    def test_allow_list_needs_proof(self):
        c = cfg()
        hit = [{"kind": "allow", "pattern": "partner.example", "scope": "everyone", "via": "from"}]
        self.assertEqual(verdict.decide(rspamd(20, "reject"), [], hit, c).label, "quarantine:spam")
        self.assertEqual(verdict.decide(rspamd(20, "reject", {"DMARC_POLICY_ALLOW"}), [], hit, c).label, "deliver")
        self.assertEqual(verdict.decide(rspamd(20, "reject", {"DMARC_POLICY_ALLOW", "CLAM_VIRUS"}), [], hit, c).label,
                         "quarantine:virus")


class Headers(unittest.TestCase):
    RAW = b"Received: from a\r\n by b\r\nX-Spamd-Result: forged\r\nSubject: hi\r\n\r\nbody\r\nX-Spamd-Result: in body\r\n"

    def test_edit_keeps_body(self):
        out = headers.edit(self.RAW, add=[("X-Tidegate-Verdict", "deliver")], remove={"x-spamd-result"})
        self.assertTrue(out.startswith(b"X-Tidegate-Verdict: deliver\r\nReceived: from a\r\n by b\r\n"))
        self.assertNotIn(b"forged", out)
        self.assertTrue(out.endswith(b"\r\n\r\nbody\r\nX-Spamd-Result: in body\r\n"))

    def test_unicode_value(self):
        out = headers.edit(b"Subject: x\n\nb", add=[("X-Tidegate-Warning", "Ünïcode name")])
        self.assertIn(b"=?utf-8?", out.split(b"\n")[0])


class Summary(unittest.TestCase):
    HEAD = b"From: Ann <ann@b.example>\nReply-To: r@b.example\nSubject: photos\n of us\nMessage-ID: <1@b.example>\n"

    def test_reads_headers_only(self):
        info = mail_filter.summary(self.HEAD + b"\nSubject: not this one\n")
        self.assertEqual((info["from_raw"], info["reply_to"], info["message_id"]),
                         ("Ann <ann@b.example>", "r@b.example", "<1@b.example>"))
        self.assertNotIn("not this", info["subject"])
        self.assertEqual(mail_filter.summary(self.HEAD)["reply_to"], "r@b.example")    # no body at all

    def test_memory_does_not_grow_with_the_body(self):
        raw = self.HEAD + b"\n" + b"QUJD" * 19 * 100_000
        tracemalloc.start()
        try:
            mail_filter.summary(raw)
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        self.assertLess(peak, 2 * len(raw))


class Links(unittest.TestCase):
    def test_sign_verify(self):
        key = b"k" * 40
        tok = links.sign(key, "release", [7, "bob@example.com"], days=1)
        self.assertEqual(links.verify(key, tok, "release"), [7, "bob@example.com"])
        self.assertIsNone(links.verify(key, tok, "user"))
        self.assertIsNone(links.verify(b"x" * 40, tok, "release"))
        self.assertIsNone(links.verify(key, tok, "release", now=time.time() + 3 * 86400))
        self.assertIsNone(links.verify(key, tok[:-2] + "AA", "release"))


class StoreTests(unittest.TestCase):
    def test_quarantine_and_claim(self):
        with tempfile.TemporaryDirectory() as d:
            st = Store(d)
            qid = st.quarantine_add(b"Subject: x\n\nbody", sender="a@b.example", recipient="bob@example.com",
                                    category="spam", reasons=["r"], symbols=[])
            item = st.quarantine_get(qid)
            self.assertEqual(st.read_raw(item), b"Subject: x\n\nbody")
            self.assertTrue(st.claim(qid, "test"))
            self.assertFalse(st.claim(qid, "test"))

    @staticmethod
    def files(st):
        return [name for _, _, names in os.walk(st.qdir) for name in names]

    def test_text_that_is_not_utf8_can_be_held(self):
        subject = impostor.decode("=?utf-7?q?+2AA-?= report")
        subject.encode("utf-8")
        with tempfile.TemporaryDirectory() as d:
            st = Store(d)
            qid = st.quarantine_add(b"x", sender="a\udcff@b.example", recipient="bob@example.com", subject="\ud800",
                                    category="spam", reasons=["\udcff"], symbols=[])
            self.assertEqual(st.quarantine_get(qid)["status"], "held")
            st.log_message(verdict="deliver", subject="\ud800", reasons=["ok"])

    def test_failed_index_write_leaves_no_file(self):
        with tempfile.TemporaryDirectory() as d:
            st = Store(d)
            for _ in range(3):
                with self.assertRaises(Exception):
                    st.quarantine_add(b"x", sender="a@b.example", recipient=None, category="spam")   # recipient is NOT NULL
            self.assertEqual(self.files(st), [])

    def test_cleanup_removes_unlisted_files_only_when_old(self):
        now = time.time()
        with tempfile.TemporaryDirectory() as d:
            st = Store(d)
            held = st.quarantine_get(st.quarantine_add(b"held", recipient="bob@example.com", category="spam"))
            old, new = st._write_file(b"old"), st._write_file(b"new")
            for path, days in ((held["path"], 40), (old, 40), (new, 2)):    # the held one is listed as new: the index decides
                os.utime(os.path.join(st.qdir, path), (now - days * 86400,) * 2)
            self.assertEqual(st.cleanup(30, 30, now), (1, 0))
            self.assertEqual(sorted(self.files(st)), sorted(os.path.basename(p) for p in (held["path"], new)))

    def test_patterns(self):
        self.assertTrue(pattern_matches("example.org", "a@example.org"))
        self.assertFalse(pattern_matches("example.org", "a@sub.example.org"))
        self.assertTrue(pattern_matches("*.example.org", "a@sub.example.org"))
        self.assertTrue(pattern_matches("a@example.org", "A@Example.org"))


class Banner(unittest.TestCase):
    def test_plain_and_html(self):
        raw = (b"From: a@b.example\nSubject: s\nMIME-Version: 1.0\nContent-Type: multipart/alternative; boundary=X\n\n"
               b"--X\nContent-Type: text/plain\n\nhello\n--X\nContent-Type: text/html\n\n<html><body><p>hello</p></body></html>\n--X--\n")
        out = banner.add(raw, ["The From domain looks like example.com"])
        self.assertIn(b"impostor", out)
        self.assertIsNone(banner.add(b"Content-Type: multipart/signed; boundary=Y\n\n--Y--\n", ["x"]))


class PlainResult(unittest.TestCase):
    def test_every_verdict_reads_as_words(self):
        for stored, words in {"deliver": "Delivered", "deliver+warn": "Delivered: with a warning",
                              "deliver+tag+warn": "Delivered: tagged as possible spam, with a warning",
                              "deliver+observe-spam+tag": "Delivered: would be held as Spam, tagged as possible spam",
                              "deliver+unscanned": "Delivered: not scanned", "quarantine:impostor": "Held: Possible impostor",
                              "defer": "Waiting: a scanner did not answer"}.items():
            self.assertEqual(web.plain_result(stored), words)


if __name__ == "__main__":
    unittest.main()
