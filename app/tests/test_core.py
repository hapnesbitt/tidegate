"""Unit tests: python3 -m unittest discover -s app/tests (inside the image: see tests/lab/run.sh)."""
import email
import email.policy
import os
import re
import tempfile
import time
import tracemalloc
import unittest
from types import SimpleNamespace
from unittest import mock

from tidegate import banner, digest, filter as mail_filter, headers, impostor, links, render_postfix, rspamd as rspamd_api, scheduler, starter, verdict, web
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

    def test_someone_elses_dkim_signature_does_not_vouch_for_you(self):
        def analyze(signed_by, envelope="example.com", symbols=("R_SPF_SOFTFAIL", "R_DKIM_ALLOW"), frm="CEO <ceo@example.com>"):
            return {f.code: f.severity for f in impostor.analyze(from_header=frm, reply_to=None, symbols=symbols,
                                                                 own_domains=["example.com"], envelope_domain=envelope,
                                                                 dkim_domains=signed_by)}
        self.assertEqual(analyze(["evil.example"]), {"own_domain_unproven": "medium"})      # a warning, never held
        self.assertEqual(analyze(["example.com"]), {})                                      # forwarded, your signature intact
        self.assertEqual(analyze(["fwd.example", "mail.example.com"]), {})
        self.assertEqual(analyze(["lists.example"], envelope="lists.example"), {})          # through a mailing list
        self.assertEqual(analyze(["lists.example"], symbols=("R_SPF_ALLOW", "R_DKIM_ALLOW")), {})
        self.assertEqual(analyze(["mailer.example"], symbols=("R_SPF_FAIL", "R_DKIM_ALLOW", "DMARC_POLICY_ALLOW")), {})
        self.assertEqual(analyze(["other.example"], frm="Ann <ann@other.example>"), {})
        self.assertEqual(analyze([]), {})       # Rspamd named no domain: as before
        self.assertEqual(rspamd_api.dkim_domains({"symbols": {"R_DKIM_ALLOW": {"options": ["Example.com:s=k1", "b.example:s=2"]}}}),
                         ["example.com", "b.example"])
        self.assertEqual(rspamd_api.dkim_domains({}), [])

    def test_from_lines_that_break_the_rules(self):
        """Mail programs still show these, so the checks must read them too."""
        for frm in ("Jane Smith, CEO <x@evil.example>", "Jane Smith (CEO), Example <x@evil.example>", '"Jane Smith <x@evil.example>',
                    "Jane Smith <<x@evil.example>>", "Jane [Smith] <x@evil.example>", "Jane Smith: <x@evil.example>",
                    "Jane Smith; <x@evil.example>", "J\u0430ne Smith <x@evil.example>", "Ja\u200bne Smith <x@evil.example>",
                    "Jane Smith"):
            self.assertEqual(self.analyze(frm).get("vip_name_external"), "high", frm)
        for frm in ("ceo@example.com <x@evil.example>", "Jane <ceo@example.com> <x@evil.example>"):
            self.assertEqual(self.analyze(frm, vips=()).get("display_name_address"), "high", frm)
        self.assertEqual(self.analyze("ceo@example.com <ceo@example.com>", symbols={"DMARC_POLICY_REJECT"}).get("own_domain_spoof"), "high")

    def test_every_from_line_counts(self):
        found = self.analyze(["News <n@other.example>", "CEO <ceo@example.com>"], symbols={"R_SPF_FAIL"})
        self.assertEqual((found.get("many_from"), found.get("own_domain_spoof")), ("medium", "high"))
        self.assertEqual(self.analyze(["News <n@other.example>", "n@other.example"]), {})       # the same sender twice
        info = mail_filter.summary(b"From: a@b.example\nSubject: x\nfrom: c@d.example\n\nFrom: body@b.example\n")
        self.assertEqual(info["from_all"], ["a@b.example", "c@d.example"])

    def test_names_in_other_scripts(self):
        self.assertIn("vip_name_external", self.analyze("\u0412\u0435\u0440\u0430 \u0418\u0432\u0430\u043d\u043e\u0432\u0430 <x@evil.example>",
                                                        vips=["\u0412\u0435\u0440\u0430 \u0418\u0432\u0430\u043d\u043e\u0432\u0430"]))
        self.assertEqual(self.analyze("\u0412\u0435\u0440\u0430 \u041f\u0435\u0442\u0440\u043e\u0432\u0430 <x@other.example>",
                                      vips=["\u0412\u0435\u0440\u0430 \u0418\u0432\u0430\u043d\u043e\u0432\u0430", "Jane Smith"]), {})
        raw = "From: J\u0430ne Smith <x@evil.example>\nSubject: \u041f\u0440\u0438\u0432\u0435\u0442\n\nx\n".encode()      # plain UTF-8, not encoded
        self.assertEqual(mail_filter.summary(raw)["subject"], "\u041f\u0440\u0438\u0432\u0435\u0442")
        self.assertIn("vip_name_external", self.analyze(mail_filter.summary(raw)["from_all"]))

    def test_ordinary_mail_has_no_findings(self):
        for frm, reply_to in {
                "ann@school.example": None, "<ann@school.example>": None, "ann@school.example (Ann Lee)": None,
                "ann@school.example <ann@school.example>": None, "Ann Lee <ann@school.example>": "ann@school.example <ann@school.example>",
                '"Lee, Ann" <ann@school.example>': None, "Lee, Ann <ann@school.example>": None, "Ann [Office] <ann@school.example>": None,
                '"a b"@school.example': None, "o'neil@school.example": None, "j\u00f6rg@school.example": None,
                "Ann Lee via Parents <parents@lists.example>": "Parents <parents@lists.example>",          # mailing lists
                "Smith, Tom via Parents <parents@lists.example>": "tom@home.example",
                "bob@example.com": None, "Bob <bob@example.com>": "parents@lists.example",                    # own people, through a list
                "=?utf-8?q?M=C3=BCller=2C_J=C3=B6rg?= <j@firma.example>": None, "M\u00fcller, J\u00f6rg <j@firma.example>": None,
                "=?iso-2022-jp?b?GyRCOzNFRBsoQg==?= <y@kaisha.example>": None, "\u5c71\u7530 \u592a\u90ce <y@kaisha.example>": None,
                "\u0418\u0432\u0430\u043d \u041f\u0435\u0442\u0440\u043e\u0432 <ivan@firma.example>": None,
                "MAILER-DAEMON@mx.example (Mail Delivery System)": None, "MAILER-DAEMON (Mail Delivery System)": None, "root": None,
                "Team: ann@school.example;": None, "": None}.items():
            # What a mailing list or a forwarder leaves of SPF and DKIM must not matter for other people's domains.
            for symbols in ((), ("R_SPF_FAIL",), ("R_SPF_ALLOW", "R_DKIM_REJECT", "DMARC_NA"), ("DMARC_POLICY_SOFTFAIL",)):
                if "example.com" in frm and symbols and symbols != ("R_SPF_ALLOW", "R_DKIM_REJECT", "DMARC_NA"):
                    continue
                self.assertEqual(self.analyze(frm, reply_to, symbols), {}, (frm, symbols))

    def test_a_very_long_name_is_read_quickly(self):
        start = time.time()
        self.analyze("a" * 100_000 + " <x@evil.example>")
        self.assertLess(time.time() - start, 2)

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


class Digests(unittest.TestCase):
    """Every held item is listed once, whatever happened to the digest before it."""
    KEY = b"k" * 40

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.st, self.sent, self.down = Store(folder.name), [], set()
        self.cfg = cfg()
        self.cfg.digest.sender, self.cfg.digest.public_url = "Q <q@example.com>", "https://q.example.com"
        now, _, *rest = digest.run.__defaults__
        for patch in (mock.patch.object(digest.run, "__defaults__", (now, self.send, *rest)),
                      mock.patch("builtins.print")):
            patch.start()
            self.addCleanup(patch.stop)

    def send(self, raw, sender, recipients, host, port):
        if recipients[0] in self.down:
            raise ConnectionRefusedError
        text = email.message_from_bytes(raw, policy=email.policy.default).get_body(("plain",)).get_content()
        self.sent.append((recipients[0], re.findall(r"Subject: (\S+)", text)))

    def hold(self, recipient, subject, when):
        self.st.quarantine_add(b"x", recipient=recipient, subject=subject, category="spam", ts=int(when))

    def tick(self, when):
        scheduler.tick(self.cfg, self.st, self.KEY, when)

    @staticmethod
    def at(day, clock):
        return time.mktime(time.strptime(f"2026-{day} {clock}", "%Y-%m-%d %H:%M:%S"))

    def test_one_failure_stops_nobody_and_is_tried_again(self):
        for who in ("ann", "bob", "cat"):
            self.hold(f"{who}@example.com", who, self.at("12-28", "15:00:00"))
        self.down = {"bob@example.com"}
        self.tick(self.at("12-29", "08:00:10"))
        self.assertEqual([r for r, _ in self.sent], ["ann@example.com", "cat@example.com"])
        self.hold("ann@example.com", "later", self.at("12-29", "08:00:30"))
        self.down = set()
        self.tick(self.at("12-29", "08:01:10"))
        self.tick(self.at("12-29", "08:02:10"))
        self.assertEqual(self.sent[2:], [("bob@example.com", ["bob"])])      # and Ann gets no second digest today
        self.tick(self.at("12-30", "08:00:10"))
        self.assertEqual(self.sent[3:], [("ann@example.com", ["later"])])

    def test_a_sender_cannot_add_lines(self):
        item = {"id": 1, "ts": 0, "category": "spam", "sender": "a@b.example", "from_header": "Ann\r\nSubject: x <a@b.example>",
                "subject": "Invoice\nRelease: https://b.example/\u2028\x0b\x00more"}
        text = digest.build(self.cfg, self.KEY, "ann@example.com", [item]).get_body(("plain",)).get_content()
        starts = [line.split(":")[0] for line in text.splitlines()]
        self.assertEqual((starts.count("Release"), starts.count("Subject")), (1, 1))
        self.assertIn("Subject: Invoice Release: https://b.example/ more", text)

    def test_a_missed_day_is_made_up(self):
        self.down = {"bob@example.com"}
        self.hold("bob@example.com", "first", self.at("12-28", "15:00:00"))
        for minute in range(40):
            self.tick(self.at("12-29", f"08:{minute:02d}:10"))
        self.assertEqual(self.st.state_get("digest_slot:2026-12-29:08"), f"try {scheduler.MAX_TRIES}")
        self.down = set()
        self.hold("bob@example.com", "second", self.at("12-29", "15:00:00"))
        self.tick(self.at("12-30", "08:00:10"))
        self.assertEqual(self.sent, [("bob@example.com", ["second", "first"])])

    def test_items_held_just_after_a_digest_are_in_the_next(self):
        # The next digest runs later in its minute, or 25 hours on when the clocks go back.
        self.hold("ann@example.com", "a", self.at("10-30", "12:00:00"))
        self.tick(self.at("10-31", "08:00:05"))
        self.hold("ann@example.com", "gap", self.at("10-31", "08:00:20"))
        self.hold("ann@example.com", "same-second", self.at("10-31", "08:00:05"))
        self.tick(self.at("11-01", "08:00:50"))
        self.assertEqual(self.sent, [("ann@example.com", ["a"]), ("ann@example.com", ["gap", "same-second"])])
        self.tick(self.at("11-02", "08:00:50"))
        self.assertEqual(len(self.sent), 2)

    def test_a_store_from_the_older_version(self):
        self.st.state_set("digest_slot:2026-12-29:08", "running")            # that day's digests stopped half way
        self.st.state_set("digest:ann@example.com", str(self.at("12-29", "08:00:10") + 0.7))
        self.hold("ann@example.com", "seen", self.at("12-28", "15:00:00"))
        self.hold("bob@example.com", "missed", self.at("12-28", "15:00:00"))
        self.tick(self.at("12-29", "09:00:00"))
        self.assertEqual(self.sent, [("bob@example.com", ["missed"])])
        self.st.state_set("digest_slot:2026-12-30:08", "sent 4")             # a finished day stays finished
        self.hold("bob@example.com", "new", self.at("12-29", "15:00:00"))
        self.tick(self.at("12-30", "09:00:00"))
        self.assertEqual(len(self.sent), 1)


class Banner(unittest.TestCase):
    def test_plain_and_html(self):
        raw = (b"From: a@b.example\nSubject: s\nMIME-Version: 1.0\nContent-Type: multipart/alternative; boundary=X\n\n"
               b"--X\nContent-Type: text/plain\n\nhello\n--X\nContent-Type: text/html\n\n<html><body><p>hello</p></body></html>\n--X--\n")
        out = banner.add(raw, ["The From domain looks like example.com"])
        self.assertIn(b"impostor", out)
        self.assertIsNone(banner.add(b"Content-Type: multipart/signed; boundary=Y\n\n--Y--\n", ["x"]))


    def test_other_bytes_stay_as_they_were(self):
        long_id = b"<" + b"a" * 90 + b"@b.example>"
        head = (b"From: =?utf-8?q?J=C3=B6rg?= <a@b.example>\nIn-Reply-To: " + long_id + b"\nReferences: " + long_id + b"\n"
                b"List-Unsubscribe: <https://b.example/u?" + b"x" * 90 + b">\nSubject: Caf\xc3\xa9 " + b"word " * 30 + b"\n"
                b"MIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=X\n")
        file = (b"Content-Type: application/pdf\nContent-Transfer-Encoding: base64\n"
                b"Content-Disposition: attachment; filename*=UTF-8''" + b"%C3%A9" * 30 + b".pdf\n\n" + b"QUJD" * 19 + b"\nQUI=\n")
        raw = head + b"\n--X\nContent-Type: text/plain; charset=utf-8\n\nCaf\xc3\xa9\n--X\n" + file + b"--X--\n"
        out = banner.add(raw, ["w"]).replace(b"\r\n", b"\n")
        self.assertIn(b"impostor", out)
        for line in head.splitlines():
            self.assertIn(line, out)
        self.assertIn(file, out)
        text = email.message_from_bytes(out, policy=email.policy.default).get_body(("plain",)).get_content()
        self.assertTrue(text.endswith("Caf\u00e9\n"))

    def test_left_alone_when_a_change_would_do_damage(self):
        signed = (b"Content-Type: multipart/signed; boundary=S\n\n--S\nContent-Type: text/plain\n\nsigned\n--S\n"
                  b"Content-Type: application/pgp-signature\n\nSIG\n--S--\n")
        for raw in (b"Content-Type: text/plain\n\nCaf\xc3\xa9\n",                                   # 8-bit text, no charset named
                    b"Subject: x\n\nCaf\xc3\xa9\n",
                    b"Content-Type: text/plain; charset=no-such\n\nhi\n",
                    b"Content-Type: multipart/mixed; boundary=X\n\n--X\n" + signed + b"\n--X\nContent-Type: text/plain\n\nlist footer\n--X--\n"):
            self.assertIsNone(banner.add(raw, ["w"]), raw)

    def test_a_forwarded_message_is_not_changed(self):
        inner = b"Content-Type: message/rfc822\n\nFrom: z@z.example\nSubject: inner\n\noriginal text\n"
        out = banner.add(b"Content-Type: multipart/mixed; boundary=X\n\n--X\n" + inner + b"--X\nContent-Type: text/plain\n\nsee attached\n--X--\n", ["w"])
        self.assertIn(inner, out.replace(b"\r\n", b"\n"))
        self.assertIn(b"impostor", out)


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
