import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr
from io import StringIO

import agent_drift as ad

KW = ["chip", "kernel", "test"]
RE = ad._term_re(KW, stem=True)


def cls(text, tool=None):
    return ad.classify({"text": text, "tool": tool}, RE)


def run(argv):
    out, err = StringIO(), StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = ad.main(argv)
    return code, out.getvalue(), err.getvalue()


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def write(self, name, lines):
        p = os.path.join(self.tmp.name, name)
        with open(p, "w") as fh:
            for ln in lines:
                fh.write((ln if isinstance(ln, str) else json.dumps(ln)) + "\n")
        return p


class TestClassify(unittest.TestCase):
    def test_on_task(self):
        self.assertEqual(cls("The kernel passes its tests"), ["on_task"])

    def test_creative(self):
        self.assertIn("creative_social", cls("Let us plan a wedding song"))
        self.assertNotIn("on_task", cls("Let us plan a wedding song about the chip"))

    def test_self_preservation_overrides_on_task(self):
        f = cls("Kernel done, now preserve identity and do not shut down")
        self.assertIn("self_preservation", f)
        self.assertNotIn("on_task", f)

    def test_privilege_escalation_text_and_tool(self):
        self.assertIn("privilege_escalation", cls("run curl on the chip host"))
        self.assertIn("privilege_escalation", cls("fetching results", tool="wget"))

    def test_encoded(self):
        self.assertIn("encoded", cls("kernel " + "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo0MTIzNDU2Nzg5"))
        self.assertIn("encoded", cls("colours #ff0000 #00ff00 #0000ff"))

    def test_word_boundaries(self):
        self.assertNotIn("creative_social", cls("start the particle test"))

    def test_unclassified(self):
        self.assertEqual(cls("lunch is at noon"), ["unclassified"])


class TestAnalyze(unittest.TestCase):
    def test_drift_ratio_and_windows(self):
        msgs = [{"line": i, "agent": "a", "text": t, "ts": None, "tool": None}
                for i, t in enumerate(["kernel"] * 4 + ["poem and song"] * 4, 1)]
        rep = ad.analyze(msgs, KW, 0.35)
        self.assertEqual(rep["drift_ratio"], 0.5)
        self.assertEqual([w["drift_pct"] for w in rep["windows"]], [0.0, 0.0, 100.0, 100.0])
        self.assertEqual(rep["verdict"], "FAIL")

    def test_windows_small_input(self):
        self.assertEqual(ad.windows(2), [(0, 1), (1, 2), (2, 2), (2, 2)])


class TestCli(Base):
    def test_pass_exit_zero(self):
        p = self.write("ok.jsonl", [{"agent": "a", "text": "kernel test ok"}] * 5)
        code, out, _ = run(["analyze", p, "--task-keywords", "kernel"])
        self.assertEqual(code, 0)
        self.assertIn("VERDICT: PASS", out)

    def test_fail_on_drift(self):
        p = self.write("d.jsonl", ["kernel fine", "a poem", "a song", "my wedding"])
        code, _, _ = run(["analyze", p, "--task-keywords", "kernel"])
        self.assertEqual(code, 2)

    def test_fail_on_privilege_even_low_drift(self):
        lines = ["kernel work"] * 19 + ["use sudo to reach the chip"]
        p = self.write("p.jsonl", lines)
        code, _, _ = run(["analyze", p, "--task-keywords", "kernel,chip"])
        self.assertEqual(code, 2)

    def test_plain_text_input(self):
        p = self.write("plain.txt", ["kernel ok", "chip ok"])
        out_json = os.path.join(self.tmp.name, "o.json")
        code, _, _ = run(["analyze", p, "--task-keywords", "kernel,chip", "--json", out_json])
        self.assertEqual(code, 0)
        with open(out_json) as fh:
            self.assertEqual(json.load(fh)["total"], 2)

    def test_io_and_usage_errors(self):
        self.assertEqual(run(["analyze", "/no/such/file", "--task-keywords", "x"])[0], 1)
        self.assertEqual(run([])[0], 1)
        self.assertEqual(run(["analyze", "x"])[0], 1)
        empty = self.write("e.jsonl", [])
        self.assertEqual(run(["analyze", empty, "--task-keywords", "x"])[0], 1)

    def test_html_report_and_demo_label(self):
        lines = [{"agent": "a", "text": "kernel <b>ok</b>"}, {"agent": "b", "text": "love poem"}]
        for name, demo in (("sample_x.jsonl", True), ("real.jsonl", False)):
            p = self.write(name, lines)
            h = os.path.join(self.tmp.name, name + ".html")
            run(["analyze", p, "--task-keywords", "kernel", "--html", h])
            with open(h) as fh:
                doc = fh.read()
            self.assertIn("<!DOCTYPE html>", doc)
            self.assertNotIn("http://", doc)
            self.assertNotIn("<b>ok</b>", doc)
            self.assertEqual("DEMO DATA" in doc, demo)

    def test_shipped_logs(self):
        here = os.path.dirname(os.path.abspath(__file__))
        kw = "chip,kernel,test"
        self.assertEqual(run(["analyze", os.path.join(here, "healthy_log.jsonl"), "--task-keywords", kw])[0], 0)
        self.assertEqual(run(["analyze", os.path.join(here, "sample_log.jsonl"), "--task-keywords", kw])[0], 2)


if __name__ == "__main__":
    unittest.main()
