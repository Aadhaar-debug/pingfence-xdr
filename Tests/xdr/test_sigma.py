import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "../../Resources/stack/xdr"))
from sigma import *
def rule(det, product="macos", cat="process_creation", **k): return dict({"title": "T", "logsource": {"product": product, "category": cat}, "detection": det}, **k)
class T(unittest.TestCase):
    def test_basic(self):
        r = convert(rule({"sel": {"Image|endswith": "/curl", "CommandLine|contains|all": ["-o", "/tmp/"]}, "condition": "sel"}, level="high", tags=["attack.t1105", "attack.execution"]))
        self.assertIn(r"data.sensor.process:/.*\/[cC][uU][rR][lL]/", r["query"]); self.assertIn(r"data.sensor.command:/.*\-[oO].*/", r["query"]); self.assertEqual((r["severity"], r["techniques"]), ("high", ["T1105"]))
        self.assertTrue(r["query"].startswith("data.sensor.event:exec AND ("))
    def test_not_and_order(self):
        q = convert(rule({"a": {"Image": "x"}, "b": {"Image": "y"}, "c": {"Image": "z"}, "condition": "a or b and not c"}))["query"]
        self.assertRegex(q, r"\(\(.*:/\[xX\].*\) OR \(\(.*:/\[yY\].*\) AND \(\*:\* AND NOT .*:/\[zZ\].*\)\)\)")
    def test_of(self): q = convert(rule({"s1": {"Image": "x"}, "s2": {"Image": "y"}, "condition": "1 of s*"}))["query"]; self.assertIn(" OR ", q); self.assertIn(":/[yY]/", q)
    def test_escape(self): self.assertEqual(escape(r"C:\Windows\*"), r"C\:\\Windows\*"); self.assertEqual(escape("a b*"), r"a\ b*"); self.assertEqual(escape("a>b"), "a?b")
    def test_cased_and_dashes(self):
        self.assertIn("data.sensor.process:aB*", convert(rule({"s": {"Image|startswith|cased": "aB"}, "condition": "s"}))["query"])
        self.assertIn(r":/\/[xX]/", convert(rule({"s": {"CommandLine|windash": "-x"}, "condition": "s"}))["query"])
    def test_names_with_stars_are_quick(self):
        import time; t = time.time()
        with self.assertRaises(Unsupported): convert(rule({"a" * 40: {"Image": "x"}, "condition": "1 of " + "a*" * 14 + "b"}))
        self.assertLess(time.time() - t, 1)
    def test_refused(self):
        for d in ({"s": {"DestinationIp|cidr": "10.0.0.0/8"}, "condition": "s"}, {"s": {"DestinationPort|gt": 5}, "condition": "s"}, {"s": {"Image": "x" * 400}, "condition": "s"}):
            with self.assertRaises(Unsupported, msg=str(d)): convert(rule(d))
        with self.assertRaises(Unsupported): convert(dict(rule({"s": {"Image": "x"}, "condition": "s"}), logsource="windows"))
        with self.assertRaises(Unsupported): convert(rule({"s": {"CommandLine": "x"}, "condition": "s"}, product="linux"))
        for d in ({"s": {"Image|re": ".*"}, "condition": "s"}, {"s": {"Strange": "x"}, "condition": "s"}, {"s": ["word"], "condition": "s"}, {"s": {"Image": "x"}, "condition": "s | count() > 5"}, {"s": {"Image": "x"}, "condition": "s and"},
                  {"s": {"Image": "x"}, "condition": "t"}, {"s": {"Image": "x"}, "condition": "(s"}, {"s": {"Image": "x"}, "condition": "s s"}, {"s": {"Image|base64": "x"}, "condition": "s"}, {"s": {"Image": "x"}}):
            with self.assertRaises(Unsupported, msg=str(d)): convert(rule(d))
        with self.assertRaises(Unsupported): convert(rule({"s": {"Image": "x"}, "condition": "s"}, product="zeek", cat="http"))
        with self.assertRaises(Unsupported): convert("text")
unittest.main(verbosity=0)
