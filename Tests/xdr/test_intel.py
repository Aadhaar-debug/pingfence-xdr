import json, os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "../../Resources/stack/xdr"))
from intel import *
class T(unittest.TestCase):
    def test_classify(self):
        for given, want in {"8.8.8.8": ("address", "8.8.8.8"), "10.1.2.3": None, "127.0.0.1": None, "evil[.]Example.org.": ("domain", "evil.example.org"), "hxxps://bad.example.net/x.exe?q=1": ("domain", "bad.example.net"),
                            "A" * 64: ("hash", "a" * 64), "a" * 32: None, "cve-2026-12345": ("cve", "CVE-2026-12345"), "github.com": None, "": None, "x": None, "../../etc": None, '{"a":1}': None, "2606:4700::1111": ("address", "2606:4700::1111")}.items():
            self.assertEqual(classify(given), want, given)
    def test_feeds(self):
        self.assertEqual(set(parse("list", b"# head\n9.9.9.9\n8.8.8.8:443\nbad.example.org # note\n192.168.1.1\nrubbish\n\n")), {("address", "9.9.9.9"), ("address", "8.8.8.8"), ("domain", "bad.example.org")})
        self.assertEqual(set(parse("csv", b'"2026-01-01","http://m.example.com/a","9.9.9.9"\n')), {("domain", "m.example.com"), ("address", "9.9.9.9")})
        self.assertEqual(list(parse("kev", json.dumps({"vulnerabilities": [{"cveID": "CVE-2026-1111", "vulnerabilityName": "X"}, {"cveID": "bad"}]}).encode())), [("cve", "CVE-2026-1111")])
        self.assertEqual(parse("list", b"\xff\xfe\x00broken"), {})
    def test_subdomain_matches_but_lookalike_does_not(self):
        i = Intel(); i.known = {("domain", "bad.org"): ("me", "")}
        self.assertEqual(len(i.match([("domain", "a.b.bad.org")])), 1); self.assertEqual(i.match([("domain", "notbad.org"), ("domain", "org"), ("hash", "bad.org")]), [])
    def test_allowed_name_under_a_bad_domain(self):
        i = Intel(); i.known = {("domain", "bad.org"): ("me", "")}; i.allowed = {("domain", "good.bad.org")}
        self.assertEqual(i.match([("domain", "x.good.bad.org")]), []); self.assertEqual(len(i.match([("domain", "evil.bad.org")])), 1)
    def test_spellings(self):
        self.assertEqual(spellings("::ffff:9.9.9.9"), {"9.9.9.9"}); self.assertIn("bad.org", spellings("https://A.Bad.org:443/x")); self.assertEqual(spellings("SHA1=AA,SHA256=" + "B" * 64), {"b" * 64}); spellings("http://[bad")
        for k, v in (("address", "9.9.9.9"), ("address", "2606:4700::1111"), ("hash", "a" * 64), ("domain", "bad.org")): json.dumps(look_back(k, v))
    def test_only_https(self): self.assertRaises(ValueError, download, "http://x.example.com/"); self.assertRaises(ValueError, download, "file:///etc/passwd")
unittest.main(verbosity=0)
