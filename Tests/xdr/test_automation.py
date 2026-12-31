import json, os, sys, unittest
from datetime import date, timedelta
ROOT = os.path.join(os.path.dirname(__file__), "../../Resources/stack/xdr"); sys.path.insert(0, ROOT)
from automation import *; from audit import *; from correlate import *; from intel import Intel
BOOKS = json.load(open(ROOT + "/detections/playbooks.json")); SEQ = json.load(open(ROOT + "/detections/sequences.json"))
def incident(alerts, known=None):
    c = Correlator(SEQ); c.intel = Intel(); c.intel.known = known or {}
    for n, (level, agent, extra) in enumerate(alerts):
        a = {"timestamp": f"2026-12-01T10:{n:02d}:00.000+0000", "agent": {"id": agent, "name": "pc" + agent}, "data": extra.get("data", {}), "syscheck": extra.get("fim", {}),
             "rule": {"id": str(level), "level": level, "description": "x", "groups": extra.get("groups", []), "mitre": {"id": extra.get("tech", []), "tactic": extra.get("tac", [])}}}
        c.add(str(n), a)
    return next(iter(c.incidents.values()))
def acts(i): return [(p["id"], h, t) for p, _, h, _, t, _ in propose(i, BOOKS)]
class T(unittest.TestCase):
    def test_bad_address_on_a_harmless_event(self):
        i = incident([(3, "001", {"data": {"dstip": "9.9.9.9"}})], {("address", "9.9.9.9"): ("me", "")})
        self.assertTrue(i.open); self.assertEqual(acts(i), [("block-bad-address", "pc001", "9.9.9.9")]); self.assertIn("me", json.dumps(i.reasons))
    def test_bad_file(self):
        i = incident([(5, "001", {"fim": {"path": "/tmp/a", "sha256_after": "a" * 64}})], {("hash", "a" * 64): ("me", "")})
        self.assertEqual(acts(i), [("quarantine-bad-file", "pc001", "a" * 64 + ":/tmp/a")])
    def test_guessing_needs_several_and_a_public_address(self):
        g = lambda ip, n: incident([(10, "001", {"data": {"srcip": ip}, "tech": ["T1110.001"]})] * n)
        self.assertEqual(acts(g("9.9.9.9", 6)), [("block-guessing", "pc001", "9.9.9.9")]); self.assertEqual(acts(g("9.9.9.9", 3)), []); self.assertEqual(acts(g("192.168.1.5", 6)), [])
    def test_isolate_only_when_critical_with_pattern(self):
        bad = [(12, "001", {"tac": ["Credential Access"], "tech": ["T1003"]}), (12, "002", {"tac": ["Lateral Movement"], "data": {"srcip": "9.9.9.9"}})]
        i = incident(bad[:1]); self.assertEqual(acts(i), [])
        i = incident([(12, "001", {"tac": ["Credential Access"], "data": {"srcip": "9.9.9.9"}}), bad[1]]); self.assertEqual({(a, h) for a, h, _ in acts(i)}, {("isolate-attacked", "pc001"), ("isolate-attacked", "pc002")})
    def test_server_itself_is_never_touched(self): self.assertEqual(acts(incident([(3, "000", {"data": {"dstip": "9.9.9.9"}})], {("address", "9.9.9.9"): ("me", "")})), [])
    def test_allowed_and_automatic(self):
        class Index:
            made = []
            def call(self, method, path, body=None, missing_ok=False):
                if "playbooks" in path: return {"_source": {"details": {"block-guessing": "auto"}}}
                key = path.split("/")[3]
                if key in [k for k, _ in self.made]: raise RuntimeError("PUT 409 conflict")
                self.made.append((key, body))
        i = incident([(10, "001", {"data": {"srcip": "9.9.9.9"}, "tech": ["T1110.001"]})] * 6, {("address", "9.9.9.9"): ("me", "")}); ix = Index(); a = Automation(ix, None, BOOKS)
        a.suggest([i], {("address", "9.9.9.9")}); self.assertEqual(ix.made, [])
        a.suggest([i]); self.assertEqual([(d["playbook"], d["status"]) for _, d in ix.made], [("block-guessing", "approved")])
    def test_failed_undo_can_be_repeated(self):
        doc = {"action": "quarantine", "undo": True, "status": "running", "agent": "001", "host": "pc", "target": "x", "incident": "i", "decided_by": "me", "updated": "2026-12-01T00:00:00+00:00"}; ids = []
        class Index:
            def call(self, method, path, body=None, **k):
                if "_search" in path: ids.append(body["query"]["bool"]["filter"][0]["term"]["data.pingfence.id"]); return {"hits": {"hits": []}}
                doc.update(body["doc"])
        a = Automation(Index(), None, BOOKS); hit = {"_id": "k", "_seq_no": 1, "_primary_term": 1, "_source": doc}
        a.work_on(hit); self.assertEqual((doc["status"], doc["undo"], doc["attempts"]), ("done", False, 1)); self.assertIn("Undo failed", doc["message"])
        doc.update(undo=True, status="running", updated="2026-12-01T00:00:00+00:00"); a.work_on(hit); self.assertNotEqual(ids[0], ids[1])
    def test_audit_chain(self):
        log, prev = [], ""
        for n in range(1, 5):
            e = {"seq": n, "time": "t", "actor": "a", "action": "b", "target": "c", "details": "d", "prev": prev}; e["hash"] = prev = checksum(e); log.append(e)
        self.assertIsNone(verify(log, 4, log[3]["hash"])); self.assertIn("missing", verify(log[:1] + log[2:])); self.assertIn("removed", verify(log[:3], 4, log[3]["hash"]))
        self.assertIn("changed", verify([dict(log[0], target="other")] + log[1:])); redone = [dict(log[0], target="z")]; redone[0]["hash"] = checksum(redone[0]); self.assertIn("rewritten", verify(redone, 1, log[0]["hash"]))
    def test_silent_source(self):
        t = date(2026, 12, 20); full = {(t - timedelta(days=d)).isoformat(): 9 for d in range(2, 9)}; b = {("pc", "auth.log"): full, ("pc", "ok"): dict(full, **{t.isoformat(): 1}), ("gone", "x"): full, ("pc", "sca"): full, ("pc", "rare"): {"2026-12-15": 9}}
        new, now = silent_sources(b, t, set(), {"pc"}); self.assertEqual(new, {'["pc", "auth.log"]'}); self.assertEqual(silent_sources(b, t, now, {"pc"})[0], set())
unittest.main(verbosity=0)
