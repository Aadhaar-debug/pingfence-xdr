"""The engine loop against a stand-in indexer and server: odd alerts, outages and restarts."""
import os, sys, tempfile, unittest, json
from datetime import datetime, timedelta, timezone
os.environ["DATA_DIR"] = tempfile.mkdtemp(); sys.path.insert(0, os.path.join(os.path.dirname(__file__), "../../Resources/stack/xdr"))
import engine; from engine import *
def alert(i, ago=60, level=12, agent="001", **k):
    a = {"timestamp": (now() - timedelta(seconds=ago)).strftime("%Y-%m-%dT%H:%M:%S.000+0000"), "agent": {"id": agent, "name": "pc"}, "rule": {"id": str(level), "level": level, "description": "x", "groups": []}, "data": {}}
    a.update(k); return {"_id": i, "_source": a}
class Ix:
    def __init__(self): self.alerts, self.docs, self.calls, self.detections = [], {}, [], []
    def pages(self, index, query, sort, size=0, source=None):
        if index == "wazuh-alerts-*":
            since = query["range"]["timestamp"]["gte"]; self.since = since
            return iter(sorted(self.alerts, key=lambda h: str(h["_source"].get("timestamp"))))
        return iter(self.detections if index == "pingfence-detections" else [])
    def call(self, m, p, body=None, missing_ok=False):
        self.calls.append((m, p, body))
        if "wazuh-alerts" in p: return {"aggregations": {"a": {"buckets": [{"key": "001", "s": {"hits": {"hits": [alert("d", 5)]}}}]}}} if self.detections else {"hits": {"hits": []}}
        return {"hits": {"hits": [], "total": {"value": 0}}, "aggregations": {"m": {"value": 0}, "a": {"doc_count": 0}}}
    def bulk(self, lines):
        for head, doc in zip(lines[::2], lines[1::2]):
            h = next(iter(head.values())); assert len(h["_id"].encode()) <= 512, "id is too long"; self.docs[h["_id"]] = doc
class Api:
    down, sent = False, []
    def events(self, items):
        if self.down: raise RuntimeError("down")
        self.sent = self.sent + items
    def call(self, *a, **k): return {"data": {"affected_items": []}}
def fresh():
    try: os.remove(os.environ["DATA_DIR"] + "/state.json")
    except FileNotFoundError: pass
    return Engine(Ix(), Api())
def go(e): e.next = {}; e.cycle()
incidents = lambda e: [k for k in e.ix.docs if k.startswith("INC-")]
class T(unittest.TestCase):
    def test_one_odd_alert_does_not_stop_the_rest(self):
        e = fresh(); e.ix.alerts = [alert("a", 90, timestamp="yesterday"), alert("b", 80, data={"pingfence": [{"kind": "fix"}]}), {"_id": "c", "_source": {}}, alert("d", 70, rule=5), alert("e", 5)]
        go(e); self.assertTrue(incidents(e)); at = e.cursor; go(e); self.assertEqual(at, e.cursor)
    def test_very_long_user_name(self):
        e = fresh(); e.ix.alerts = [alert("a", data={"srcuser": "ü" * 900})]; go(e); self.assertTrue(any(k.startswith("user:") for k in e.ix.docs))
    def test_wrong_clock_does_not_hide_later_alerts(self):
        e = fresh(); e.ix.alerts = [alert("future", -2 * 86400)]; go(e); self.assertLess(parse_time(e.cursor), now() + timedelta(seconds=5))
        e.ix.alerts.append(alert("b", 5, rule={"id": "9", "level": 15, "description": "real", "groups": []})); n = e.correlator; go(e); self.assertIn("real", json.dumps(list(e.ix.docs.values())))
    def test_late_alerts_are_found(self):
        e = fresh(); e.ix.alerts = [alert("a", 5)]; go(e); go(e); self.assertGreater(parse_time(e.cursor) - datetime.fromisoformat(e.ix.since), timedelta(hours=1))
    def test_detection_is_reported_after_an_outage(self):
        e = fresh(); e.ix.detections = [{"_id": "x", "_source": {"name": "n", "query": "*", "on": True}}, {"_id": "y", "_source": {"sigma": "title: T\nlogsource: windows\ndetection: {s: {5: 1}, condition: s}"}}, {"_id": "z", "_source": {"name": "n2", "query": "*", "on": True}}]
        e.api.down = True; self.assertRaises(RuntimeError, e.detections); self.assertEqual(e.fired, {}); e.api.down = False; e.detections()
        self.assertEqual([x["pingfence"]["detection"] for x in e.api.sent], ["x", "z"]); e.detections(); self.assertEqual(len(e.api.sent), 2)
        self.assertTrue(any("_update/y" in p and "log source" in str(b) for _, p, b in e.ix.calls))
    def test_restart_goes_on(self):
        e = fresh(); e.ix.alerts = [alert("a", 50)]; go(e); f = Engine(e.ix, e.api); go(f); self.assertEqual(len(incidents(f)), 1); self.assertEqual(f.cursor, e.cursor)
unittest.main(verbosity=0)
