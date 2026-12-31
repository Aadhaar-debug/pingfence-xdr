import json, os, sys, unittest
ROOT = os.path.join(os.path.dirname(__file__), "../../Resources/stack/xdr"); sys.path.insert(0, ROOT)
from correlate import *
SEQ = json.load(open(ROOT + "/detections/sequences.json"))
N = [0]
def alert(minute, level, host="a", groups=(), tactic=(), tech=(), rule=None, day=1, **data):
    N[0] += 1
    fim = data.pop("syscheck", None)
    a = {"timestamp": f"2026-12-{day + minute // 1440:02d}T{minute // 60 % 24:02d}:{minute % 60:02d}:00.000+0000", "agent": {"id": "1", "name": host}, "data": data,
         "rule": {"id": rule or str(level), "level": level, "description": f"Rule {rule or level}", "groups": list(groups), "mitre": {"tactic": list(tactic), "id": list(tech)}}}
    if fim: a["syscheck"] = fim
    return f"id{N[0]}", a
def run(alerts, **k):
    c = Correlator(SEQ, **k)
    for a in alerts: c.add(*a)
    return c, [i for i in c.incidents.values() if i.open]
class T(unittest.TestCase):
    def test_low_noise_opens_nothing(self): self.assertEqual(run([alert(i, 7, rule="533") for i in range(0, 600, 6)])[1], [])
    def test_many_kinds_of_weak_noise_open_nothing(self):
        self.assertEqual(run([alert(i, 7, rule=str(500 + i % 12), tactic=[["Impact"], ["Defense Evasion"]][i % 2]) for i in range(200)])[1], [])
    def test_one_serious_alert_opens(self): self.assertEqual(run([alert(1, 12)])[1][0].severity, "Medium")
    def test_guessing_then_login(self):
        o = run([alert(i, 5, groups=["authentication_failed"], srcip="8.8.8.8") for i in range(6)] + [alert(8, 3, groups=["authentication_success"], srcip="8.8.8.8")])[1]
        self.assertEqual(o[0].title() if o else None, SEQ[0]["name"])
    def test_somebody_elses_login_is_not_the_pattern(self):
        guess = [alert(i, 5, groups=["authentication_failed"], srcip="8.8.8.8", srcuser="admin") for i in range(6)]
        for login in ({"srcip": "192.168.1.5", "dstuser": "anna"}, {"dstuser": "root"}):
            self.assertEqual(run(guess + [alert(8, 3, groups=["authentication_success"], **login)])[1], [], login)
        for login in ({"srcip": "8.8.8.8", "dstuser": "anna"}, {"srcip": "192.168.1.5", "dstuser": "admin"}, {}):
            self.assertTrue(run(guess + [alert(8, 3, groups=["authentication_success"], **login)])[1], login)
    def test_listed_site_in_a_web_address(self):
        from intel import Intel
        def hits(url):
            c = Correlator(SEQ); c.intel = Intel(); c.intel.known = {("domain", "bad.org"): ("me", "")}; c.add(*alert(0, 3, url=url)); return [i for i in c.incidents.values() if i.open]
        self.assertTrue(hits("http://a.bad.org:80/y")); self.assertEqual(hits("/bad.org") + hits("http://good.org/bad.org") + hits("http://[bad"), [])
    def test_login_before_guessing_is_not_the_pattern(self):
        o = run([alert(0, 5, groups=["authentication_success"])] + [alert(i, 5, groups=["authentication_failed"]) for i in range(1, 8)])[1]
        self.assertEqual(o, [])
    def test_guesses_spread_around_a_login_are_not_the_pattern(self):
        o = run([alert(i, 5, groups=["authentication_failed"]) for i in range(3)] + [alert(3, 3, groups=["authentication_success"])] + [alert(i, 5, groups=["authentication_failed"]) for i in range(4, 7)])[1]
        self.assertEqual(o, [])
    def fix(self, status): return alert(0, 3, groups=["remediation"], pingfence={"action": "update-packages", "status": status})
    def asked(self):
        i, a = alert(0, 3, "server", groups=["remediation"], pingfence={"action": "update-packages", "status": "requested", "agent": "1", "agent_name": "a"}); a["agent"]["id"] = "000"; return i, a
    def test_changes_from_our_own_fix_are_expected(self):
        noise = lambda: [alert(i, 7, rule=str(500 + i), groups=["syscheck"], tactic=[t]) for i, t in enumerate(["Impact", "Persistence", "Execution", "Discovery"], 1)]
        self.assertEqual(run([self.asked(), self.fix("fixed")] + noise())[1], [])
        self.assertEqual(len(run([self.fix("fixed")] + noise())[1]), 1)      # nobody asked for it, so a computer cannot excuse itself
        self.assertEqual(len(run(noise())[1]), 1); self.assertEqual(len(run([self.fix("requested")] + noise())[1]), 1)
    def test_attack_during_our_fix_is_still_seen(self):
        self.assertEqual(len(run([self.asked(), self.fix("running"), alert(1, 12, groups=["syscheck"])])[1]), 1)
        self.assertEqual(len(run([self.asked(), self.fix("running"), alert(1, 10, rule="1", groups=["sshd"]), alert(2, 10, rule="2", groups=["sshd"])])[1]), 1)
    def test_restart_in_the_middle_changes_nothing(self):
        a = [alert(i * 7, [3, 5, 7, 10, 12][i % 5], "ab"[i % 2], groups=[["syscheck"], ["authentication_failed"]][i % 2], tactic=[["Impact"], ["Execution"]][i % 2], srcip="8.8.8.8", rule=str(i % 9)) for i in range(200)]
        whole = run(a)[0]; c = run(a[:101])[0]
        c = Correlator.load(SEQ, json.loads(json.dumps(c.dump())))
        for x in a[95:]: c.add(*x)      # overlaps, as the service does after a crash
        self.assertEqual([i.document() for i in whole.incidents.values()], [i.document() for i in c.incidents.values()])
    def test_shared_address_links_hosts(self):
        o = run([alert(0, 12, "a", srcip="8.8.8.8"), alert(3000, 12, "b", srcip="8.8.8.8")])[1]
        self.assertEqual((len(o), o[0].document()["hosts"]), (1, ["a", "b"]))
    def test_private_address_and_system_user_do_not_link(self): self.assertEqual(len(run([alert(0, 12, "a", srcip="10.0.0.1", srcuser="root"), alert(3000, 12, "b", srcip="10.0.0.1", srcuser="root")])[1]), 2)
    def test_separate_activity_stays_separate(self): self.assertEqual(len(run([alert(0, 12), alert(300, 12)])[1]), 2)
    def test_same_alert_twice_counts_once(self):
        a = alert(0, 12); self.assertEqual(run([a, a])[1][0].total, 1)
    def test_usual_counts_less_but_serious_never(self):
        c, _ = run([alert(0, l, day=d) for d in range(1, 6) for l in (10, 12)])
        last = [e for i in c.incidents.values() for e in i.events if e["when"].day == 5]
        self.assertEqual({e["level"]: e["usual"] for e in last}, {10: "usual", 12: ""})
    def test_posture_is_not_an_incident(self): self.assertEqual(run([alert(0, 13, groups=["vulnerability-detector"])])[0].incidents, {})
    def test_score_is_explained(self):
        i = run([alert(0, 12, tactic=["Persistence"]), alert(1, 10, tactic=["Execution"])])[1][0]
        self.assertEqual(i.score, min(100, round(sum(r["points"] for r in i.reasons))))
    def test_document_is_json_and_replay_gives_same_id(self):
        a = [alert(0, 12, syscheck={"path": "/x", "sha256_after": "AB"}), alert(5, 10)]
        d1, d2 = (run(a)[1][0].document() for _ in range(2)); self.assertEqual(json.dumps(d1), json.dumps(d2))
        self.assertIn({"host": "a", "type": "hash", "value": "ab", "events": 1}, d1["edges"])
    def test_big_burst_is_bounded(self):
        i = run([alert(j // 60, 12, rule=str(j)) for j in range(700)])[1][0]
        self.assertTrue(len(i.events) <= KEEP_EVENTS and i.total == 700 and i.score == 100)
    def test_own_reports_are_shown_in_words(self):
        r = lambda who: normalize("x", dict(alert(0, 12, "server", pingfence={"kind": "intel", "agent": "7", "agent_name": "web1", "source": "sam", "count": 3, "first": "2026-12-01T10:00:00.000Z", "last": "2026-12-02T11:00:00.000Z"})[1], agent={"id": who, "name": "server"})); e = r("000")
        self.assertEqual(r("009")["host"], "server")      # a computer cannot report about another one
        self.assertEqual((e["host"], e["detail"]), ("web1", "Listed by sam. In 3 stored alerts, from 2026-12-01 10:00 to 2026-12-02 11:00 UTC."))
    def test_agent_restart_and_deleted_photos_are_not_an_attack(self):
        restart = alert(0, 3, rule="506", tactic=["Defense Evasion"], tech=["T1562.001"])
        self.assertEqual(run([restart] + [alert(5 + i, 7, rule="553", tactic=["Defense Evasion", "Impact"], tech=["T1485"], syscheck={"path": f"/Users/a/Downloads/{i}.jpg"}) for i in range(8)])[1], [])
    def test_odd_alerts_never_crash(self):
        for data in ({"pingfence": [{"kind": "fix"}]}, {"pingfence": "x"}, {"sensor": "x"}, {"sensor": {"command": 5, "lineage": ["a"]}}, {"srcip": {"a": 1}}, {"srcuser": ["a", 5, None]}, {"srcuser": "u" * 5000}):
            for groups in ([], ["remediation"], "syscheck", None):
                i, a = alert(0, 12, **data); a["rule"]["groups"] = groups; a["rule"]["mitre"] = {"id": "T1059", "tactic": None}; o = run([(i, a)])[0]; json.dumps(o.dump()); [x.document() for x in o.incidents.values()]
    def test_mapped_address_is_the_same_address(self): self.assertIn(("address", "9.9.9.9"), normalize("x", alert(0, 3, srcip="::ffff:9.9.9.9")[1])["entities"])
    def test_daily_noise_does_not_glue_attacks_together(self):
        noise = [alert(m, 5, rule="77") for m in range(0, 10 * 1440, 50)]
        self.assertEqual(len(run(sorted([alert(10, 12, rule="1")] + noise + [alert(9 * 1440, 12, rule="2")], key=lambda x: x[1]["timestamp"]))[1]), 2)
    def test_stolen_credentials_needs_a_second_computer(self):
        guess = lambda: alert(0, 10, tactic=["Credential Access"], srcip="8.8.8.8"); move = lambda h: alert(5, 10, h, rule="m", tactic=["Lateral Movement"], srcip="8.8.8.8")
        self.assertNotIn(SEQ[5]["name"], run([guess(), move("a")])[1][0].document()["patterns"]); self.assertIn(SEQ[5]["name"], run([guess(), move("b")])[1][0].document()["patterns"])
    def test_guessing_flood_is_fast(self):
        import time; a = [alert(i // 60, 5, groups=["authentication_failed"], srcip=f"8.8.8.{i % 250}", srcuser=f"u{i % 7}", rule="5716") for i in range(1500)]
        t = time.time(); run([alert(0, 12)] + a); self.assertLess(time.time() - t, 6)
    def test_tools_disabled_then_attack(self):
        o = run([alert(0, 11, tactic=["Defense Evasion"], tech=["T1562.001"]), alert(9, 9, tactic=["Execution"], tech=["T1059.004"])])[1]
        self.assertEqual(o[0].title() if o else None, "Security tools disabled before further activity")
    def test_no_reversed_text(self):
        a = alert(0, 3)[1]; a["rule"]["description"] = "opened \u202egnp.exe"; self.assertEqual(normalize("x", a)["title"], "opened gnp.exe")
    def test_odd_input(self): self.assertIsNotNone(Correlator(SEQ).add("x", {"timestamp": "2026-12-01T00:00:00Z", "rule": {"level": 12}, "data": {"srcip": "not an ip"}}))
unittest.main(verbosity=0)
