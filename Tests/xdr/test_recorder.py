"""Replays events in Apple's eslogger format through the recorder: python3 Tests/xdr/test_recorder.py [path to pingfence-sensor]"""
import json, os, subprocess, sys, tempfile, unittest
BIN = sys.argv.pop(1) if len(sys.argv) > 1 and os.path.exists(sys.argv[1]) else ".build/release/pingfence-sensor"
GONE = 999_990      # a process number that is not in use


def run(*events):
    with tempfile.TemporaryDirectory() as d:
        with open(d + "/in", "w") as f:
            f.write("\n".join(json.dumps(e) for e in events) + "\n")
        subprocess.run([BIN, "--replay", d + "/in", "--log", d + "/out"], check=True, timeout=30)
        if not os.path.exists(d + "/out"):
            return []
        with open(d + "/out") as f:
            return [json.loads(l)["sensor"] for l in f]


def execute(path, *args, pid=900_001, parent=GONE, before="/bin/bash", app=0):
    return {"time": "2026-01-01T00:00:00Z", "process": {"executable": {"path": before}, "audit_token": {"pid": pid, "euid": 0}, "responsible_audit_token": {"pid": app}},
            "event": {"exec": {"args": list(args), "cwd": {"path": "/"}, "target": {"executable": {"path": path}, "audit_token": {"pid": pid, "euid": 0}, "ppid": parent,
                                                                                       "is_platform_binary": True, "signing_id": "x", "codesigning_flags": 0}}}}


class Recorder(unittest.TestCase):
    def test_secrets_are_hidden(self):
        s = "Zx9-Secr3tValue"
        jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.abcDEF123"
        for args in (["curl", "-u", "admin:" + s, "https://x"], ["curl", "-uadmin:" + s, "x"], ["curl", "--user", "admin:" + s], ["git", "clone", f"https://bob:{s}@example.com/a"],
                     ["mysql", "-u", "root", "-p" + s, "db"], ["sshpass", "-p", s, "ssh", "x"], ["x", "--password", s], ["x", "--password=" + s], ["env", "DB_PASSWORD=" + s, "x"],
                     ["env", "DB_PWD=" + s], ["x", "api_key:" + s], ["curl", "-H", "Authorization: Bearer " + s], ["sh", "-c", f"curl -u 'me:{s}' x\nexport TOKEN={s}"],
                     ["echo", "-----BEGIN RSA PRIVATE KEY-----\n" + s + "\n-----END RSA PRIVATE KEY-----"], ["echo", "-----BEGIN PRIVATE KEY-----\n" + "A" * 9000 + s]):
            r = run(execute("/usr/bin/x", *args))
            self.assertNotIn(s, json.dumps(r), args); self.assertIn("***", r[0]["command"], args)
        for t in ("ghp_" + "a1B2" * 9, "github_pat_" + "a1B2" * 9, "sk-ant-" + "a1B2" * 9, "AKIA" + "ABCD1234" * 2, "xoxb-" + "1234567890-abc", jwt):
            self.assertNotIn(t, json.dumps(run(execute("/usr/bin/x", "x", t))), t)

    def test_ordinary_commands_stay_readable(self):
        for c in ("date -u +%Y-%m-%dT%H:%M:%S", "ls -la /Users/a/Documents", "cd /a && pwd -P", "docker run -p 8080:80 -u 501:20x nginx", "git clone https://example.com:8443/a.git", "ssh -p 22 bob@example.com"):
            got = run(execute("/bin/x", *c.split(" ")))[0]["command"]
            if "501:20x" not in c: self.assertEqual(got, c)

    def test_repeats_from_finished_subshells_are_stored_once(self):
        r = run(*[execute("/usr/bin/tr", "tr", "-d", "x", pid=900_100 + i, parent=GONE + i) for i in range(50)])
        self.assertEqual(len(r), 1)
        self.assertEqual((r[0]["parent"], r[0]["lineage"]), ("/bin/bash", "… > bash"))
        self.assertEqual(len(run(execute("/usr/bin/tr", "tr", "a"), execute("/usr/bin/tr", "tr", "b"), execute("/usr/bin/tr", "tr", "a", before="/bin/zsh"))), 3)

    def test_the_responsible_app_is_named(self):
        r = run(execute("/bin/ls", "ls", app=os.getpid()))[0]
        self.assertTrue(r["lineage"].endswith("> … > bash") and "ython" in r["lineage"], r["lineage"])

    def test_a_known_parent_is_used(self):
        r = run(execute("/bin/ls", "ls", parent=os.getpid()))[0]
        self.assertIn("ython", r["parent"]); self.assertNotIn("…", r["lineage"])

    def test_a_busy_program_does_not_hide_the_others(self):
        r = run(*[execute("/usr/bin/busy", "busy", str(i)) for i in range(700)], execute("/usr/bin/curl", "curl", "http://x.example"), execute("/bin/launchctl", "launchctl", "disable", "x"))
        self.assertLessEqual(sum(x.get("process") == "/usr/bin/busy" for x in r), 120)      # twice the limit if a minute ends in between
        self.assertEqual([x["process"] for x in r if x.get("process") in ("/usr/bin/curl", "/bin/launchctl")], ["/usr/bin/curl", "/bin/launchctl"])

    def test_the_agents_own_process_scan_is_skipped(self):
        agent = "/Library/Ossec/bin/wazuh-syscheckd"
        scan = [execute(p, *a, before=agent) for p, a in (("/bin/sh", ("sh", "-c", "/bin/ps -p 123 > /dev/null 2>&1")), ("/bin/bash", ("sh", "-c", "/bin/ps -p 123 > /dev/null 2>&1")), ("/bin/ps", ("/bin/ps", "-p", "123")))]
        self.assertEqual(run(*scan), [])
        self.assertEqual(len(run(execute("/bin/sh", "sh", "-c", "/bin/ps -p 123 > /dev/null 2>&1; curl x", before=agent), execute("/bin/ps", "/bin/ps", "-p", "123"))), 2)

    def test_missing_fields_do_no_harm(self):
        e = execute("/bin/ls", "ls"); del e["process"]
        self.assertEqual(len(run(e, {"event": {}}, {"event": {"exec": {}}}, {"x": 1})), 1)


if __name__ == "__main__":
    unittest.main()
