"""Turns single alerts into incidents. Pure logic: no network, no clock, so it can be tested and replayed.

An alert becomes an event with entities (host, user, address, file, hash, process, domain) and points.
Events join an incident when they are on the same host close in time, or share a strong entity.
An incident is shown once its points pass OPEN_AT. Every point is explained in `reasons`.
"""
import hashlib
import urllib.parse
import ipaddress
import math
import re
from datetime import datetime, timedelta

OPEN_AT = 25
HOST_GAP = timedelta(hours=1)       # same host: part of the same activity
ENTITY_GAP = timedelta(days=7)      # same address, hash or user: may come back later or on another host
STRONG = 8                          # events below this never link hosts together
POINTS = [(15, 70), (13, 50), (12, 40), (10, 20), (8, 8), (7, 3), (5, 1), (0, 0)]
POSTURE = {"sca", "vulnerability-detector", "remediation"}   # handled on the Respond page, not incidents
SYSTEM_USERS = {"root", "system", "local service", "network service", "daemon", "nobody", "wazuh", "administrators", "wheel", ""}
KEEP_EVENTS = 300
EXPECTED_AFTER = timedelta(minutes=30)
CHANGE_GROUPS = {"syscheck", "dpkg", "yum", "config_changed", "ossec"}   # what an update or a corrected setting causes
DOMAINS = [("identity", {"authentication_success", "authentication_failed", "authentication_failures", "pam", "sudo", "win_authentication_failed", "active_directory", "identity"}),
           ("email", {"office365_exchange", "postfix", "ms-exchange", "fortimail", "email"}),
           ("cloud", {"amazon", "aws", "azure", "gcp", "cloud"}),
           ("saas", {"office365", "github", "gitlab", "saas"}),
           ("network", {"firewall", "ids", "suricata", "zeek", "paloalto", "fortigate", "cisco", "pfsense", "network", "web"})]


def parse_time(text):
    text = text.replace("Z", "+0000")
    for form in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z"):
        try:
            return datetime.strptime(text, form)
        except ValueError:
            pass
    raise ValueError("Unknown time: " + text)


def _get(doc, path):
    for part in path.split("."):
        doc = doc.get(part) if isinstance(doc, dict) else None
    return doc


def _values(doc, *paths):
    out = []
    for p in paths:
        v = _get(doc, p)
        for x in v if isinstance(v, list) else [v]:
            if x not in (None, "", "-", "(null)"):
                out.append(str(x))
    return out


def clean_address(v):
    """One way to write each address: 9.9.9.9 also when it arrives as ::ffff:9.9.9.9. ValueError if it is none."""
    ip = ipaddress.ip_address(v)
    return str(getattr(ip, "ipv4_mapped", None) or ip)


def _dict(v):
    return v if isinstance(v, dict) else {}


def _list(v):
    return [str(x) for x in (v if isinstance(v, list) else [v]) if x not in (None, "")]


def is_public(address):
    try:
        return ipaddress.ip_address(address).is_global
    except ValueError:
        return False


def _story(s):
    """How a recorded program was started: its parents, then its command."""
    if not isinstance(s, dict) or not s.get("command"):
        return ""
    return " > ".join(str(x) for x in (s.get("lineage"), str(s.get("process", "")).rsplit("/", 1)[-1]) if x) + ": " + str(s["command"])


def _own_story(o):
    """The engine's own reports in words."""
    if o.get("kind") == "intel":
        return f"Listed by {o.get('source') or 'the threat list'}. In {o.get('count')} stored alerts, from {str(o.get('first'))[:16].replace('T', ' ')} to {str(o.get('last'))[:16].replace('T', ' ')} UTC."
    if o.get("kind") == "detection":
        return f"Your detection matched {o.get('count')} alerts."
    return ""


def _host_of(url):
    """The site in a web address, or "" (many logs have only the path)."""
    try:
        return (urllib.parse.urlsplit(url).hostname or "").rstrip(".")[:250] if "://" in url[:20] else ""
    except ValueError:
        return ""


def plain(text):
    """Without the invisible characters that change the reading direction: they can show exe.png for a file named gnp.exe."""
    return re.sub("[\u200e\u200f\u061c\u202a-\u202e\u2066-\u2069]", "", text)


def normalize(alert_id, a):
    """One common shape for every source. Any computer can send any field, so nothing is trusted to have the usual type."""
    rule, agent = _dict(a.get("rule")), _dict(a.get("agent"))
    mitre, groups = _dict(rule.get("mitre")), set(_list(rule.get("groups")))
    win = "data.win.eventdata."
    own = _dict(_get(a, "data.pingfence")) if agent.get("id") == "000" else {}      # a computer cannot speak for the engine
    if own.get("kind") in ("intel", "silent", "detection"):       # reported by the engine about another computer
        agent = {"id": str(own.get("agent", "")), "name": own.get("agent_name")}
    host = str(agent.get("name") or "unknown")
    ent = {("host", host)}
    ent |= {("user", v.split("\\")[-1].lower()) for v in _values(a, "data.srcuser", "data.dstuser", "data.user", win + "targetUserName", win + "user",
            "data.office365.UserId", "data.aws.userIdentity.userName", "data.sensor.user")}
    for v in _values(a, "data.srcip", "data.dstip", "data.src_ip", "data.dest_ip", win + "ipAddress", win + "destinationIp", win + "sourceIp",
                     "data.aws.sourceIPAddress", "data.office365.ClientIP", "data.sensor.remote_ip"):
        try:
            ent.add(("address", clean_address(v)))
        except ValueError:
            pass
    ent |= {("file", v) for v in _values(a, "syscheck.path", win + "targetFilename", "data.sensor.file")}
    ent |= {("hash", v.lower()) for v in _values(a, "syscheck.sha256_after", "data.sensor.sha256")}
    for v in _values(a, win + "hashes"):
        ent |= {("hash", p[7:].lower()) for p in v.split(",") if p.startswith("SHA256=")}
    ent |= {("process", v) for v in _values(a, win + "image", "data.sensor.process", "data.audit.exe")}
    ent |= {("domain", v.lower().rstrip(".")) for v in _values(a, win + "queryName", "data.dns.question.name", "data.sensor.domain")}
    visited = {h for h in (_host_of(v) for v in _values(a, "data.url")) if h}      # only compared with the threat list: many computers use the same sites
    domain = next((n for n, g in DOMAINS if g & groups), "endpoint")
    ent = {(k, v[:1000 if k in ("file", "process") else 250]) for k, v in ent}
    return {"id": alert_id, "time": a["timestamp"], "when": parse_time(a["timestamp"]), "agent": str(agent.get("id", "")), "host": host,
            "level": int(rule.get("level") or 0), "rule": str(rule.get("id") or ""), "title": plain(str(rule.get("description") or "")), "groups": sorted(groups),
            "tactics": _list(own.get("tactics") or mitre.get("tactic")), "techniques": _list(own.get("techniques") or mitre.get("id")), "entities": sorted(ent), "visited": sorted(visited), "domain": domain,
            "detail": plain(str(_own_story(own) or _story(_get(a, "data.sensor")) or _get(a, "data.title") or a.get("full_log") or ""))[:300]}


class Baseline:
    """Which rules are part of normal life on each host. A rule seen on 3 earlier days counts for a quarter."""
    def __init__(self, days=None):
        self.days = {tuple(k.split("|", 1)): set(v) for k, v in (days or {}).items()}

    def usual(self, e):
        day = e["when"].date().isoformat()
        seen = self.days.setdefault((e["host"], e["rule"]), set())
        usual = len({d for d in seen if d < day}) >= 3
        seen.add(day)
        if len(seen) > 14:
            seen.discard(min(seen))
        return usual and e["level"] < 12      # serious alerts are never treated as normal

    def dump(self):
        return {"|".join(k): sorted(v) for k, v in self.days.items()}


def base_points(level):
    return next(p for minimum, p in POINTS if level >= minimum)


def matches(step, e):
    return (e["level"] >= step.get("min_level", 0)
            and (not step.get("groups") or bool(set(step["groups"]) & set(e["groups"])))
            and (not step.get("tactics") or bool(set(step["tactics"]) & set(e["tactics"])))
            and (not step.get("techniques") or any(t.split(".")[0] in {x.split(".")[0] for x in step["techniques"]} for t in e["techniques"]))
            and not (step.get("unusual") and e.get("usual"))      # daily routine cannot be this step
            and (not step.get("domains") or e["domain"] in step["domains"])
            and (not step.get("rules") or e["rule"] in step["rules"]))


def sequence_hit(seq, events):
    """True if the pattern is there. With "same", the last step must be about one of the named things, for example the user or
    address, that the steps before it are about. Events that name none of them count for all."""
    if not seq.get("same"):
        return _in_order(seq, events)
    def about(e):
        return frozenset(x for x in map(tuple, e["entities"]) if x[0] in seq["same"])
    earlier = [e for e in events if any(matches(s, e) for s in seq["steps"][:-1])]
    last = {}
    for e in events:
        if matches(seq["steps"][-1], e):
            last.setdefault(about(e), []).append(e)
    if not earlier or not last:
        return False
    named = [(about(e), e) for e in earlier]
    return any(_in_order(seq, [e for k, e in named if not k or not who or k & who] + es) for who, es in last.items())


def _in_order(seq, events):
    """True if the steps happen in this order within the time limit, each `count` times."""
    steps, limit = seq["steps"], timedelta(minutes=seq.get("within_minutes", 60))
    # Bursts are stored as one event; look at each of their moments again, so the order is right.
    fits = []
    for e in events:
        fit = [matches(s, e) for s in steps]
        if any(fit):
            fits += [(w, e["host"], fit) for w in e.get("times", [e["when"]])]
    if any(sum(f[k] for _, _, f in fits) < s.get("count", 1) for k, s in enumerate(steps)):
        return False          # one step never happened; the usual case, and quick to see
    fits.sort(key=lambda x: x[0])
    for i, (start, host, fit) in enumerate(fits):
        if not fit[0]:
            continue
        step, need = 0, steps[0].get("count", 1)
        for when, where, f in fits[i:]:
            if when - start > limit:
                break
            if f[step] and not (steps[step].get("other_host") and where == host):
                need -= 1
                if need <= 0:
                    step += 1
                    if step == len(steps):
                        return True
                    need = steps[step].get("count", 1)
    return False


class Incident:
    def __init__(self, first):
        self.id = "INC-" + hashlib.sha256(first["id"].encode()).hexdigest()[:10]
        self.events, self.ids, self.total, self.sequences = [], [], 0, []
        self.first = self.last = first["when"]
        self.score, self.reasons = 0, []

    def add(self, e, sequences):
        if e["id"] in self.ids:
            return False
        self.ids = (self.ids + [e["id"]])[-1000:]
        self.total += 1
        self.first = min(self.first, e["when"])
        # Daily routine and minor messages do not keep an incident going, otherwise it would never end on a busy computer.
        if e["points"] >= 3 and not e.get("usual"):
            self.last = max(self.last, e["when"])
        same = next((x for x in self.events if x["rule"] == e["rule"] and x["entities"] == e["entities"] and x["title"] == e["title"]
                     and abs(x["until_when"] - e["when"]) < timedelta(minutes=10)), None)
        if same:      # a burst of the same alert is one line with a count
            same["count"] += 1
            same["times"] = (same["times"] + [e["when"]])[-60:]
            same["until_when"] = max(same["until_when"], e["when"])
            same["points"] = max(same["points"], e["points"])
        else:
            self.events.append(dict(e, count=1, until_when=e["when"], times=[e["when"]]))
            if len(self.events) > KEEP_EVENTS:
                self.events.remove(min(self.events[1:], key=lambda x: (x["points"], x["when"])))
        self.rescore(sequences)
        return True

    def rescore(self, sequences):
        reasons, by_rule = [], {}
        for e in self.events:
            by_rule.setdefault(e["rule"], []).append(e)
        for group in by_rule.values():
            top, n = max(group, key=lambda e: e["points"]), sum(e["count"] for e in group)
            points = round(top["points"] * (1 + 0.15 * min(math.log2(n), 5)), 1)
            if points >= 1:
                reasons.append({"points": points, "text": top["title"] + (f" ({n} times)" if n > 1 else "") + {"usual": ". Usual for this computer, so it counts less", "expected": ". Expected: a fix you started was changing this computer"}.get(top["usual"], "")})
        tactics = {t for e in self.events if e["points"] >= 3 for t in e["tactics"]}
        if len(tactics) > 1:
            reasons.append({"points": 8 * (len(tactics) - 1), "text": f"{len(tactics)} different attack stages: " + ", ".join(sorted(tactics))})
        hosts = {e["host"] for e in self.events if e["points"] >= STRONG}
        if len(hosts) > 1:
            reasons.append({"points": 15, "text": f"{len(hosts)} computers involved"})
        domains = {e["domain"] for e in self.events if e["points"] >= 3}
        if len(domains) > 1:
            reasons.append({"points": 10, "text": "Seen in several areas: " + ", ".join(sorted(domains))})
        known = {(k, v): source for e in self.events for k, v, source, _ in e.get("intel", [])}
        reasons += [{"points": 25, "text": f"Known bad {k} {v} (listed by {source})"} for (k, v), source in known.items()]
        self.sequences = [s for s in sequences if sequence_hit(s, self.events)]
        reasons += [{"points": s["points"], "text": "Known attack pattern: " + s["name"]} for s in self.sequences]
        self.reasons = sorted(reasons, key=lambda r: -r["points"])
        self.score = min(100, round(sum(r["points"] for r in reasons)))

    @property
    def open(self):
        """Enough points, and more than a pile of weak signals: one clear alert, a known pattern, or three attack stages."""
        clear = any(e["points"] >= STRONG for e in self.events) or self.sequences
        return self.score >= OPEN_AT and bool(clear or len({t for e in self.events if e["points"] >= 3 for t in e["tactics"]}) >= 3)

    @property
    def severity(self):
        return "Critical" if self.score >= 80 else "High" if self.score >= 50 else "Medium" if self.score >= OPEN_AT else "Low"

    def strong_entities(self):
        return {x for e in self.events if e["points"] >= STRONG for x in link_keys(e)}

    def title(self):
        if self.sequences:
            return max(self.sequences, key=lambda s: s["points"])["name"]
        return max(self.events, key=lambda e: (e["points"], e["level"]))["title"]

    def document(self):
        """What the app shows. Analyst fields (status, owner, notes) are kept apart and never written here."""
        events = sorted(self.events, key=lambda e: e["when"])
        entity, edges = {}, {}
        for e in events:
            for kind, value in e["entities"]:
                x = entity.setdefault((kind, value), {"type": kind, "value": value, "events": 0, "points": 0})
                x["events"] += e["count"]
                x["points"] = max(x["points"], e["points"])
                if kind != "host":
                    k = (e["host"], kind, value)
                    edges[k] = edges.get(k, 0) + e["count"]
        return {"id": self.id, "title": self.title(), "score": self.score, "severity": self.severity, "first": self.first.isoformat(), "last": self.last.isoformat(),
                "alerts": self.total, "reasons": self.reasons, "hosts": sorted({e["host"] for e in events}), "domains": sorted({e["domain"] for e in events}),
                "users": sorted({v for k, v in entity if k == "user"}), "tactics": sorted({t for e in events for t in e["tactics"]}),
                "techniques": sorted({t for e in events for t in e["techniques"]}), "patterns": [s["name"] for s in self.sequences],
                "entities": sorted(entity.values(), key=lambda x: (-x["points"], -x["events"]))[:100],
                "edges": [{"host": h, "type": k, "value": v, "events": n} for (h, k, v), n in sorted(edges.items(), key=lambda i: -i[1])[:150]],
                "timeline": [{k: e[k] for k in ("id", "time", "host", "agent", "level", "rule", "title", "detail", "tactics", "techniques", "domain", "points", "count", "usual")}
                             | {"entities": [{"type": k, "value": v} for k, v in e["entities"]]} for e in events]}


def link_keys(e):
    """Entities that tie events together across computers and days."""
    return {tuple(x[:2]) for x in e.get("intel", [])} | {(k, v) for k, v in e["entities"]
            if k == "hash" or k == "domain" or (k == "address" and is_public(v)) or (k == "user" and v not in SYSTEM_USERS and not v.startswith("_") and not v.endswith("$"))}


class Correlator:
    def __init__(self, sequences=(), baseline=None):
        self.sequences, self.baseline, self.incidents, self.closed = list(sequences), baseline or Baseline(), {}, set()
        self.intel = None     # threat list, see intel.py
        self.asked = {}       # host -> when this app last asked it to change something
        self.fixing = {}      # host -> until when changes are expected, because a fix from Pingfence was running

    def add(self, alert_id, alert):
        e = normalize(alert_id, alert)
        fix = _dict(_get(alert, "data.pingfence"))
        if "remediation" in e["groups"] and fix.get("action") in ("update-packages", "setting"):
            if fix.get("status") == "requested" and e["agent"] == "000":
                self.asked[str(fix.get("agent_name"))] = e["when"]
            # A computer cannot excuse its own changes: its answer counts only after a request from here.
            elif e["host"] in self.asked and abs(e["when"] - self.asked[e["host"]]) < timedelta(hours=2):
                self.fixing[e["host"]] = e["when"] + EXPECTED_AFTER
        if POSTURE & set(e["groups"]):
            return None
        e["usual"] = "usual" if self.baseline.usual(e) else ""
        # Only the kinds of change a fix causes, and never a serious alert, so nobody can hide behind an update.
        if e["host"] in self.fixing and e["when"] <= self.fixing[e["host"]] and CHANGE_GROUPS & set(e["groups"]) and e["level"] < 10:
            e["usual"] = "expected"
        e["points"] = base_points(e["level"]) * {"usual": 0.25, "expected": 0}.get(e["usual"], 1)
        e["intel"] = [list(x) for x in self.intel.match(e["entities"] + [("domain", v) for v in e.get("visited", [])])] if self.intel else []
        if e["intel"]:
            e["points"], e["usual"] = max(e["points"], 20), ""
        inc = self.find(e)
        if e["points"] <= 0 and (inc is None or not any(matches(s, e) for q in self.sequences for s in q["steps"])):
            return None       # harmless alone, but a login after password guessing completes a pattern
        if inc is None:
            inc = Incident(e)
            self.incidents[inc.id] = inc
        return inc if inc.add(e, self.sequences) else None

    def find(self, e):
        keys = link_keys(e) if e["points"] >= STRONG else set()
        best = None
        for inc in self.incidents.values():
            if inc.id in self.closed:
                continue
            gap = max(inc.first - e["when"], e["when"] - inc.last, timedelta(0))
            near = gap <= HOST_GAP and any(x["host"] == e["host"] for x in inc.events)
            shared = gap <= ENTITY_GAP and bool(keys & inc.strong_entities())
            if (near or shared) and (best is None or (shared, inc.score) > best[0]):
                best = ((shared, inc.score), inc)
        return best[1] if best else None

    def dump(self):
        """Everything needed to go on after a restart, as JSON."""
        def pack(e):
            return {k: ([x.isoformat() for x in v] if k == "times" else v.isoformat() if k in ("when", "until_when") else v) for k, v in e.items()}
        return {"baseline": self.baseline.dump(), "fixing": {h: w.isoformat() for h, w in self.fixing.items()}, "asked": {h: w.isoformat() for h, w in self.asked.items()}, "closed": sorted(self.closed),
                "incidents": [{"id": i.id, "ids": i.ids, "total": i.total, "first": i.first.isoformat(), "last": i.last.isoformat(), "events": [pack(e) for e in i.events]}
                              for i in self.incidents.values()]}

    @classmethod
    def load(cls, sequences, state):
        t = datetime.fromisoformat
        c = cls(sequences, Baseline(state["baseline"]))
        c.asked = {h: t(w) for h, w in state.get("asked", {}).items()}
        c.fixing, c.closed = {h: t(w) for h, w in state["fixing"].items()}, set(state["closed"])
        for s in state["incidents"]:
            events = [dict(e, when=t(e["when"]), until_when=t(e["until_when"]), times=[t(x) for x in e["times"]], entities=[tuple(x) for x in e["entities"]]) for e in s["events"]]
            i = Incident(events[0])
            i.id, i.ids, i.total, i.first, i.last, i.events = s["id"], s["ids"], s["total"], t(s["first"]), t(s["last"]), events
            i.rescore(c.sequences)
            c.incidents[i.id] = i
        return c

    def forget(self, now):
        """Drop groups that can no longer grow."""
        for i in [i for i, inc in self.incidents.items() if now - inc.last > (ENTITY_GAP if inc.open else HOST_GAP * 2)]:
            del self.incidents[i]
