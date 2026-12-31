"""Pingfence XDR engine. Runs next to the server, also while the app is closed.

Reads new alerts from the indexer, groups them into incidents (correlate.py) and stores those in pingfence-* indexes.
Analyst fields (status, owner, notes) belong to the app; this service only sets them when it creates an incident.
"""
import base64
import hashlib
import json
import os
import signal
import ssl
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone

import audit
import intel
import sigma
from automation import Automation, silent_sources
from correlate import Correlator, parse_time

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.environ.get("DATA_DIR", "/data")
EVERY = int(os.environ.get("EVERY_SECONDS", "20"))
FIRST_RUN = "now-90d"     # long enough to learn what is normal on each computer
OVERLAP = 300          # seconds read again each time, for alerts that arrive late
LONG_OVERLAP = 7200    # the same every 10 minutes, for a computer that was offline for a while
K, DATE, OFF = {"type": "keyword", "ignore_above": 1024}, {"type": "date"}, {"type": "object", "enabled": False}
INDEXES = {
    "pingfence-incidents": {"id": K, "title": {"type": "text", "fields": {"keyword": K}}, "score": {"type": "integer"}, "severity": K, "status": K, "owner": K, "verdict": K,
                            "first": DATE, "last": DATE, "created": DATE, "updated": DATE, "alerts": {"type": "integer"}, "hosts": K, "users": K, "domains": K, "tactics": K,
                            "techniques": K, "patterns": K, "entities": {"properties": {"type": K, "value": K, "events": {"type": "integer"}, "points": {"type": "float"}}},
                            "timeline": OFF, "edges": OFF, "reasons": OFF, "notes": OFF},
    "pingfence-risk": {"type": K, "name": K, "score": {"type": "integer"}, "incidents": K, "reasons": OFF, "updated": DATE},
    "pingfence-intel": {"type": K, "value": K, "source": K, "note": {"type": "text"}, "added": DATE, "expires": DATE, "allowed": {"type": "boolean"}, "checked": {"type": "boolean"}},
    "pingfence-actions": {"incident": K, "playbook": K, "name": K, "action": K, "host": K, "agent": K, "target": K, "reason": {"type": "text"}, "status": K, "decided_by": K,
                          "created": DATE, "updated": DATE, "message": {"type": "text"}, "request": K, "undo": {"type": "boolean"}},
    "pingfence-detections": {"name": {"type": "text", "fields": {"keyword": K}}, "query": {"type": "text", "index": False}, "sigma": {"type": "text", "index": False}, "severity": K, "techniques": K,
                             "about": {"type": "text"}, "on": {"type": "boolean"}, "threshold": {"type": "integer"}, "minutes": {"type": "integer"}, "error": {"type": "text"}, "updated": DATE},
    "pingfence-state": {"updated": DATE, "message": {"type": "text"}, "details": OFF},
    "pingfence-audit": audit.FIELDS,       # last: the app writes nothing until this one exists
}


def log(*parts):
    print(datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), *parts, flush=True)


def now():
    return datetime.now(timezone.utc)


class Indexer:
    def __init__(self, url, user, password, ca):
        self.url, self.context = url.strip('"').rstrip("/"), ssl.create_default_context(cafile=ca)
        self.auth = "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()

    def call(self, method, path, body=None, missing_ok=False):
        lines = isinstance(body, list)
        data = None if body is None else ("".join(json.dumps(x) + "\n" for x in body) if lines else json.dumps(body)).encode()
        req = urllib.request.Request(self.url + path, method=method, data=data,
                                     headers={"Authorization": self.auth, "Content-Type": "application/x-ndjson" if lines else "application/json"})
        try:
            with urllib.request.urlopen(req, context=self.context, timeout=60) as r:
                return json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            if missing_ok and e.code == 404:
                return {}
            raise RuntimeError(f"{method} {path.split('?')[0]}: {e.code} {e.read()[:300].decode(errors='replace')}") from None

    def bulk(self, lines):
        for start in range(0, len(lines), 400):
            r = self.call("POST", "/_bulk", lines[start:start + 400])
            if r.get("errors"):
                bad = next(v["error"] for i in r["items"] for v in i.values() if "error" in v)
                raise RuntimeError("Could not save: " + json.dumps(bad)[:300])

    def pages(self, index, query, sort, size=2000, source=None):
        body = {"size": size, "query": query, "sort": sort}
        if source:
            body["_source"] = source
        while True:
            hits = self.call("POST", f"/{index}/_search?ignore_unavailable=true", body).get("hits", {}).get("hits", [])
            yield from hits
            if len(hits) < size:
                return
            body["search_after"] = hits[-1]["sort"]


class Api:
    """The server's API. Its certificate is self-signed, and it is only reached inside the private Docker network."""
    def __init__(self, url, user, password):
        self.url, self.token, self.context = url, None, ssl._create_unverified_context()
        self.auth = "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()

    def request(self, method, path, auth, body=None):
        req = urllib.request.Request(self.url + path, method=method, data=None if body is None else json.dumps(body).encode(),
                                     headers={"Authorization": auth, "Content-Type": "application/json"})
        with urllib.request.urlopen(req, context=self.context, timeout=30) as r:
            return r.read().decode()

    def call(self, method, path, body=None):
        for retry in (True, False):
            try:
                self.token = self.token or self.request("POST", "/security/user/authenticate?raw=true", self.auth)
                r = json.loads(self.request(method, path, "Bearer " + self.token, body))
                failed = (r.get("data") or {}).get("failed_items")
                if failed:
                    raise RuntimeError(failed[0]["error"]["message"])
                return r
            except urllib.error.HTTPError as e:
                self.token = None
                if e.code != 401 or not retry:
                    raise RuntimeError(f"Server API: {e.code} {e.read()[:200].decode(errors='replace')}") from None
            except OSError as e:
                raise RuntimeError(f"Server API: {e}") from None

    def events(self, items):
        for start in range(0, len(items), 100):
            self.call("POST", "/events", {"events": [json.dumps(i, separators=(",", ":")) for i in items[start:start + 100]]})


class Engine:
    def __init__(self, indexer, api):
        self.ix, self.api, self.path = indexer, api, os.path.join(DATA, "state.json")
        self.feeds = json.load(open(os.path.join(HERE, "detections/feeds.json")))
        self.automation = Automation(indexer, api, json.load(open(os.path.join(HERE, "detections/playbooks.json"))))
        self.intel, self.intel_mark, self.audit_mark, self.fired, self.tactics = intel.Intel(), None, [0, ""], {}, {}
        self.sequences = json.load(open(os.path.join(HERE, "detections/sequences.json")))
        self.cursor, self.seen = None, {}
        try:
            s = json.load(open(self.path))
            self.correlator, self.cursor, self.seen, self.audit_mark = Correlator.load(self.sequences, s["correlator"]), s["cursor"], s["seen"], s.get("audit", [0, ""])
            self.fired = s.get("fired", {})
        except FileNotFoundError:
            self.correlator = Correlator(self.sequences)
        self.correlator.intel = self.intel
        self.next = {}

    def save(self):
        tmp = self.path + ".tmp"
        with open(tmp, "w") as f:
            json.dump({"cursor": self.cursor, "seen": self.seen, "audit": self.audit_mark, "fired": self.fired, "correlator": self.correlator.dump()}, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.path)

    def prepare(self):
        for name, fields in INDEXES.items():
            body = {"settings": {"number_of_shards": 1, "number_of_replicas": 0}, "mappings": {"dynamic": False, "properties": fields}}
            try:
                self.ix.call("PUT", "/" + name, body)
            except RuntimeError as e:
                if "resource_already_exists" not in str(e):
                    raise
                self.ix.call("PUT", f"/{name}/_mapping", {"properties": fields})     # fields added by an update
        # A log line with text where these reports have fields must not decide how the day's index stores them.
        self.ix.call("PUT", "/_template/pingfence", {"index_patterns": ["wazuh-alerts-4.x-*"], "order": 1, "mappings": {"properties": {"data": {"properties": {
            "pingfence": {"properties": {"kind": {"type": "keyword"}}}, "sensor": {"properties": {"event": {"type": "keyword"}}}}}}}})

    def due(self, task, seconds):
        if time.monotonic() < self.next.get(task, 0):
            return False
        self.next[task] = time.monotonic() + seconds
        return True

    # ---- incidents

    def read_alerts(self):
        back = LONG_OVERLAP if self.due("late alerts", 600) else OVERLAP
        since = FIRST_RUN if self.cursor is None else (parse_time(self.cursor) - timedelta(seconds=back)).isoformat()
        changed, count = {}, 0
        for h in self.ix.pages("wazuh-alerts-*", {"range": {"timestamp": {"gte": since}}}, [{"timestamp": "asc"}, {"id": {"order": "asc", "unmapped_type": "keyword"}}]):
            if h["_id"] in self.seen:
                continue
            a, limit = h["_source"], now()
            self.seen[h["_id"]] = limit.isoformat()
            count += 1
            try:
                when = parse_time(a["timestamp"])
                if when > limit:          # a computer with a wrong clock must not hide what comes after
                    when, a = limit, dict(a, timestamp=limit.isoformat())
                self.seen[h["_id"]] = when.isoformat()
                inc = self.correlator.add(h["_id"], a)
            except Exception as e:        # one odd alert must never stop the others
                log("Skipped an alert that could not be read:", h["_id"], repr(e)[:300])
                continue
            if self.cursor is None or when > parse_time(self.cursor):
                self.cursor = when.isoformat()
            if inc and inc.open:
                changed[inc.id] = inc
        return count, changed

    def closed_by_analyst(self):
        q = {"bool": {"filter": [{"term": {"status": "closed"}}, {"range": {"last": {"gte": "now-14d"}}}]}}
        self.correlator.closed = {h["_id"] for h in self.ix.pages("pingfence-incidents", q, [{"id": "asc"}], source=["id"])}

    def store(self, incidents):
        lines, stamp = [], now().isoformat()
        for i in incidents:
            doc = dict(i.document(), updated=stamp)
            lines += [{"update": {"_index": "pingfence-incidents", "_id": i.id, "retry_on_conflict": 5}},
                      {"doc": doc, "upsert": dict(doc, status="new", owner="", verdict="", notes=[], created=stamp)}]
        self.ix.bulk(lines)

    def risk(self):
        """Risk per computer and user: the worst open incident counts fully, others a little, and it halves every 3 days."""
        found = {}
        for i in self.correlator.incidents.values():
            if not i.open or i.id in self.correlator.closed:
                continue
            score = i.score * 0.5 ** (max((now() - i.last).total_seconds(), 0) / 259200)
            hosts = {e["host"] for e in i.events if e["points"] > 0}
            users = {v for e in i.events if e["points"] > 0 for k, v in e["entities"] if k == "user"}
            for key in [("computer", h) for h in hosts] + [("user", u) for u in users]:
                found.setdefault(key, []).append((score, i))
        lines, stamp = [], now().isoformat()
        for (kind, name), items in found.items():
            items.sort(key=lambda x: -x[0])
            total = min(100, round(items[0][0] + 0.25 * sum(s for s, _ in items[1:])))
            lines += [{"index": {"_index": "pingfence-risk", "_id": f"{kind}:{name}" if len(name.encode()) < 400 else kind + ":" + hashlib.sha256(name.encode()).hexdigest()}},
                      {"type": kind, "name": name, "score": total, "incidents": [i.id for _, i in items], "updated": stamp,
                       "reasons": [{"points": round(s), "text": i.title()} for s, i in items[:10]]}]
        self.ix.bulk(lines)
        self.ix.call("POST", "/pingfence-risk/_delete_by_query?conflicts=proceed&refresh=true", {"query": {"range": {"updated": {"lt": stamp}}}})

    # ---- threat list

    def state(self, name):
        return (self.ix.call("GET", f"/pingfence-state/_doc/{name}", missing_ok=True).get("_source") or {}).get("details", {})

    def load_intel(self):
        r = self.ix.call("POST", "/pingfence-intel/_search", {"size": 0, "track_total_hits": True, "aggs": {"m": {"max": {"field": "added"}}, "a": {"filter": {"term": {"allowed": True}}}}})
        mark = [r["hits"]["total"]["value"], r["aggregations"]["m"]["value"], r["aggregations"]["a"]["doc_count"], now().strftime("%Y-%m-%d %H")]
        if mark == self.intel_mark:
            return
        known, allowed = {}, set()
        for h in self.ix.pages("pingfence-intel", {"bool": {"must_not": [{"range": {"expires": {"lt": "now"}}}, {"term": {"type": "cve"}}]}}, [{"value": "asc"}, {"type": "asc"}], 5000):
            s = h["_source"]
            if s.get("allowed"):
                allowed.add((s["type"], s["value"]))
            else:
                known[(s["type"], s["value"])] = (s["source"], s.get("note", ""))
        self.intel.known, self.intel.allowed = {k: v for k, v in known.items() if k not in allowed}, allowed
        self.intel_mark = mark
        log(f"Threat list: {len(self.intel.known)} indicators")

    def look_back(self):
        """Search stored alerts for indicators that are new on the list, and report what is found as an alert."""
        fresh = {"bool": {"must_not": [{"term": {"checked": True}}, {"term": {"allowed": True}}, {"term": {"type": "cve"}}]}}
        new = [(h["_id"], h["_source"]) for h in self.ix.pages("pingfence-intel", fresh, [{"value": "asc"}, {"type": "asc"}], 5000)]
        new = [x for x in new if (x[1]["type"], x[1]["value"]) in self.intel.known]      # the others are not loaded yet, or allowed
        if not new:
            return
        # With a large feed, first list what was ever seen here and compare, instead of one search per indicator.
        seen = self.values_seen() if len(new) > 50 else None
        search = new if seen is None else [x for x in new if x[1]["value"] in seen]
        reports = []
        for _, s in search:
            r = self.ix.call("POST", "/wazuh-alerts-*/_search?ignore_unavailable=true", {"size": 0, "query": intel.look_back(s["type"], s["value"]), "aggs": {
                "a": {"terms": {"field": "agent.id", "size": 200}, "aggs": {"n": {"terms": {"field": "agent.name", "size": 1}}, "first": {"min": {"field": "timestamp"}}, "last": {"max": {"field": "timestamp"}}}}}})
            for b in r.get("aggregations", {}).get("a", {}).get("buckets", []):
                name = b["n"]["buckets"][0]["key"] if b["n"]["buckets"] else b["key"]
                reports.append({"pingfence": {"kind": "intel", "type": s["type"], "value": s["value"], "source": s["source"], "agent": b["key"], "agent_name": name, "count": b["doc_count"],
                                              "first": b["first"]["value_as_string"], "last": b["last"]["value_as_string"]},
                                "sensor": {{"address": "remote_ip", "hash": "sha256", "domain": "domain"}[s["type"]]: s["value"]}})
        self.api.events(reports)
        self.ix.bulk([x for i, _ in new for x in ({"update": {"_index": "pingfence-intel", "_id": i}}, {"doc": {"checked": True}})])
        log(f"Searched stored alerts for {len(new)} new indicators, {len(reports)} found")

    def values_seen(self):
        seen = set()
        for f in [f for fields in intel.SEEN_IN.values() for f in fields]:
            after = None
            while True:
                c = {"size": 5000, "sources": [{"v": {"terms": {"field": f}}}], **({"after": after} if after else {})}
                r = self.ix.call("POST", "/wazuh-alerts-*/_search?ignore_unavailable=true", {"size": 0, "aggs": {"v": {"composite": c}}}).get("aggregations", {}).get("v", {})
                for b in r.get("buckets", []):
                    seen |= intel.spellings(str(b["key"]["v"]))
                after = r.get("after_key")
                if not after:
                    break
        return seen

    def update_feeds(self):
        """Only feeds that someone turned on in the app."""
        settings = self.state("feeds")
        for f in self.feeds:
            s = settings.get(f["id"]) or {}
            if not s.get("on") or (s.get("last") and now() - datetime.fromisoformat(s["last"]) < timedelta(hours=f["hours"])):
                continue
            try:
                found = intel.parse(f["format"], intel.download(f["url"]))
                if not found and not f.get("may_be_empty"):
                    raise ValueError("The feed was empty")
                stamp = now()
                have = {h["_id"] for h in self.ix.pages("pingfence-intel", {"term": {"source": f["name"]}}, [{"value": "asc"}, {"type": "asc"}], 5000, ["value"])}
                lines, until = [], (stamp + timedelta(days=f["keep_days"])).isoformat()
                for (kind, value), note in found.items():
                    i = intel.key(kind, f["id"] + value)
                    if i in have:
                        lines += [{"update": {"_index": "pingfence-intel", "_id": i}}, {"doc": {"expires": until}}]
                    else:
                        lines += [{"index": {"_index": "pingfence-intel", "_id": i}}, {"type": kind, "value": value, "source": f["name"], "note": note, "added": stamp.isoformat(), "expires": until, "allowed": False, "checked": False}]
                self.ix.bulk(lines)
                s = {"on": True, "last": stamp.isoformat(), "count": len(found), "error": ""}
            except Exception as e:
                s = dict(s, last=(now() - timedelta(hours=f["hours"] - 1)).isoformat(), error=str(e)[:200])      # try again in an hour
            log(f"Feed {f['name']}: {s.get('count', 0)} indicators {s['error']}")
            fresh = self.state("feeds")          # the switch may have been changed while downloading
            fresh[f["id"]] = dict(s, on=(fresh.get(f["id"]) or {}).get("on", False))
            self.ix.call("PUT", "/pingfence-state/_doc/feeds", {"updated": now().isoformat(), "details": fresh})

    # ---- custom detections

    def tactics_of(self, techniques):
        if techniques and not self.tactics:
            names = {t["id"]: t["name"] for t in self.api.call("GET", "/mitre/tactics?select=id,name&limit=500")["data"]["affected_items"]}
            offset, found = 0, {}
            while True:
                page = self.api.call("GET", f"/mitre/techniques?select=external_id,tactics&limit=500&offset={offset}")["data"]["affected_items"]
                found.update({t["external_id"]: [names[x] for x in t.get("tactics", []) if x in names] for t in page})
                offset += len(page)
                if len(page) < 500:
                    break
            self.tactics = found
        return sorted({x for t in techniques for x in self.tactics.get(t, [])})

    def detections(self):
        """Run the user's own searches over new alerts, and report matches as alerts."""
        import yaml
        reports, fired = [], {}
        for h in self.ix.pages("pingfence-detections", {"match_all": {}}, [{"_id": "asc"}], 500):
            d, i = h["_source"], h["_id"]
            try:
                if d.get("sigma") and not d.get("query"):
                    if d.get("error"):
                        continue
                    try:
                        parsed = yaml.safe_load(d["sigma"])
                    except yaml.YAMLError as e:
                        raise sigma.Unsupported(f"this is not valid YAML: {str(e)[:200]}") from None
                    d.update(sigma.convert(parsed), error="")
                    self.ix.call("POST", f"/pingfence-detections/_update/{i}?refresh=true", {"doc": {k: d[k] for k in ("name", "query", "severity", "about", "techniques", "error")}})
                if not d.get("on"):
                    continue
                window = max(1, min(int(d.get("minutes") or 60), 10080))
                # Reports made by Pingfence itself are left out, otherwise a search could match its own result forever.
                query = {"bool": {"filter": [{"query_string": {"query": d["query"], "default_operator": "AND", "lenient": True, "analyze_wildcard": True}}, {"range": {"timestamp": {"gte": f"now-{window}m"}}}],
                                  "must_not": [{"term": {"rule.groups": "pingfence"}}]}}
                r = self.ix.call("POST", "/wazuh-alerts-*/_search?ignore_unavailable=true", {"size": 0, "query": query, "aggs": {"a": {"terms": {"field": "agent.id", "size": 500}, "aggs": {
                    "last": {"max": {"field": "timestamp"}}, "s": {"top_hits": {"size": 100, "sort": [{"timestamp": "desc"}], "_source": ["agent.name", "timestamp", "rule.description", "data.srcuser", "data.dstuser", "data.srcip", "data.sensor", "data.win.eventdata.user", "data.win.eventdata.image"]}}}}}})
                # A wrong search can fail on the newest index only. The answer then looks like "nothing found".
                bad = r.get("_shards", {}).get("failures")
                if bad:
                    raise RuntimeError(json.dumps(bad[0].get("reason", {}).get("caused_by") or bad[0].get("reason", {})))
                for b in r.get("aggregations", {}).get("a", {}).get("buckets", []):
                    key, hits = f"{i}|{b['key']}", b["s"]["hits"]["hits"]
                    known = self.fired.get(key, "")
                    fresh = [x for x in hits if x["_source"]["timestamp"] > known]      # each alert counts once
                    count = len(fresh)
                    if count == 100:          # only the newest 100 came along
                        more = {"bool": {"filter": [query, {"term": {"agent.id": b["key"]}}] + ([{"range": {"timestamp": {"gt": known}}}] if known else [])}}
                        count = self.ix.call("POST", "/wazuh-alerts-*/_count?ignore_unavailable=true", {"query": more})["count"]
                    if count < max(1, int(d.get("threshold") or 1)):
                        continue
                    fired[key] = hits[0]["_source"]["timestamp"]
                    first = fresh[0]["_source"]
                    event = {"pingfence": {"kind": "detection", "name": d["name"], "detection": i, "severity": d.get("severity") or "medium", "agent": b["key"], "agent_name": first["agent"]["name"], "count": count,
                                           "example": first["rule"]["description"][:300], "techniques": d.get("techniques") or [], "tactics": self.tactics_of(d.get("techniques") or [])}}
                    for k in ("srcuser", "dstuser", "srcip", "sensor", "win"):
                        if k in first.get("data", {}):
                            event[k] = first["data"][k]
                    reports.append(event)
            except Exception as e:        # one bad detection must not stop the others
                refused = isinstance(e, sigma.Unsupported)
                text = str(e)[:400] if refused else "The search failed. Check it on the Hunt page. " + (str(e) or type(e).__name__)[:200]
                if d.get("error") != text and (refused or h["_source"].get("query")):       # a Sigma rule with an error is not tried again
                    self.ix.call("POST", f"/pingfence-detections/_update/{i}?refresh=true", {"doc": {"error": text}})
                continue
            if d.get("error"):
                self.ix.call("POST", f"/pingfence-detections/_update/{i}?refresh=true", {"doc": {"error": ""}})
        if reports:
            self.api.events(reports)
            self.fired.update(fired)      # only now: if the server did not take the reports, they are made again
            self.save()

    # ---- health

    def find_silent(self):
        before = self.state("silent")
        # A computer that is off, or was off in the last day, has a good reason to be silent.
        since = {a["name"]: before.get("on_since", {}).get(a["name"], now().isoformat()) for a in self.api.call("GET", "/agents?select=name&status=active&limit=10000")["data"]["affected_items"]}
        agents = {n for n, t in since.items() if now() - datetime.fromisoformat(t) >= timedelta(hours=24)}
        r = self.ix.call("POST", "/wazuh-alerts-*/_search?ignore_unavailable=true", {"size": 0, "query": {"range": {"timestamp": {"gte": "now-9d/d"}}}, "aggs": {
            "a": {"terms": {"field": "agent.name", "size": 500}, "aggs": {"i": {"terms": {"field": "agent.id", "size": 1}}, "l": {"terms": {"field": "location", "size": 100}, "aggs": {
                "d": {"date_histogram": {"field": "timestamp", "calendar_interval": "day", "format": "yyyy-MM-dd"}}}}}}}})
        found, ids = {}, {}
        for a in r.get("aggregations", {}).get("a", {}).get("buckets", []):
            ids[a["key"]] = a["i"]["buckets"][0]["key"]
            for l in a["l"]["buckets"]:
                found[(a["key"], l["key"])] = {d["key_as_string"]: d["doc_count"] for d in l["d"]["buckets"]}
        new, silent = silent_sources(found, now().date(), set(before.get("sources", [])), agents)
        self.api.events([{"pingfence": {"kind": "silent", "agent": ids[a], "agent_name": a, "source": s}} for a, s in map(json.loads, sorted(new))])
        self.ix.call("PUT", "/pingfence-state/_doc/silent", {"updated": now().isoformat(), "details": {"sources": sorted(silent), "on_since": since}})

    def check_audit(self):
        entries = [h["_source"] for h in self.ix.pages("pingfence-audit", {"match_all": {}}, [{"seq": "asc"}], 5000)]
        problem = audit.verify(entries, *self.audit_mark)
        if problem is None and entries:
            self.audit_mark = [entries[-1]["seq"], entries[-1]["hash"]]
        self.ix.call("PUT", "/pingfence-state/_doc/audit", {"updated": now().isoformat(), "message": problem or "", "details": {"ok": problem is None, "entries": len(entries)}})
        if problem:
            log("Audit log problem:", problem)

    def side_job(self, name, seconds, job):
        """A problem here must not stop incidents from being built."""
        if self.due(name, seconds):
            try:
                job()
            except Exception as e:
                log(f"{name} will be tried again:", str(e)[:300])

    # ---- main loop

    def heartbeat(self, message, **details):
        self.ix.call("PUT", "/pingfence-state/_doc/engine", {"updated": now().isoformat(), "message": message, "details": details})
        with open(os.path.join(DATA, "alive"), "w") as f:
            f.write(now().isoformat())

    def cycle(self):
        self.side_job("Actions", 0, self.automation.work)
        if not self.due("alerts", EVERY):
            return
        self.side_job("Threat list", 30, self.load_intel)
        self.closed_by_analyst()         # every time: what comes after an incident was closed must open a new one
        count, changed = self.read_alerts()
        self.store(changed.values())      # before the state is saved: after a crash the same alerts are read again, with the same result
        self.automation.suggest([i for i in changed.values() if now() - i.last < timedelta(days=1)], self.intel.allowed)      # not for old history
        if self.cursor:
            cut = min(now(), parse_time(self.cursor)) - timedelta(seconds=LONG_OVERLAP * 1.5)
            self.seen = {k: v for k, v in self.seen.items() if parse_time(v) > cut}
        self.correlator.forget(now())
        if self.due("save", 60 if count else 600):      # after a crash, what came later is read again
            self.save()
        if changed:
            log(f"{count} new alerts, {len(changed)} incidents created or updated")
            self.next["Risk"] = 0
        self.side_job("Risk", 600, self.risk)
        self.side_job("Search for new indicators", 30, self.look_back)
        self.side_job("Custom detections", 30, self.detections)
        self.side_job("Feeds", 60, self.update_feeds)
        self.side_job("Silent sources", 3600, self.find_silent)
        self.side_job("Audit check", 600, self.check_audit)
        self.heartbeat("Running", alerts=count, incidents=sum(i.open for i in self.correlator.incidents.values()))


def main():
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    os.makedirs(DATA, exist_ok=True)
    ix = Indexer(os.environ["INDEXER_URL"], os.environ.get("INDEXER_USERNAME", "admin"), os.environ["INDEXER_PASSWORD"], os.environ["CA_FILE"])
    api = Api(os.environ["API_URL"], os.environ.get("API_USERNAME", "wazuh-wui"), os.environ["API_PASSWORD"])
    tick = min(EVERY, 5)
    engine, ready, wait = Engine(ix, api), False, tick
    log("Started")
    while True:
        try:
            if not ready:
                engine.prepare()
                ready = True
            engine.cycle()
            wait = tick
        except Exception as e:             # the indexer may be starting, or full: keep trying, more slowly
            log("Will try again:", type(e).__name__, str(e)[:300])
            wait = min(wait * 2, 300)
            engine = Engine(ix, api) if ready else engine      # forget half-done work and go on from the saved state
        time.sleep(wait)


if __name__ == "__main__":
    main()
