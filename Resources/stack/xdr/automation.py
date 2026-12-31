"""Playbooks. They suggest an action for an incident; a person approves it, unless that playbook was set to act by itself.

Every action is one of the fixed actions of pingfence-fix.sh, is written to the audit log first, and can be undone where that makes sense.
"""
import hashlib
import json
import uuid
from datetime import datetime, timedelta, timezone

import audit
from correlate import is_public

UNDO = {"block-address": "unblock-address", "isolate": "release", "quarantine": "restore", "disable-user": "enable-user", "disable-startup": "enable-startup"}
SPACE = uuid.UUID("8f1c5a52-6d0b-4c0e-9a56-3f1f0c7e1d11")


def propose(incident, playbooks):
    """Actions the playbooks suggest for an incident: [(playbook, action, host, agent id, target, reason)]."""
    out = []
    for p in playbooks:
        when, found = p["when"], {}
        if incident.score < when.get("min_score", 0) or (when.get("pattern") and not incident.sequences):
            continue
        for e in incident.events:
            if not e["agent"] or e["agent"] == "000":
                continue
            ent = [tuple(x) for x in e["entities"]]
            if "intel" in when:
                values = [i for i in e.get("intel", []) if i[0] == when["intel"]]
                if p["action"] == "quarantine":
                    files = [v for k, v in ent if k == "file"]
                    for _, value, source, _ in values:
                        if len(files) == 1 and files[0].startswith("/"):       # exactly one file, so the checksum is certainly its own
                            found[(e["host"], e["agent"], f"{value}:{files[0]}")] = f"On the threat list from {source}"
                else:
                    for _, value, source, _ in values:
                        found[(e["host"], e["agent"], value)] = f"On the threat list from {source}"
            elif "techniques" in when:
                if any(t.split(".")[0] in when["techniques"] for t in e["techniques"]) and e["count"] >= when.get("min_events", 1):
                    for k, v in ent:
                        if k == "address" and is_public(v):
                            found[(e["host"], e["agent"], v)] = f"{e['title']} ({e['count']} times)"
            elif e["points"] >= 20:
                found[(e["host"], e["agent"], "")] = incident.title()
        out += [(p, p["action"], host, agent, target, reason) for (host, agent, target), reason in found.items()
                if not (p["action"] == "block-address" and (not is_public(target) or ":" in target))]
    return out


class Automation:
    def __init__(self, ix, api, playbooks):
        self.ix, self.api, self.playbooks = ix, api, playbooks

    def modes(self):
        r = self.ix.call("GET", "/pingfence-state/_doc/playbooks", missing_ok=True)
        return (r.get("_source") or {}).get("details", {})

    def suggest(self, incidents, allowed=()):
        """`allowed`: (type, value) that the user marked as always allowed."""
        modes, stamp = self.modes(), datetime.now(timezone.utc).isoformat()
        active = [p for p in self.playbooks if modes.get(p["id"], "ask") != "off"]
        active.sort(key=lambda p: modes.get(p["id"], "ask") != "auto")       # if two suggest the same, the automatic one decides
        for i in incidents:
            for p, action, host, agent, target, reason in propose(i, active):
                if ({"block-address": "address", "quarantine": "hash"}.get(action), target.split(":")[0]) in allowed:
                    continue
                key = hashlib.sha256("|".join([i.id, action, host, target]).encode()).hexdigest()[:32]
                auto = modes.get(p["id"], "ask") == "auto"
                doc = {"incident": i.id, "playbook": p["id"], "name": p["name"], "action": action, "host": host, "agent": agent, "target": target, "reason": reason,
                       "status": "approved" if auto else "waiting", "decided_by": "playbook" if auto else "", "created": stamp, "updated": stamp, "message": "", "request": "", "undo": False}
                try:
                    self.ix.call("PUT", f"/pingfence-actions/_create/{key}?refresh=true", doc)      # once per incident, also after a restart
                except RuntimeError as e:
                    if " 409 " not in str(e):
                        raise

    def work(self):
        """Carry out approved actions and collect results."""
        q = {"terms": {"status": ["approved", "running"]}}
        for h in self.ix.call("POST", "/pingfence-actions/_search?ignore_unavailable=true", {"size": 100, "seq_no_primary_term": True, "query": q}).get("hits", {}).get("hits", []):
            try:
                self.work_on(h)
            except Exception as e:        # one action with a problem must not hold up the others
                print("An action will be tried again:", h["_id"], str(e)[:300], flush=True)

    def work_on(self, h):
        a, now = h["_source"], datetime.now(timezone.utc)
        age = now - datetime.fromisoformat(a["updated"].replace("Z", "+00:00"))
        action = UNDO[a["action"]] if a["undo"] else a["action"]
        request = str(uuid.uuid5(SPACE, h["_id"] + (f"undo{a.get('attempts') or ''}" if a["undo"] else "")))      # always the same, so the agent never does it twice
        target = str(uuid.uuid5(SPACE, h["_id"])) if action == "restore" else a["target"]
        if a["status"] == "approved":
            if self.change(h, status="running", request=request, message="Sent to the computer"):      # otherwise someone changed it a moment ago
                self.start(a, request, action, target)
            return
        r = self.ix.call("POST", "/wazuh-alerts-*/_search?ignore_unavailable=true", {"size": 20, "query": {"bool": {"filter": [{"term": {"data.pingfence.id": request}}]}}})["hits"]["hits"]
        # The request is reported by the server, the result only by the computer itself.
        states = {x["_source"]["data"]["pingfence"]["status"]: x["_source"]["data"]["pingfence"].get("message", "") for x in r
                  if x["_source"]["agent"]["id"] == ("000" if x["_source"]["data"]["pingfence"]["status"] == "requested" else a["agent"])}
        final = next((s for s in ("fixed", "failed", "not_applicable", "no_update") if s in states), None)
        if final == "fixed":
            self.change(h, status="undone" if a["undo"] else "done", message=states[final])
        elif final or age > timedelta(minutes=15):
            why = states[final] if final else "No answer from the computer"
            if a["undo"]:        # the action itself is still in force, so it can be undone again, with a new id
                self.change(h, status="done", undo=False, attempts=(a.get("attempts") or 0) + 1, message="Undo failed: " + why)
            else:
                self.change(h, status="failed", message=why)
        elif not states and age > timedelta(seconds=60):
            self.start(a, request, action, target)      # it did not get as far as the logs, so it was not sent either
        elif "requested" in states and "running" not in states and age > timedelta(seconds=20):
            self.deliver(a["agent"], request, action, target)       # lost while the agent was restarting; the agent runs an id only once

    def start(self, a, request, action, target):
        """First the logs, then the action: nothing is done that is not written down."""
        audit.write(self.ix, "response-" + action, a["host"], f"{target} for {a['incident']}", a["decided_by"] or "playbook")
        self.api.events([{"pingfence": {"kind": "fix", "id": request, "action": action, "target": target, "status": "requested", "agent": a["agent"], "agent_name": a["host"],
                                        "message": "Requested by " + (a["decided_by"] or "playbook")}}])
        self.deliver(a["agent"], request, action, target)

    def deliver(self, agent, request, action, target):
        import base64
        try:
            self.api.call("PUT", f"/active-response?agents_list={agent}", {"command": "!pingfence-fix", "arguments": [request, action, base64.urlsafe_b64encode(target.encode()).decode()]})
        except RuntimeError as e:
            print("The computer cannot be reached now, trying again:", str(e)[:200], flush=True)

    def change(self, hit, **fields):
        """Update only if nobody changed it since it was read."""
        fields["updated"] = datetime.now(timezone.utc).isoformat()
        try:
            self.ix.call("POST", f"/pingfence-actions/_update/{hit['_id']}?refresh=true&if_seq_no={hit['_seq_no']}&if_primary_term={hit['_primary_term']}", {"doc": fields})
            return True
        except RuntimeError as e:
            if " 409 " in str(e):
                return False
            raise


def silent_sources(buckets, today, announced, agents, quiet={"sca", "vulnerability-detector", "rootcheck", "wazuh-monitord", "wazuh-remoted", "wazuh-agent"}):
    """Sources that usually report every day and stopped. `buckets`: {(agent, source): {day: alerts}}."""
    silent = set()
    for (agent, source), days in buckets.items():
        if agent not in agents or source in quiet or "active-responses.log" in source:
            continue
        past = [days.get((today - timedelta(days=d)).isoformat(), 0) for d in range(2, 9)]
        recent = days.get(today.isoformat(), 0) + days.get((today - timedelta(days=1)).isoformat(), 0)
        if sum(n >= 5 for n in past) >= 5 and recent == 0:
            silent.add(json.dumps([agent, source]))
    return silent - announced, silent
