"""Log of what analysts and playbooks did. Same format as Audit in the app: every entry holds the checksum of the one before."""
import hashlib
from datetime import datetime, timezone

FIELDS = {"seq": {"type": "long"}, "time": {"type": "date"}, "actor": {"type": "keyword"}, "action": {"type": "keyword"}, "target": {"type": "keyword", "ignore_above": 1024},
          "details": {"type": "text"}, "prev": {"type": "keyword"}, "hash": {"type": "keyword"}}


def checksum(e):
    parts = [str(e["seq"]), e["time"], e["actor"], e["action"], e["target"], e["details"], e["prev"]]
    return hashlib.sha256("\n".join(p.replace("\n", " ") for p in parts).encode()).hexdigest()


def write(ix, action, target, details="", actor="playbook"):
    for _ in range(20):
        hits = ix.call("POST", "/pingfence-audit/_search", {"size": 1, "sort": [{"seq": "desc"}]})["hits"]["hits"]
        last = hits[0]["_source"] if hits else {"seq": 0, "hash": ""}
        e = {"seq": last["seq"] + 1, "time": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "actor": actor, "action": action.replace("\n", " "),
             "target": target.replace("\n", " "), "details": details.replace("\n", " "), "prev": last["hash"]}
        e["hash"] = checksum(e)
        try:
            ix.call("PUT", f"/pingfence-audit/_create/{e['seq']}?refresh=true", e)
            return
        except RuntimeError as err:
            if " 409 " not in str(err):
                raise
    raise RuntimeError("The audit log is busy")


def verify(entries, known_seq=0, known_hash=""):
    """First problem in the log, or None. `known_*` is the newest entry seen before, kept outside the indexer."""
    prev, n = "", 0
    for e in entries:
        n += 1
        if any(not isinstance(e.get(k), str) for k in ("time", "actor", "action", "target", "details", "prev", "hash")):
            return f"Entry {n} was changed"
        if e.get("seq") != n:
            return f"Entry {n} is missing"
        if e["prev"] != prev or e["hash"] != checksum(e):
            return f"Entry {n} was changed"
        if n == known_seq and e["hash"] != known_hash:
            return f"The log was rewritten up to entry {n}"
        prev = e["hash"]
    return f"Entries after {n} were removed" if n < known_seq else None
