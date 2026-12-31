"""Threat intelligence: known bad addresses, domains and file checksums, and vulnerabilities attackers are using.

Indicators are kept in pingfence-intel. Analysts add their own in the app. Public feeds are off until someone turns them on,
because they download from outside services. New indicators are also searched for in alerts that are already stored.
"""
import csv
import hashlib
import io
import ipaddress
import json
import re
import urllib.parse
import urllib.request

LIMIT = 60 * 1024 * 1024
HASH = re.compile(r"^[0-9a-f]{64}$")
DOMAIN = re.compile(r"^(?=.{4,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$")
CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")
# Shared hosting and services: a bad file there does not make the whole domain bad.
SHARED = {"github.com", "raw.githubusercontent.com", "gitlab.com", "bitbucket.org", "google.com", "drive.google.com", "docs.google.com", "dropbox.com", "discord.com", "cdn.discordapp.com",
          "microsoft.com", "onedrive.live.com", "amazonaws.com", "s3.amazonaws.com", "cloudfront.net", "apple.com", "icloud.com", "pastebin.com", "archive.org", "telegram.org", "t.me"}


def classify(value):
    """(type, cleaned value), or None if it is not a usable indicator."""
    v = value.strip().strip('"').lower().replace("[.]", ".").replace("hxxp", "http")
    if "://" in v:
        v = urllib.parse.urlsplit(v).hostname or ""
    v = v.rstrip(".")
    try:
        ip = ipaddress.ip_address(v)
        ip = getattr(ip, "ipv4_mapped", None) or ip
        return ("address", str(ip)) if ip.is_global else None       # never local addresses
    except ValueError:
        pass
    if HASH.match(v):
        return "hash", v
    if DOMAIN.match(v) and v not in SHARED:
        return "domain", v
    return ("cve", v.upper()) if CVE.match(v.upper()) else None


def parse(kind, data):
    """Indicators in a feed: {(type, value): note}. A line that is not understood is skipped."""
    text, out = data.decode("utf-8", "replace"), {}
    if kind == "kev":
        for v in json.loads(text)["vulnerabilities"]:
            c = classify(v["cveID"])
            if c:
                out[c] = "Used by attackers: " + v.get("vulnerabilityName", "")[:200]
        return out
    for row in csv.reader(line for line in io.StringIO(text) if line.strip() and not line.startswith(("#", "//"))):
        for cell in row if kind == "csv" else row[:1]:
            c = classify(cell.split("#")[0].split(":")[0] if kind == "list" and cell.count(":") == 1 and "//" not in cell else cell.split(" #")[0])
            if c:
                out[c] = ""
    return out


def download(url):
    if not url.startswith("https://"):
        raise ValueError("Feeds must use https")
    req = urllib.request.Request(url, headers={"User-Agent": "threat-feed-reader"})       # says nothing about this installation
    with urllib.request.urlopen(req, timeout=60) as r:
        data = r.read(LIMIT + 1)
    if len(data) > LIMIT:
        raise ValueError("The feed is too large")
    return data


def key(kind, value):
    return hashlib.sha256(f"{kind}:{value}".encode()).hexdigest()[:40]


class Intel:
    def __init__(self):
        self.known = {}          # (type, value) -> (source, note)
        self.allowed = set()     # (type, value)

    def match(self, entities):
        """Indicators in an event. A subdomain of a bad domain counts too."""
        found = []
        for kind, value in entities:
            names = [value]
            if kind == "domain":
                parts = value.split(".")
                names = [".".join(parts[i:]) for i in range(len(parts) - 1)]
            hit = next((n for n in names if (kind, n) in self.known or (kind, n) in self.allowed), None)       # the closest name decides
            if hit and (kind, hit) in self.known:
                found.append((kind, hit) + self.known[(kind, hit)])
        return found


W = "data.win.eventdata."
SEEN_IN = {"address": ["data.srcip", "data.dstip", "data.src_ip", "data.dest_ip", W + "destinationIp", W + "sourceIp", W + "ipAddress", "data.aws.sourceIPAddress", "data.office365.ClientIP", "data.sensor.remote_ip"],
           "hash": ["syscheck.sha256_after", "data.sensor.sha256", W + "hashes"],
           "domain": [W + "queryName", "data.dns.question.name", "data.sensor.domain"], "url": ["data.url"]}


def look_back(kind, value):
    """Search for one indicator in stored alerts: any way to write it, and subdomains of a bad domain."""
    def wild(fields, *patterns):
        return [{"wildcard": {f: {"value": p, "case_insensitive": True}}} for f in fields for p in patterns]
    if kind == "address":
        forms = [value] + ([ipaddress.ip_address(value).exploded] if ":" in value else ["::ffff:" + value])
        ask = wild(SEEN_IN["address"], *forms) + [{"match_phrase": {"full_log": f}} for f in forms]
    elif kind == "hash":
        ask = wild(SEEN_IN["hash"], f"*{value}*") + [{"match_phrase": {"full_log": value}}]
    else:
        ask = wild(SEEN_IN["domain"], value, value + ".", "*." + value, "*." + value + ".") + [{"match_phrase": {"full_log": value}}, {"wildcard": {"full_log": {"value": "*." + value}}}]
        ask += wild(SEEN_IN["url"], *(start + value + end for start in ("*://", "*.") for end in ("", "/*", ":*")))
    return {"bool": {"should": ask, "minimum_should_match": 1, "must_not": [
        # Not a sighting: earlier reports about the same value, and the log of our own fixes ("block address ...").
        {"term": {"rule.groups": "threat_intel"}}, {"terms": {"rule.id": ["119000", "119001", "119002", "119003"]}}]}}


def spellings(value):
    """What a stored value can be on the list as."""
    v = value.lower().rstrip(".")
    if "://" in v:
        v = (urllib.parse.urlsplit(v).hostname or "") if v.count("[") == v.count("]") else ""
    if "sha256=" in v:
        return {p[7:] for p in v.split(",") if p.startswith("sha256=")}
    try:
        ip = ipaddress.ip_address(v)
        return {str(getattr(ip, "ipv4_mapped", None) or ip)}
    except ValueError:
        return {v} | {".".join(v.split(".")[i:]) for i in range(1, v.count("."))}
