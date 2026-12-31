"""Turns a Sigma rule into a search over stored alerts. Parts of Sigma that cannot be translated exactly are refused, never guessed."""
import fnmatch
import re

LEVELS = {"informational": "low", "low": "low", "medium": "medium", "high": "high", "critical": "critical"}
W = "data.win.eventdata."
# Sigma field -> fields in stored alerts (Windows Sysmon, the Pingfence sensor, Linux audit).
FIELDS = {
    "image": [W + "image", "data.sensor.process", "data.audit.exe"], "commandline": [W + "commandLine", "data.sensor.command", "data.audit.command"],
    "parentimage": [W + "parentImage", "data.sensor.parent"], "parentcommandline": [W + "parentCommandLine"], "originalfilename": [W + "originalFileName"],
    "user": [W + "user", "data.sensor.user", "data.srcuser", "data.dstuser"], "targetfilename": [W + "targetFilename", "data.sensor.file", "syscheck.path"],
    "targetobject": [W + "targetObject"], "details": [W + "details"], "destinationip": [W + "destinationIp", "data.dstip", "data.sensor.remote_ip"], "sourceip": [W + "sourceIp", "data.srcip"],
    "destinationport": [W + "destinationPort", "data.dstport"], "destinationhostname": [W + "destinationHostname"], "queryname": [W + "queryName", "data.sensor.domain"],
    "imageloaded": [W + "imageLoaded"], "hashes": [W + "hashes", "data.sensor.sha256", "syscheck.sha256_after"], "eventid": ["data.win.system.eventID"], "provider_name": ["data.win.system.providerName"],
    "channel": ["data.win.system.channel"], "currentdirectory": [W + "currentDirectory"], "integritylevel": [W + "integrityLevel"], "targetusername": [W + "targetUserName"], "logontype": [W + "logonType"],
    "ipaddress": [W + "ipAddress"], "servicename": [W + "serviceName"], "scriptblocktext": [W + "scriptBlockText"], "eventname": ["data.aws.eventName"], "eventsource": ["data.aws.eventSource"],
    "operation": ["data.office365.Operation"], "exe": ["data.audit.exe", "data.sensor.process"], "comm": ["data.audit.command"],
}
SOURCES = {  # logsource -> filter, so a process rule does not match, for example, file events
    ("windows", "process_creation"): "data.win.system.eventID:1", ("windows", "network_connection"): "data.win.system.eventID:3", ("windows", "image_load"): "data.win.system.eventID:7",
    ("windows", "file_event"): "data.win.system.eventID:11", ("windows", "registry_set"): "data.win.system.eventID:13", ("windows", "registry_event"): "data.win.system.eventID:(12 OR 13 OR 14)",
    ("windows", "dns_query"): "data.win.system.eventID:22", ("windows", "security"): "data.win.system.channel:Security", ("windows", "system"): "data.win.system.channel:System",
    ("macos", "process_creation"): "data.sensor.event:exec", ("macos", "file_event"): "(data.sensor.event:create OR syscheck.path:*)",
    ("linux", "process_creation"): "(data.sensor.event:exec OR data.audit.type:SYSCALL)", ("linux", "file_event"): "syscheck.path:*",
    ("aws", "cloudtrail"): "data.integration:aws", ("m365", "audit"): "data.integration:office365", ("github", "audit"): "data.integration:github",
}


class Unsupported(ValueError):
    pass


def escape(v, wild=True):
    out, i = "", 0
    while i < len(v):
        c = v[i]
        if c == "\\" and i + 1 < len(v) and v[i + 1] in "*?\\":      # Sigma: \* is a real star, \\ one backslash
            out += "\\" + v[i + 1]
            i += 2
            continue
        out += c if wild and c in "*?" else "\\" + c if c in '\\+-=&|><!(){}[]^"~*?:/ ' or c.isspace() else c
        i += 1
    # < and > cannot be escaped in this query language; a ? stands for exactly that one character.
    return out.replace("\\<", "?").replace("\\>", "?")


def any_case(v):
    """The value as a regular expression that ignores upper and lower case, as Sigma asks. Stored fields do not."""
    out, i = "", 0
    while i < len(v):
        c = v[i]
        if c == "\\" and i + 1 < len(v) and v[i + 1] in "*?\\":
            out += "\\" + v[i + 1]
            i += 2
            continue
        if c in "*?":
            out += {"*": ".*", "?": "."}[c]
        elif c.isalpha() and len(c.upper()) == 1 and c.lower() != c.upper():
            out += f"[{c.lower()}{c.upper()}]"
        else:
            out += c if c.isalnum() else "\\" + c
        i += 1
    return out


def one(field, mods, value, product=""):
    names = FIELDS.get(field.lower())
    if not names:
        raise Unsupported(f"the field {field} is not known here")
    if product == "linux" and field.lower() == "commandline":
        raise Unsupported("Linux computers do not send the whole command line")
    if value is None or value == "":
        return "(" + " AND ".join(f"NOT {n}:*" for n in names) + ")"
    v = str(value)
    if "re" in mods:
        raise Unsupported("regular expressions (|re) cannot be translated")
    kinds = [m for m in mods if m not in ("all", "cased", "windash")]
    if kinds not in ([], ["contains"], ["startswith"], ["endswith"]):
        raise Unsupported(f"|{kinds[0]} cannot be translated")
    tests = []
    for form in [v] + ([v.replace("-", "/", 1)] if "windash" in mods and "-" in v else []):
        text, star = (escape(form), "*") if "cased" in mods else (any_case(form), ".*")
        text = (star if kinds in (["contains"], ["endswith"]) else "") + text + (star if kinds in (["contains"], ["startswith"]) else "")
        if len(text) > 950:
            raise Unsupported("one of its values is too long to search for")
        tests.append(text if "cased" in mods else f"/{text}/")
    return "(" + " OR ".join(f"{n}:{t}" for n in names for t in tests) + ")"


def selection(s, product=""):
    if isinstance(s, list):
        if all(isinstance(x, dict) for x in s):
            return "(" + " OR ".join(selection(x, product) for x in s) + ")"
        raise Unsupported("searching for loose words without a field is not possible")
    if not isinstance(s, dict) or not s:
        raise Unsupported("a selection is empty")
    parts = []
    for key, value in s.items():
        field, *mods = str(key).split("|")
        values = value if isinstance(value, list) else [value]
        found = [one(field, mods, v, product) for v in values]
        if not found:
            raise Unsupported(f"{field} has no values")
        parts.append("(" + (" AND " if "all" in mods else " OR ").join(found) + ")")
    return "(" + " AND ".join(parts) + ")"


def condition(text, selections):
    text = re.sub(r"\s+", " ", str(text)).strip()
    if "|" in text or " near " in text:
        raise Unsupported("counting conditions need a threshold instead; set it in Pingfence")
    out, parts = [], re.findall(r"\(|\)|\b(?:1|all) of (?:them|[\w*]+)|[\w*]+", text)
    if "".join(parts).replace(" ", "") != text.replace(" ", ""):
        raise Unsupported("the condition has unknown signs")
    for p in parts:
        low = p.lower()
        if low in ("and", "or", "not"):
            out.append(low.upper())
        elif p in "()":
            out.append(p)
        elif " of " in p:
            how, which = p.split(" of ")
            names = [n for n in selections if (which == "them" and not n.startswith("_")) or fnmatch.fnmatchcase(n, which)]
            if not names:
                raise Unsupported(f"nothing is named {which}")
            out.append("(" + (" OR " if how == "1" else " AND ").join(selections[n] for n in names) + ")")
        elif p in selections:
            out.append(selections[p])
        else:
            raise Unsupported(f"nothing is named {p}")
    # Lucene has no real order of AND and OR, so make it explicit.
    return group(out)


def group(tokens):
    def expr(i):
        ors, i = [], i
        while True:
            ands = []
            while True:
                negate = False
                while i < len(tokens) and tokens[i] == "NOT":
                    negate, i = not negate, i + 1
                if i >= len(tokens) or tokens[i] in ("AND", "OR", ")"):
                    raise Unsupported("the condition is not complete")
                if tokens[i] == "(":
                    inner, i = expr(i + 1)
                    if i >= len(tokens) or tokens[i] != ")":
                        raise Unsupported("a bracket is missing")
                    i += 1
                else:
                    inner, i = tokens[i], i + 1
                ands.append(f"(*:* AND NOT {inner})" if negate else inner)
                if i < len(tokens) and tokens[i] == "AND":
                    i += 1
                    continue
                break
            ors.append(ands[0] if len(ands) == 1 else "(" + " AND ".join(ands) + ")")
            if i < len(tokens) and tokens[i] == "OR":
                i += 1
                continue
            break
        return (ors[0] if len(ors) == 1 else "(" + " OR ".join(ors) + ")"), i
    out, end = expr(0)
    if end != len(tokens):
        raise Unsupported("the condition has a word or bracket too many")
    return out


def convert(rule):
    """{'name', 'query', 'severity', 'techniques', 'about'} for a parsed Sigma rule."""
    if not isinstance(rule, dict) or not isinstance(rule.get("detection"), dict) or not rule.get("title"):
        raise Unsupported("this is not a Sigma rule: title or detection is missing")
    d = rule["detection"]
    if "condition" not in d:
        raise Unsupported("the condition is missing")
    source = rule.get("logsource") or {}
    if not isinstance(source, dict):
        raise Unsupported("the log source is not complete")
    product, kind = str(source.get("product", "")).lower(), str(source.get("category") or source.get("service") or "").lower()
    base = SOURCES.get((product, kind))
    if base is None:
        raise Unsupported(f"the log source {product or '?'} / {kind or '?'} is not supported for Sigma rules here")
    selections = {str(k): selection(v, product) for k, v in d.items() if k not in ("condition", "timeframe")}
    conditions = d["condition"] if isinstance(d["condition"], list) else [d["condition"]]
    query = f"{base} AND (" + " OR ".join(condition(c, selections) for c in conditions) + ")"
    return {"name": str(rule["title"])[:200], "query": query, "severity": LEVELS.get(str(rule.get("level", "medium")).lower(), "medium"), "about": str(rule.get("description") or "").strip()[:1000],
            "techniques": sorted({t.split(".", 1)[1].upper() for t in rule.get("tags") or [] if re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", str(t).lower())})}
