#!/usr/bin/env python3
"""
soc_assistant.py - a SOC Tier-1 assistant / playbook runner. Offline, Ollama optional.

You give it logs. It does the T1 workflow:
  1. TRIAGE        : parses logs, detects anomalies with rules + statistics, extracts IOCs,
                     scopes (IPs / users / hosts / time), severity + escalate decision
  2. CONTAINMENT   : concrete steps filled with the real IPs / users / hosts found
  3. ERADICATION
  4. RECOVERY
  5. LESSONS LEARNED + mitigation report (detection rules + hardening)

Why hybrid: the rules/statistics find the anomalies (repeatable, no hallucination).
The local LLM (Ollama) only explains and connects the dots from the FINDINGS, it never sees
"free" logs to invent from. No Ollama? Everything still works (rules + playbooks).

Detects: brute force, password spray, success-after-failures (possible compromise), web attacks
(SQLi / XSS / traversal / scanners), C2 beaconing (regular-interval outbound), log cleared,
encoded PowerShell, credential dumping, shadow-copy deletion, new users / admin group changes,
new services / scheduled tasks, LOLBins, traffic spikes (statistical), off-hours logins,
logins from sources never seen in a baseline log (--baseline), and impossible travel
(needs a GeoIP source: --geo-csv, --geoip or --geo-online).

Log formats: plain text (syslog, auth.log, Apache/Nginx, firewall, Windows events as text), JSON / NDJSON
(Wazuh alerts, Splunk/Elastic exports, Windows events as JSON) and CSV (e.g. PowerShell Export-Csv).
Windows CSV export that keeps the IPs / users (the Message column):
  Get-WinEvent -FilterHashtable @{LogName='Security';Id=4624,4625} | Select TimeCreated,Id,MachineName,Message | Export-Csv sec.csv -NoTypeInformation

Usage:
  python soc_assistant.py --logs auth.log web.log
  python soc_assistant.py --logs events.txt --baseline normal_week.log --model llama3.2:3b
  python soc_assistant.py --logs events.txt --no-llm
  python soc_assistant.py --logs vpn.log --geo-csv geo.csv      # impossible travel (offline, your own IP->location list)
  python soc_assistant.py --logs vpn.log --geo-online           # impossible travel via ip-api.com (sends public IPs to that site)
  python soc_assistant.py --logs vpn.log --geoip GeoLite2-City.mmdb   # needs: pip install geoip2
  python soc_assistant.py --logs events.txt --chat          # ask follow-up questions after the report
Output (folder soc_out): incident_report.md, iocs.csv, findings.json
Python 3.8+, no extra packages.
"""
import argparse, collections, csv, datetime as dt, ipaddress, json, math, pathlib, re, statistics, sys, time, urllib.error, urllib.request

SEV = {1: "Low", 2: "Medium", 3: "High", 4: "Critical"}
MON = {m: i for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}
YEAR = dt.datetime.now().year

# ------------------------------------------------------------------ parsing
def parse_ts(line):
    m = re.search(r"(\d{4})-(\d\d)-(\d\d)[T ](\d\d):(\d\d):(\d\d)", line)
    try:
        if m: return dt.datetime(*map(int, m.groups()))
        m = re.search(r"(\d\d)/([A-Z][a-z]{2})/(\d{4}):(\d\d):(\d\d):(\d\d)", line)
        if m: return dt.datetime(int(m[3]), MON[m[2]], int(m[1]), int(m[4]), int(m[5]), int(m[6]))
        m = re.search(r"\b([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d\d):(\d\d):(\d\d)", line)
        if m: return dt.datetime(YEAR, MON[m[1]], int(m[2]), int(m[3]), int(m[4]), int(m[5]))
    except (KeyError, ValueError):
        return None
    return None

IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d)(?!\.\d)")
SRC_RE = re.compile(r"(?:\bfrom|src(?:_?ip)?|source(?: network)? address|ipaddress|client|remote_addr|rhost)[=:\s]+((?:\d{1,3}\.){3}\d{1,3})", re.I)
DST_RE = re.compile(r"(?:dst(?:_?ip)?|dest(?:ination)?(?:_?ip)?|\bto|outbound)[=:\s]+((?:\d{1,3}\.){3}\d{1,3})", re.I)
USER_RE = re.compile(r"(?:\bfor (?:invalid user )?|user(?:name)?[=:\s]+|account name:\s+|targetusername[=:\s]+|invalid user )([A-Za-z0-9_.\-$@\\]+)", re.I)
HOST_RE = re.compile(r"(?:computer(?:name)?|host(?:name)?|workstation(?:name)?)[=:\s]+([A-Za-z0-9_.\-]+)", re.I)
SYSLOG_HOST = re.compile(r"^[A-Z][a-z]{2}\s+\d+\s+[\d:]+\s+([A-Za-z0-9_.\-]+)\s")
BAD_USERS = {"which", "failed", "logon", "account", "from", "for", "invalid", "unknown", "-", "none", "user", "the", "with", "id", "name"}
FAIL = re.compile(r'\b4625\b|failed password|authentication failure|login failed|failed login|logon failure|an account failed to log on|HTTP/[\d.]+"\s+401\b', re.I)
SUCCESS = re.compile(r"\b4624\b|accepted (?:password|publickey)|logon success|login successful|successful login|session opened for user", re.I)
STATUS = re.compile(r'HTTP/[\d.]+"\s+(\d{3})')


def valid_ip(s):
    try: return ipaddress.ip_address(s)
    except ValueError: return None

def is_public(s):
    a = valid_ip(s); return bool(a and a.is_global)

def first_user(line):
    for m in USER_RE.finditer(line):
        u = m.group(1).strip(".,;:")
        if u.lower() not in BAD_USERS and not u.endswith("$") and not re.fullmatch(r"\d+", u):
            return u
    return ""

def derive(line):
    """Pull src ip / dst ip / user / host out of free text with regexes."""
    m = SRC_RE.search(line); ips = [i for i in IPV4.findall(line) if valid_ip(i)]
    ip = m.group(1) if m and valid_ip(m.group(1)) else (ips[0] if ips else "")
    d = DST_RE.search(line); dst = d.group(1) if d and valid_ip(d.group(1)) else ""
    h = HOST_RE.search(line) or SYSLOG_HOST.search(line)
    return ip, dst, first_user(line), h.group(1) if h else ""

# ---- structured logs (JSON / NDJSON / CSV): flattened to "key=value" text so the same detectors work
def norm(k): return re.sub(r"[^a-z0-9]", "", k.lower())

def flatten(o, path=""):
    if isinstance(o, dict):
        for k, v in o.items(): yield from flatten(v, f"{path}.{k}" if path else str(k))
    elif isinstance(o, list):
        for i, v in enumerate(o): yield from flatten(v, f"{path}.{i}")
    elif o not in (None, "", "-"):
        yield path, str(o)

TS_KEYS = ("timestamp", "timecreated", "systemtime", "timegenerated", "eventtime", "dateandtime", "datetime", "time", "date")
IP_KEYS = ("srcip", "sourceip", "ipaddress", "sourcenetworkaddress", "sourceaddress", "clientip", "remoteaddr", "remoteip", "srcaddr", "callerip", "src")
DST_KEYS = ("dstip", "destinationip", "destip", "dstaddr", "destinationaddress", "destaddr", "dst", "destination")
USER_KEYS = ("targetusername", "srcuser", "dstuser", "username", "accountname", "user")
HOST_KEYS = ("computername", "computer", "machinename", "agentname", "hostname", "devicename", "workstationname", "host")
RAW_KEYS = ("fulllog", "raw", "message", "msg", "log", "eventmessage")

def pick(items, keys, skip=""):
    for key in keys:
        for path, val in items:
            n = norm(path)
            if n.endswith(key) and not (skip and skip in n): return val
    return ""

def to_ts(v):
    if not v: return None
    if re.fullmatch(r"\d{10}(?:\.\d+)?|\d{13}", v):
        x = float(v); x = x / 1000 if x > 1e12 else x
        return dt.datetime.fromtimestamp(x, dt.timezone.utc).replace(tzinfo=None)
    return parse_ts(v)

def rec_from_obj(obj, src, n):
    items = list(flatten(obj))
    raw = pick(items, RAW_KEYS)
    rest = " ".join(f"{p.split('.')[-1]}={v[:200]}" for p, v in items if v != raw)
    line = re.sub(r"\s+", " ", ((raw[:2000] + " | ") if raw else "") + rest).strip()
    ip, dst, user, host = derive(line)
    v = pick(items, IP_KEYS);  ip = v if valid_ip(v) else ip
    v = pick(items, DST_KEYS); dst = v if valid_ip(v) else dst
    v = pick(items, USER_KEYS, "subject"); user = v if v and not v.endswith("$") else user
    host = pick(items, HOST_KEYS) or host
    return dict(src=src, n=n, line=line, ts=to_ts(pick(items, TS_KEYS)) or parse_ts(line), ip=ip, dst=dst, user=user, host=host)

def find_records(obj, depth=0):
    if isinstance(obj, list): return [x for x in obj if isinstance(x, dict)]
    if isinstance(obj, dict):
        best = []
        for v in obj.values():
            if depth < 3 and isinstance(v, (list, dict)):
                c = find_records(v, depth + 1)
                if len(c) > len(best): best = c
        return best or [obj]
    return []

def load_json(text, name):
    try: return find_records(json.loads(text))
    except ValueError:
        objs, bad = [], 0
        for ln in text.splitlines():
            if ln.strip():
                try: objs.append(json.loads(ln))
                except ValueError: bad += 1
        if bad: print(f"[!] {name}: skipped {bad} line(s) that are not valid JSON", file=sys.stderr)
        return [o for o in objs if isinstance(o, dict)]

def parse_logs(paths, fmt="auto"):
    recs = []
    for p in paths:
        path = pathlib.Path(p); name = path.name
        text = path.read_text(encoding="utf-8-sig", errors="ignore")
        kind = fmt
        if kind == "auto":
            ext = path.suffix.lower()
            kind = "json" if ext in (".json", ".jsonl", ".ndjson") else "csv" if ext == ".csv" else \
                   "json" if text.lstrip()[:1] in "[{" else "text"
        if kind == "json":
            recs += [rec_from_obj(o, name, i) for i, o in enumerate(load_json(text, name), 1)]
        elif kind == "csv":
            import io
            recs += [rec_from_obj(row, name, i) for i, row in enumerate(csv.DictReader(io.StringIO(text)), 1)]
        else:
            for n, raw in enumerate(text.splitlines(), 1):
                line = raw.strip()
                if not line: continue
                ip, dst, user, host = derive(line)
                recs.append(dict(src=name, n=n, line=line, ts=parse_ts(line), ip=ip, dst=dst, user=user, host=host))
    return recs

# ------------------------------------------------------------------ IOC extraction
URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.I)
DOM_RE = re.compile(r"\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|ru|cn|xyz|top|info|biz|co|me|cc|tk|ml|ga|cf|gq|app|dev|site|online|club|pw|ws|su)\b", re.I)
HASH_RE = re.compile(r"\b(?:[a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})\b")
MAIL_RE = re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.]+\b")

def defang(v):
    return v.replace("http", "hxxp").replace(".", "[.]") if v else v

def extract_iocs(recs):
    c = collections.defaultdict(collections.Counter)
    for r in recs:
        l = r["line"]
        for i in IPV4.findall(l):
            if is_public(i): c["ip"][i] += 1
        for u in URL_RE.findall(l): c["url"][u] += 1
        for d in DOM_RE.findall(l): c["domain"][d.lower()] += 1
        for h in HASH_RE.findall(l): c["hash"][h.lower()] += 1
        for e in MAIL_RE.findall(l): c["email"][e.lower()] += 1
    return c

# ------------------------------------------------------------------ detections
def finding(kind, sev, title, mitre, recs, note="", ips=(), users=(), hosts=(), count=None, key=None):
    ts = [r["ts"] for r in recs if r["ts"]]
    return dict(type=kind, severity=sev, title=title, mitre=mitre, note=note,
                ips=sorted({i for i in ips if i}), users=sorted({u for u in users if u}), hosts=sorted({h for h in hosts if h}),
                count=count if count is not None else len(recs), key_time=str(key) if key else "",
                first=str(min(ts)) if ts else "", last=str(max(ts)) if ts else "",
                evidence=[f"{r['src']}:{r['n']}  {r['line'][:220]}" for r in recs[:6]])

def max_window(times, minutes):
    times = sorted(times); best = j = 0
    for i, t in enumerate(times):
        while (t - times[j]).total_seconds() > minutes * 60: j += 1
        best = max(best, i - j + 1)
    return best

def det_auth(recs, a):
    out, fails, succ = [], collections.defaultdict(list), collections.defaultdict(list)
    for r in recs:
        if not r["ip"]: continue
        if FAIL.search(r["line"]): fails[r["ip"]].append(r)
        elif SUCCESS.search(r["line"]): succ[r["ip"]].append(r)
    for ip, fl in fails.items():
        times = [r["ts"] for r in fl if r["ts"]]
        best = max_window(times, a.window) if times else len(fl)
        if best < a.threshold: continue
        users = {r["user"] for r in fl}; ext = is_public(ip); hosts = {r["host"] for r in fl}
        later = [s for s in succ.get(ip, []) if not times or not s["ts"] or s["ts"] >= min(times)]
        scope = "external" if ext else "internal"
        out.append(finding("brute_force", 3 if (ext and best >= 3 * a.threshold) else 2,
                           f"Brute force: {len(fl)} failed logins from {scope} {ip} ({best} within {a.window} min)", "T1110",
                           fl, f"{len(users)} distinct account(s) targeted.", [ip], users, hosts))
        if len(users - {""}) >= 5:
            out.append(finding("password_spray", 3, f"Password spray: {ip} tried {len(users)} different accounts", "T1110.003",
                               fl, "One source, many accounts = spraying, not a single-user guess.", [ip], users, hosts))
        if later:
            out.append(finding("compromise_after_bf", 4, f"SUCCESSFUL login from {ip} after {len(fl)} failures - possible account compromise", "T1110 / T1078",
                               later + fl[-2:], "Treat as a real incident until proven otherwise.", [ip],
                               {s["user"] for s in later}, {s["host"] for s in later}, key=min((s["ts"] for s in later if s["ts"]), default=None)))
    return out

WEB = {
    "SQL injection": re.compile(r"union(?:\s|\+|%20)+select|(?:'|%27)(?:\s|\+|%20)*(?:or|and)(?:\s|\+|%20)+['\d]|or(?:\s|\+|%20)+1=1|information_schema|sleep\(\d|benchmark\(|(?:'|%27)--|xp_cmdshell", re.I),
    "XSS": re.compile(r"<script|%3cscript|onerror=|onload=|javascript:", re.I),
    "Path traversal": re.compile(r"\.\./|%2e%2e|/etc/passwd|\\windows\\win\.ini|boot\.ini", re.I),
    "Command injection": re.compile(r"(?:;|\||%3b|%7c)\s*(?:cat|ls|id|whoami|wget|curl|nc)\b|/bin/(?:ba)?sh", re.I),
    "Scanner UA": re.compile(r"sqlmap|nikto|nmap|gobuster|dirbuster|wpscan|acunetix|nessus|masscan", re.I),
}

def det_web(recs, a):
    out, by_ip = [], collections.defaultdict(lambda: collections.defaultdict(list))
    for r in recs:
        if not r["ip"] or "HTTP/" not in r["line"]: continue
        for name, rx in WEB.items():
            if rx.search(r["line"]): by_ip[r["ip"]][name].append(r)
    for ip, cats in by_ip.items():
        allr = list({id(r): r for v in cats.values() for r in v}.values())
        if len(allr) < 3: continue
        codes = collections.Counter(STATUS.search(r["line"]).group(1) for r in allr if STATUS.search(r["line"]))
        sev, note = (3 if len(allr) >= 20 else 2), "Status codes: " + ", ".join(f"{k} x{v}" for k, v in sorted(codes.items()))
        if codes.get("500"):
            sev = 3; note += " | 500 on injection payloads = the app may be throwing SQL errors, verify."
        elif any(codes.get(c) for c in ("200", "302")):
            note += " | 200/302 does NOT prove success: compare response size with normal requests."
        paths = collections.Counter(re.search(r'"(?:GET|POST|PUT)\s+(\S+)', r["line"]).group(1).split("?")[0] for r in allr if re.search(r'"(?:GET|POST|PUT)\s+(\S+)', r["line"]))
        if paths: note += " | Targeted: " + ", ".join(p for p, _ in paths.most_common(3))
        out.append(finding("web_attack", sev, f"Web attack from {ip}: {len(allr)} requests ({', '.join(cats)})", "T1190", allr, note, [ip]))
    return out

RULES = [
    (r"\b1102\b|audit log was cleared|wevtutil\s+cl|clear-eventlog|log (?:file )?(?:was )?cleared", "defense_evasion", "Security/system event log cleared", "T1070.001", 4),
    (r"powershell.*(?:-enc(?:odedcommand)?\b|frombase64string|downloadstring|\biex\b|invoke-expression|-w(?:indowstyle)?\s+hidden)", "execution", "Suspicious PowerShell (encoded / download cradle / hidden)", "T1059.001", 3),
    (r"mimikatz|sekurlsa|lsass.*(?:minidump|procdump)|procdump.*lsass|comsvcs\.dll.*minidump", "credential_access", "Credential dumping indicators (LSASS / mimikatz)", "T1003", 4),
    (r"vssadmin.*delete\s+shadows|wbadmin\s+delete|bcdedit.*recoveryenabled\s+no", "ransomware_precursor", "Backup / shadow-copy destruction (ransomware precursor)", "T1490", 4),
    (r"\b4720\b|net\s+user\s+\S+\s+\S*\s*/add|\buseradd\b|a user account was created", "persistence", "New user account created", "T1136", 2),
    (r"\b(?:4732|4728|4756)\b.*admin|net\s+localgroup\s+administrators.*/add|added to (?:the )?(?:administrators|domain admins)|usermod\s+-a?G\s+(?:sudo|wheel)", "privilege_change", "User added to a privileged group", "T1098", 3),
    (r"\b7045\b|a service was installed|\bsc(?:\.exe)?\s+create\b|\b4698\b|scheduled task (?:was )?created|schtasks.*/create", "persistence", "New service / scheduled task (persistence)", "T1543 / T1053", 2),
    (r"certutil.*-urlcache|bitsadmin.*/transfer|curl.*\|\s*(?:sh|bash)|wget.*\|\s*(?:sh|bash)|mshta\s+http", "execution", "LOLBin download-and-execute", "T1105", 3),
    (r"\bnc\s+-e\b|/dev/tcp/|bash\s+-i\s+>&|reverse shell", "execution", "Reverse shell pattern", "T1059", 4),
    (r"whoami\s*/all|net\s+group\s+\"?domain admins|nltest\s+/dclist|\bnet\s+view\b", "discovery", "Reconnaissance commands", "T1087 / T1018", 2),
]

def det_rules(recs, a):
    out = []
    for pat, kind, title, mitre, sev in RULES:
        rx = re.compile(pat, re.I); hit = [r for r in recs if rx.search(r["line"])]
        if hit:
            out.append(finding(kind, sev, f"{title} ({len(hit)} event{'s' if len(hit) > 1 else ''})", mitre, hit, "",
                               [r["ip"] for r in hit], [r["user"] for r in hit], [r["host"] for r in hit]))
    return out

def det_beacon(recs, a):
    out, by = [], collections.defaultdict(list)
    for r in recs:
        if r["ts"] and r["dst"] and is_public(r["dst"]): by[r["dst"]].append(r)
    for dst, rs in by.items():
        if len(rs) < 6: continue
        t = sorted(r["ts"] for r in rs); gaps = [(y - x).total_seconds() for x, y in zip(t, t[1:])]
        gaps = [g for g in gaps if g > 0]
        if len(gaps) < 5: continue
        mean = statistics.mean(gaps); cv = statistics.pstdev(gaps) / mean if mean else 9
        if mean >= 5 and cv < 0.25:
            out.append(finding("c2_beacon", 3, f"Possible C2 beaconing to {dst}: {len(rs)} connections every ~{round(mean)}s (jitter {round(cv*100)}%)", "T1071 / T1573",
                               rs, "Human browsing is irregular. Near-constant intervals to one external IP are typical of malware check-ins. Confirm the process behind it (EDR / Sysmon 3).",
                               [dst], [], [r["host"] for r in rs]))
    return out

def det_spike(recs, a):
    b = collections.Counter(r["ts"].replace(second=0) for r in recs if r["ts"])
    if len(b) < 10: return []
    vals = list(b.values()); mu, sd = statistics.mean(vals), statistics.pstdev(vals)
    thr = max(20, mu + 3 * sd); hot = [m for m, v in b.items() if v >= thr]
    if not hot: return []
    rs = [r for r in recs if r["ts"] and r["ts"].replace(second=0) in hot]
    top = collections.Counter(r["ip"] for r in rs if r["ip"]).most_common(3)
    return [finding("traffic_spike", 2, f"Event-rate spike: {max(b[m] for m in hot)} events/min vs normal ~{round(mu, 1)}", "T1498 / T1595", rs,
                    "Top sources in the spike: " + ", ".join(f"{i} ({n})" for i, n in top), [i for i, _ in top])]

def det_offhours(recs, a):
    rs = [r for r in recs if r["ts"] and SUCCESS.search(r["line"]) and r["ts"].hour < 5 and is_public(r["ip"])]
    if not rs: return []
    return [finding("off_hours_login", 2, f"{len(rs)} successful login(s) from public IPs between 00:00-05:00", "T1078", rs,
                    "Check if the user normally works at this time / from this country.", [r["ip"] for r in rs], [r["user"] for r in rs], [r["host"] for r in rs])]


# ------------------------------------------------------------------ GeoIP + impossible travel
class Geo:
    """IP -> (country, city, lat, lon). Sources: --geo-csv (offline list), --geoip (MaxMind mmdb), --geo-online (ip-api.com)."""
    def __init__(self, a):
        self.cache, self.csv, self.reader, self.online = {}, {}, None, a.geo_online
        if a.geo_csv:
            with open(a.geo_csv, newline="", encoding="utf-8") as fh:
                for row in csv.DictReader(fh):
                    try: self.csv[row["ip"].strip()] = (row["country"].strip(), row.get("city", "").strip(), float(row["lat"]), float(row["lon"]))
                    except (KeyError, ValueError): continue
        if a.geoip:
            try:
                import geoip2.database
                self.reader = geoip2.database.Reader(a.geoip)
            except Exception as e:
                print(f"[!] Cannot open GeoIP database ({e}). Run: pip install geoip2", file=sys.stderr)
        self.enabled = bool(self.csv or self.reader or self.online)

    def lookup(self, ip):
        if ip in self.cache: return self.cache[ip]
        res = self.csv.get(ip)
        if not res and self.reader:
            try:
                r = self.reader.city(ip)
                if r.location.latitude is not None: res = (r.country.name or "?", r.city.name or "", r.location.latitude, r.location.longitude)
            except Exception: pass
        if not res and self.online and len(self.cache) < 40:
            try:
                with urllib.request.urlopen(f"http://ip-api.com/json/{ip}?fields=status,country,city,lat,lon", timeout=8) as r:
                    j = json.loads(r.read())
                if j.get("status") == "success": res = (j["country"], j.get("city", ""), j["lat"], j["lon"])
                time.sleep(1.5)   # free tier: 45 requests / minute
            except Exception: pass
        self.cache[ip] = res
        return res

def km(a, b):
    la1, lo1, la2, lo2 = map(math.radians, (a[2], a[3], b[2], b[3]))
    h = math.sin((la2 - la1) / 2) ** 2 + math.cos(la1) * math.cos(la2) * math.sin((lo2 - lo1) / 2) ** 2
    return 6371 * 2 * math.asin(math.sqrt(h))

def det_travel(recs, a, geo):
    by_user, out = collections.defaultdict(list), []
    for r in recs:
        if r["ts"] and r["user"] and r["ip"] and is_public(r["ip"]) and SUCCESS.search(r["line"]): by_user[r["user"]].append(r)
    for user, rs in by_user.items():
        rs.sort(key=lambda r: r["ts"])
        for x, y in zip(rs, rs[1:]):
            if x["ip"] == y["ip"]: continue
            gx, gy = geo.lookup(x["ip"]), geo.lookup(y["ip"])
            if not gx or not gy: continue
            dist, hours = km(gx, gy), max((y["ts"] - x["ts"]).total_seconds() / 3600, 1 / 3600)
            speed = dist / hours
            if dist >= 500 and speed > 900:
                out.append(finding("impossible_travel", 3, f"Impossible travel: {user} logged in from {gx[1] or gx[0]}, then {gy[1] or gy[0]}", "T1078", [x, y],
                                   f"{x['ip']} ({gx[1]}, {gx[0]}) -> {y['ip']} ({gy[1]}, {gy[0]}): {round(dist)} km in {round(hours * 60)} min = ~{round(speed)} km/h. "
                                   "Rule out VPN / proxy / cloud egress IPs first (they cause false positives).",
                                   [x["ip"], y["ip"]], [user], [x["host"], y["host"]]))
    return out

def det_baseline(recs, base, a):
    known = {r["ip"] for r in base if r["ip"] and SUCCESS.search(r["line"])}
    rs = [r for r in recs if r["ip"] and SUCCESS.search(r["line"]) and r["ip"] not in known]
    if not base or not rs: return []
    ext = any(is_public(r["ip"]) for r in rs)
    return [finding("new_source", 3 if ext else 2, f"{len(rs)} successful login(s) from sources never seen in the baseline", "T1078", rs,
                    "Anomaly = deviation from YOUR normal. These sources are new compared with the baseline log.",
                    [r["ip"] for r in rs], [r["user"] for r in rs], [r["host"] for r in rs])]

# ------------------------------------------------------------------ playbooks
PB = {
 "brute_force": dict(
   triage=["Is the source internal or external? Known scanner / VPN / user's own IP?", "How many accounts were targeted and do they exist?", "Any SUCCESS from the same source (the most important question)?"],
   contain=["Temporarily block {ips} at the firewall / WAF / VPN gateway.", "Lock or force a password reset on targeted accounts ({users}) if they are real.", "Enable or tighten account lockout on the targeted service."],
   erad=["If no success: nothing to remove. Document the source and close.", "If success: revoke sessions/tokens and review everything the account did after the login."],
   recover=["Re-enable accounts only after password reset (and MFA if available).", "Monitor {users} and the targeted service for 72 hours."],
   mitig=["Account lockout + rate limiting per source.", "MFA on all remote-facing services.", "Detection rule: >= N failed logins from one source in 10 min."]),
 "password_spray": dict(
   triage=["Compare targeted accounts with your user list: did they hit real accounts?", "Which service was sprayed (VPN, OWA, SSH, RDP)?"],
   contain=["Block {ips}.", "Force password reset for any account that was targeted AND is weak/common-password prone."],
   erad=["Check whether any sprayed account logged in successfully from {ips}."],
   recover=["Reset affected passwords, enforce MFA, watch for logins in the next 72 hours."],
   mitig=["Ban common passwords (Azure AD Password Protection / custom list).", "Alert on one source -> many accounts."]),
 "compromise_after_bf": dict(
   triage=["Confirm the successful login: time, source, host, logon type.", "What did the account do AFTER the login (new processes, files, new accounts, lateral movement)?", "Decision: escalate to Tier 2 now."],
   contain=["Disable account(s): {users}; kill active sessions and revoke tokens/keys.", "Isolate host(s) {hosts} from the network (EDR isolation / VLAN).", "Block {ips} at all perimeter controls."],
   erad=["Hunt persistence made by the account: new users, scheduled tasks, services, startup items, SSH authorized_keys.", "Remove malicious artifacts found; rotate credentials of the account and any secrets it could access.", "Search the whole environment for logins from {ips}."],
   recover=["Restore changed systems from a known-good backup if integrity is doubtful.", "Reset passwords, re-enable with MFA, monitor closely for 7 days."],
   mitig=["MFA everywhere remote.", "Alert: successful login after N failures from the same source.", "Geo/IP reputation restrictions on remote access."]),
 "web_attack": dict(
   triage=["Did any request succeed? Compare status codes and response sizes with normal requests (a 200 alone proves nothing).", "Which endpoints were targeted, and are they really exposed to the internet?", "Check the application / DB logs for errors or unusual queries at the same times."],
   contain=["Block {ips} at the WAF / reverse proxy.", "If a payload looks successful: take the endpoint offline or put a virtual-patch WAF rule in front of it."],
   erad=["Fix the root cause (parameterized queries, input validation) with the dev team.", "Search the web root for webshells / modified files, and DB logs for bulk data reads."],
   recover=["Rotate DB credentials and app secrets if data access is suspected.", "Restore tampered files from a clean backup, then retest the endpoint."],
   mitig=["WAF with SQLi/XSS rule sets in blocking mode.", "Least-privilege DB account for the app.", "Alert on repeated injection patterns from one source; rate-limit login endpoints."]),
 "c2_beacon": dict(
   triage=["Which process on {hosts} makes the connection? (EDR process tree / Sysmon Event 3 / netstat).", "Check {ips} reputation (VirusTotal / AbuseIPDB) and whether anyone else in the company talks to it.", "Look for what happened on the host just before the first beacon (download, macro, phishing)."],
   contain=["Block {ips} at firewall / proxy / DNS.", "Isolate host(s) {hosts} using EDR."],
   erad=["Collect memory + triage artifacts BEFORE cleaning if the case is serious.", "Remove the malware and persistence (run keys, tasks, services).", "Hunt the same IOCs across all endpoints and proxy logs."],
   recover=["Reimage the host if you cannot prove it is clean.", "Reset credentials used on {hosts}; monitor for re-infection."],
   mitig=["Egress filtering: servers should not talk to arbitrary internet hosts.", "DNS sinkhole / proxy categories.", "Beaconing detection (regular intervals) as a standing SIEM use case."]),
 "defense_evasion": dict(
   triage=["Who cleared the log, from which host, and when? Was it an approved change?", "What happened right BEFORE the clearing: that is usually the attack."],
   contain=["Isolate host(s) {hosts}; disable account(s) {users} if the action was not authorized."],
   erad=["Treat the host as compromised: hunt for the attacker's tools and persistence.", "Rebuild the timeline from other sources (SIEM copy, EDR, network logs)."],
   recover=["Reimage if integrity cannot be proven; restore logging configuration."],
   mitig=["Forward logs to the SIEM in real time (the attacker cannot clear what is already copied).", "Alert on Event ID 1102 / 104 and wevtutil usage; restrict who can clear logs."]),
 "execution": dict(
   triage=["Decode the command (base64) and read what it does. Parent process? (Office / browser = phishing).", "User and host involved; any network connection started by the process?"],
   contain=["Kill the process and isolate host(s) {hosts}.", "Block any URL/IP the command contacts ({ips})."],
   erad=["Remove dropped files and persistence; scan the host and hunt the same command line elsewhere."],
   recover=["Reimage if payload execution is confirmed; reset credentials for {users}."],
   mitig=["PowerShell Script Block Logging + Constrained Language Mode.", "Alert on encoded commands, hidden windows, download cradles.", "Application control (AppLocker / WDAC)."]),
 "credential_access": dict(
   triage=["Confirm the tool/process that touched LSASS. Which account ran it?", "Assume ALL credentials on that host are stolen."],
   contain=["Isolate host(s) {hosts} immediately; disable account(s) {users}."],
   erad=["Reset passwords of every account that logged on to the host (incl. service accounts, and krbtgt twice if a DC is involved).", "Hunt for lateral movement with the stolen credentials."],
   recover=["Rebuild the host; re-enable accounts with MFA."],
   mitig=["Credential Guard / LSA protection (RunAsPPL).", "EDR rule on LSASS access; tiered admin model; LAPS."]),
 "ransomware_precursor": dict(
   triage=["Shadow-copy / backup deletion is a classic last step before encryption: treat as an emergency.", "Check for encrypted files, ransom notes, mass file renames."],
   contain=["Isolate host(s) {hosts} NOW and disable account(s) {users}.", "Disconnect shares / backup servers reachable from the host."],
   erad=["Identify the initial access and the malware; hunt the same IOCs everywhere."],
   recover=["Restore from offline / immutable backups after the environment is verified clean."],
   mitig=["Offline/immutable backups, tested restores.", "Alert on vssadmin/wbadmin delete; network segmentation; EDR in block mode."]),
 "persistence": dict(
   triage=["Is there a change ticket for this account/service/task? Who created it and from where?"],
   contain=["If unauthorized: disable the account/service/task and isolate {hosts}."],
   erad=["Delete the unauthorized object and find how it was created (the access that allowed it)."],
   recover=["Verify no other persistence exists; restore baseline configuration."],
   mitig=["Alert on new accounts / services / scheduled tasks outside change windows.", "Least privilege: limit who can create them."]),
 "privilege_change": dict(
   triage=["Who was added, by whom, and is there an approved request?"],
   contain=["Remove the unauthorized member from the privileged group; disable the account(s) {users}."],
   erad=["Review everything done with the elevated rights; check for backdoor accounts."],
   recover=["Re-validate group membership against the approved list."],
   mitig=["Alert on any change to Administrators / Domain Admins; periodic privileged-access review."]),
 "discovery": dict(
   triage=["Is this an admin doing normal work or a user account running recon commands? Check the account's role and what ran before/after."],
   contain=["If unexplained: restrict the account and isolate {hosts}."],
   erad=["Look for the initial access that led to the recon."], recover=["Reset credentials if misuse is confirmed."],
   mitig=["Detect recon command bursts (whoami /all, net group, nltest) from non-admin users."]),
 "traffic_spike": dict(
   triage=["Is it an attack (DoS / scan / brute force) or a legitimate event (backup, deployment, marketing campaign)?", "Which sources/services drive the spike?"],
   contain=["Rate-limit or block the top sources ({ips}) if malicious."],
   erad=["Nothing to remove for pure volume. If it was a scan, check whether anything was reached."],
   recover=["Verify service health and capacity after the spike."],
   mitig=["Baseline normal event rate per source and alert on deviations; CDN/WAF rate limiting."]),
 "off_hours_login": dict(
   triage=["Ask the user / manager. Is it their normal time zone, VPN, or travel?"],
   contain=["If the user denies it: disable the account and revoke sessions."],
   erad=["Review what the session did."], recover=["Reset password and enforce MFA."],
   mitig=["Conditional access (country / time / device) + alert on unusual login time."]),
 "impossible_travel": dict(
   triage=["Contact the user: did they log in from both places? Check VPN, travel, mobile data, cloud/proxy IPs.", "Compare device, user-agent, MFA result and what each session did."],
   contain=["If the user denies one of the logins: disable {users}, revoke sessions/tokens, block {ips} (the one the user does not recognize)."],
   erad=["Review mailbox rules, OAuth app consents, forwarding and any changes made during the suspicious session."],
   recover=["Reset password, re-register MFA, monitor {users} for 7 days."],
   mitig=["Conditional access (country / device compliance); alert on impossible travel with VPN IP ranges allow-listed."]),
 "new_source": dict(
   triage=["Compare these sources with VPN ranges, office IPs, and the user's travel. Anomaly = new vs. normal baseline, not automatically malicious."],
   contain=["If unexplained: disable the account(s) {users} and block {ips}."],
   erad=["Review the activity of these sessions."], recover=["Reset password, enforce MFA."],
   mitig=["Keep a rolling baseline of login sources per user; alert on first-seen IP + new country."]),
}

def fill(step, ents):
    for k in ("ips", "users", "hosts"):
        step = step.replace("{%s}" % k, ", ".join(ents[k]) if ents[k] else "<none identified>")
    return step

# ------------------------------------------------------------------ LLM (optional)
SYSTEM = ("You are a Tier-1 SOC assistant. Use ONLY the findings and IOCs provided. Never invent IPs, hosts, users, "
          "tools or events. If something is uncertain say so. Be concise and practical.")

def ollama(prompt, model, host, as_json=False, system=SYSTEM):
    body = {"model": model, "prompt": prompt, "system": system, "stream": False, "options": {"temperature": 0.2, "num_ctx": 8192}}
    if as_json: body["format"] = "json"
    req = urllib.request.Request(host.rstrip("/") + "/api/generate", json.dumps(body).encode(), {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=900) as r:
        return json.loads(r.read())["response"].strip()

def compact(findings):
    return json.dumps([dict({k: f[k] for k in ("title", "severity", "mitre", "count", "first", "last", "ips", "users", "hosts", "note")}, evidence=f["evidence"][:3])
                       for f in findings], ensure_ascii=False)

def llm_summary(findings, model, host):
    p = f"""FINDINGS (JSON, severity 1=Low..4=Critical):\n{compact(findings)}\n
Return JSON with keys:
"executive_summary": 3-4 sentences for a T2 analyst / manager,
"likely_attack_chain": list of short steps in order (only what the findings support),
"tp_fp_assessment": 2-3 sentences: true positive or false positive and why, with confidence,
"verify_next": list of up to 5 concrete checks the analyst should do next,
"lessons_learned": list of up to 5 items."""
    raw = ollama(p, model, host, True)
    try: return json.loads(raw)
    except Exception:
        m = re.search(r"\{.*\}", raw, re.S); return json.loads(m.group(0)) if m else {}

# ------------------------------------------------------------------ report
def defang_ip(i): return i.replace(".", "[.]")


def fmt_td(sec):
    sec = int(sec); h, r = divmod(sec, 3600); m, s_ = divmod(r, 60)
    return f"+{h}h {m}m" if h else f"+{m}m {s_}s" if m else f"+{s_}s"

def timeline(findings):
    ev = []
    for f in findings:
        if f.get("key_time"): ev.append((f["key_time"], f, ""))
        elif f["first"]:
            span = f["last"] != f["first"]
            ev.append((f["first"], f, "Start: " if span else ""))
            if span: ev.append((f["last"], f, "End: "))
    if not ev: return ["", "### Timeline", "_No timestamps found in the logs, so no timeline can be built._"]
    ev.sort(key=lambda e: e[0]); t0 = dt.datetime.fromisoformat(ev[0][0]); t1 = dt.datetime.fromisoformat(ev[-1][0])
    L = ["", "### Timeline", f"Activity window: **{ev[0][0]} → {ev[-1][0]}** (duration {fmt_td((t1 - t0).total_seconds())[1:]}). Times are as written in the logs (time zone not converted).", "",
         "| Time | T+ | Severity | Event |", "|---|---|---|---|"]
    for t, f, pre in ev[:40]:
        L.append(f"| {t} | {fmt_td((dt.datetime.fromisoformat(t) - t0).total_seconds())} | {SEV[f['severity']]} | {pre}{f['title']} |")
    if len(ev) > 40: L.append(f"| ... | | | {len(ev) - 40} more events (see findings.json) |")
    return L

def build_report(recs, findings, iocs, ai, mode, files):
    findings.sort(key=lambda f: -f["severity"])
    top = max((f["severity"] for f in findings), default=0)
    ts = [r["ts"] for r in recs if r["ts"]]
    ents = {k: sorted({x for f in findings for x in f[k]}) for k in ("ips", "users", "hosts")}
    L = ["# SOC Incident Report", f"*Generated {dt.datetime.now():%Y-%m-%d %H:%M} | mode: {mode} | files: {', '.join(files)}*", ""]
    if not findings:
        L += ["## Verdict: no detections", f"{len(recs)} lines parsed. Nothing matched the rules. This does NOT prove the logs are clean: check the log source coverage and time range.", ""]
        return "\n".join(L)
    verdict = {4: "CRITICAL - declare incident, escalate to Tier 2 now", 3: "HIGH - escalate to Tier 2", 2: "MEDIUM - investigate and monitor", 1: "LOW - document and close"}[top]
    L += [f"## Verdict: {SEV[top]}", f"**{verdict}**", "",
          "| Lines parsed | Time range | Findings | IPs | Users | Hosts |", "|---|---|---|---|---|---|",
          f"| {len(recs)} | {min(ts) if ts else 'n/a'} → {max(ts) if ts else 'n/a'} | {len(findings)} | {len(ents['ips'])} | {len(ents['users'])} | {len(ents['hosts'])} |", ""]
    if ai.get("executive_summary"): L += ["### Analyst summary (LLM, based on the findings only)", ai["executive_summary"], ""]
    if ai.get("tp_fp_assessment"): L += [f"**TP / FP assessment:** {ai['tp_fp_assessment']}", ""]
    if ai.get("likely_attack_chain"): L += ["**Likely attack chain:**"] + [f"{i}. {s}" for i, s in enumerate(ai["likely_attack_chain"], 1)] + [""]

    L += ["## 1. Triage", "### Findings", "| # | Severity | Finding | MITRE | Events | First → Last |", "|---|---|---|---|---|---|"]
    for i, f in enumerate(findings, 1):
        L.append(f"| {i} | {SEV[f['severity']]} | {f['title']} | {f['mitre']} | {f['count']} | {f['first'] or '-'} → {f['last'] or '-'} |")
    L += timeline(findings)
    L += ["", "### Scope", f"- Source IPs: {', '.join(defang_ip(i) for i in ents['ips']) or '-'}", f"- Accounts: {', '.join(ents['users']) or '-'}", f"- Hosts: {', '.join(ents['hosts']) or '-'}", "",
          "### IOCs (defanged; raw values in iocs.csv)"]
    flagged = False
    for kind in ("ip", "domain", "url", "hash", "email"):
        items = iocs.get(kind)
        if items:
            flagged = True
            L.append(f"- **{kind.upper()}**: " + ", ".join(f"`{defang(v) if kind != 'hash' else v}` ({n})" for v, n in items.most_common(15)))
    if not flagged: L.append("- No public IPs / domains / URLs / hashes found in the logs.")
    L += ["", "### What to check (per finding)"]
    seen = set()
    for f in findings:
        if f["type"] in seen: continue
        seen.add(f["type"]); L.append(f"**{f['title']}**")
        if f["note"]: L.append(f"- _{f['note']}_")
        L += [f"- {fill(s, {k: f[k] for k in ents})}" for s in PB[f["type"]]["triage"]]
    if ai.get("verify_next"): L += ["", "**LLM suggestions to verify next:**"] + [f"- {x}" for x in ai["verify_next"]]

    def phase(title, key, extra=None):
        L.extend(["", title])
        done = set()
        for f in findings:
            for s in PB[f["type"]][key]:
                t = fill(s, {k: f[k] for k in ents})
                if t not in done: done.add(t); L.append(f"- [ ] {t}")
        for x in (extra or []): L.append(f"- [ ] {x}")
    phase("## 2. Containment", "contain")
    phase("## 3. Eradication", "erad")
    phase("## 4. Recovery", "recover")
    L += ["", "## 5. Lessons learned & mitigation report", "### Root cause / gaps (to fill with the team)",
          "- How did the activity get in, and which control should have stopped it?", "- Time to detect and time to respond (compare first event time with alert/ticket time).", "", "### Recommended mitigations"]
    done = set()
    for f in findings:
        for s in PB[f["type"]]["mitig"]:
            if s not in done: done.add(s); L.append(f"- [ ] {s}")
    if ai.get("lessons_learned"): L += ["", "### Lessons learned (LLM)"] + [f"- {x}" for x in ai["lessons_learned"]]
    L += ["", "### MITRE ATT&CK techniques seen", ", ".join(sorted({m.strip() for f in findings for m in re.split(r"[/,]", f["mitre"])})), "", "## Evidence (first lines per finding)"]
    for i, f in enumerate(findings, 1):
        L += [f"**{i}. {f['title']}**", "```"] + f["evidence"] + ["```"]
    return "\n".join(L)

def chat(findings, recs, model, host):
    ctx = compact(findings)
    print("\nAnalyst chat. Ask about the findings (type 'exit' to quit).")
    hist = []
    while True:
        try: q = input("Analyst> ").strip()
        except (EOFError, KeyboardInterrupt): break
        if q.lower() in ("exit", "quit", "q"): break
        if not q: continue
        grep = ""
        m = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b|\b[\w.\-]{3,}\b", q)
        words = [w for w in m if valid_ip(w) or w.lower() in {u.lower() for f in findings for u in f["users"] + f["hosts"]}]
        if words:
            lines = [r["line"][:200] for r in recs if any(w.lower() in r["line"].lower() for w in words)][:15]
            grep = "\nRelated raw log lines:\n" + "\n".join(lines)
        p = f"FINDINGS:\n{ctx}{grep}\n\nRecent chat:\n{chr(10).join(hist[-6:])}\n\nQuestion: {q}\nAnswer briefly and practically."
        try: a = ollama(p, model, host, system=SYSTEM + " Answer in the language of the question.")
        except Exception as e: print(f"[!] Ollama error: {e}"); continue
        print("\n" + a + "\n"); hist += [f"Q: {q}", f"A: {a}"]

# ------------------------------------------------------------------ main
def main():
    ap = argparse.ArgumentParser(description="SOC T1 assistant: logs -> triage / containment / eradication / recovery / lessons learned")
    ap.add_argument("--logs", nargs="+", required=True)
    ap.add_argument("--format", choices=["auto", "text", "json", "csv"], default="auto", help="log format (default: auto-detect by extension / content)")
    ap.add_argument("--baseline", help="a log of NORMAL activity, to flag logins from never-seen sources")
    ap.add_argument("--threshold", type=int, default=5, help="failed logins that count as brute force (default 5)")
    ap.add_argument("--window", type=int, default=10, help="minutes for the brute-force window (default 10)")
    ap.add_argument("--geo-csv", help="CSV with columns ip,country,city,lat,lon (offline impossible-travel check)")
    ap.add_argument("--geoip", help="path to a MaxMind GeoLite2-City.mmdb (needs: pip install geoip2)")
    ap.add_argument("--geo-online", action="store_true", help="look up public IPs on ip-api.com (sends those IPs to a third party)")
    ap.add_argument("--model", default="llama3.2:3b")
    ap.add_argument("--host", default="http://localhost:11434")
    ap.add_argument("--no-llm", action="store_true")
    ap.add_argument("--chat", action="store_true")
    ap.add_argument("--out", default="soc_out")
    a = ap.parse_args()

    recs = parse_logs(a.logs, a.format)
    if not recs: sys.exit("No log lines found.")
    findings = []
    for d in (det_auth, det_web, det_rules, det_beacon, det_spike, det_offhours):
        findings += d(recs, a)
    if a.baseline: findings += det_baseline(recs, parse_logs([a.baseline], a.format), a)
    geo = Geo(a)
    if geo.enabled: findings += det_travel(recs, a, geo)
    else:
        multi = collections.defaultdict(set)
        for r in recs:
            if r["user"] and r["ip"] and is_public(r["ip"]) and SUCCESS.search(r["line"]): multi[r["user"]].add(r["ip"])
        if any(len(v) > 1 for v in multi.values()):
            print("[i] Users logged in from several public IPs. Impossible-travel check skipped: add --geo-csv, --geoip or --geo-online.", file=sys.stderr)
    iocs = extract_iocs(recs)

    ai, mode = {}, "rules + playbooks"
    if findings and not a.no_llm:
        try:
            print(f"Asking Ollama ({a.model})... may take a minute.", file=sys.stderr)
            ai = llm_summary(sorted(findings, key=lambda f: -f["severity"]), a.model, a.host); mode = f"rules + playbooks + Ollama ({a.model})"
        except (urllib.error.URLError, ConnectionError, TimeoutError, KeyError, ValueError) as e:
            print(f"[!] Ollama not available ({e}). Continuing without LLM.", file=sys.stderr)

    out = pathlib.Path(a.out); out.mkdir(exist_ok=True)
    (out / "incident_report.md").write_text(build_report(recs, findings, iocs, ai, mode, [pathlib.Path(p).name for p in a.logs]), encoding="utf-8")
    (out / "findings.json").write_text(json.dumps(findings, indent=2, ensure_ascii=False), encoding="utf-8")
    in_find = {i for f in findings for i in f["ips"]}
    with open(out / "iocs.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh); w.writerow(["type", "value", "count", "in_findings"])
        for kind, cnt in iocs.items():
            for v, n in cnt.most_common(): w.writerow([kind, v, n, "yes" if v in in_find else ""])

    print(f"\nParsed {len(recs)} lines | findings: {len(findings)}")
    for f in sorted(findings, key=lambda f: -f["severity"]): print(f"  [{SEV[f['severity']]:8}] {f['title']}")
    print(f"\nSaved: {out/'incident_report.md'}, {out/'iocs.csv'}, {out/'findings.json'}")
    if a.chat and findings and not a.no_llm: chat(sorted(findings, key=lambda f: -f["severity"]), recs, a.model, a.host)

if __name__ == "__main__":
    main()
