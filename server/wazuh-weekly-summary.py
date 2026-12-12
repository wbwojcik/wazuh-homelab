#!/usr/bin/env python3
"""
Weekly summary email for the Wazuh homelab.

Runs on the Wazuh server (root cron, once a week). Reads the last 7 days of alerts from the local
indexer with the admin certificate (read-only search) and sends the summaries through the
local mail relay (postfix -> Gmail -> your inbox): ONE EMAIL PER LAPTOP connected that week,
HTML with a plain-text copy, subject "Wazuh Alert - <laptop> - weekly summary ..." so per-laptop
folder rules in your mail app can sort it. Each email has:

  1. WHAT HAPPENED   - alert counts, every urgent (email-level) alert, the most frequent notable ones
  2. USB DEVICES     - every USB / external device connection with time (known devices too)
                       source: Windows Security event 6416 (Wazuh rule 60227), needs the
                       "Plug and Play Events" audit setting (windows/audit-settings.ps1);
                       first-ever devices are marked NEW (rule 100221)
  3. NEW FILES       - programs, scripts, documents, archives and disk images, with type and folder
                       sources: Wazuh file watch on Downloads / Desktop / Documents (rule 554,
                       server/agent.conf.d/user-files-watch.xml) and Sysmon "executable created"
                       (rule 100140, laptops with Sysmon only). App/Windows folders are summed up per folder.

  wazuh-weekly-summary.py            -> send the email
  wazuh-weekly-summary.py --dry-run  -> print the plain-text versions instead
  wazuh-weekly-summary.py --html     -> write the HTML versions to /tmp/weekly-<laptop>.html
  SUMMARY_AGENT=LAPTOP-1 ...       -> only that laptop's email

Environment: DIGEST_FROM, DIGEST_TO (required to send), DIGEST_TZ (default UTC),
SUMMARY_DAYS (default 7), SUMMARY_AT_HOUR, SUMMARY_SERVER=1, SUMMARY_OFFLINE=1,
WAZUH_SERVER_AGENT (name of the manager's own agent 000, default: read from agent_control).
"""

import json
import os
import re
import ssl
import subprocess
import sys
import urllib.request
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from email.utils import formataddr

INDEXER = "https://127.0.0.1:9200/wazuh-alerts-*/_search"
CERT = "/etc/wazuh-indexer/certs/admin.pem"
KEY = "/etc/wazuh-indexer/certs/admin-key.pem"
AGENT_CONTROL = "/var/ossec/bin/agent_control"
MAIL_FROM = os.environ.get("DIGEST_FROM", "")
MAIL_TO = os.environ.get("DIGEST_TO", "")
TZ = os.environ.get("DIGEST_TZ", "UTC")
DAYS = int(os.environ.get("SUMMARY_DAYS", "7"))
URGENT = 12          # level that sends an email (custom-email-alert)
NOTABLE = 7          # dashboard-worthy
USB_GAP = 90         # seconds: events closer than this are one connection
STARTUP_VENDORS = 3  # a burst with devices from this many vendors = laptop start / wake, not a plug-in

FILE_TYPES = [
    ("Program/script", r"exe|msi|msix|appx|dll|sys|scr|com|ps1|psm1|bat|cmd|vbs|vbe|js|jse|wsf|hta|lnk|jar|py"),
    ("Archive", r"zip|rar|7z|tar|gz|tgz|bz2|xz|cab"),
    ("Disk image", r"iso|img|vhd|vhdx|vmdk|ova|ovf"),
    ("Document", r"pdf|docx?|docm|xlsx?|xlsm|pptx?|pptm|odt|ods|odp|rtf|txt|csv|one|epub"),
]
# "Your folders": anything under C:\Users\<name>\ except AppData, and any other drive (USB sticks etc.).
# Everything else (Windows, Program Files, ProgramData, $WinREAgent, AppData...) is normal app / Windows
# activity and is summed up per folder instead of listed file by file.
USER_DIRS = re.compile(r"(?i)^([a-z]:\\users\\(?!public\\|default\\)[^\\]+\\(?!appdata\\)|[d-z]:\\)")
MAX_LISTED = 40  # files listed one by one per laptop


def is_system(path):
    return not USER_DIRS.match(path)


# --- indexer -----------------------------------------------------------------------------

def search(body):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # local self-signed indexer cert
    ctx.load_cert_chain(CERT, KEY)
    req = urllib.request.Request(INDEXER, data=json.dumps(body).encode(), method="GET",
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, context=ctx, timeout=120) as resp:
        return json.load(resp)


def window():
    return {"range": {"timestamp": {"gte": f"now-{DAYS}d"}}}


def hits(filters, fields, size=10000):
    body = {"size": size, "sort": [{"timestamp": "asc"}], "_source": fields,
            "query": {"bool": {"filter": [window()] + filters}}}
    return [h["_source"] for h in search(body)["hits"]["hits"]]


def counts():
    """Per agent: total, per level band, top notable rules."""
    body = {"size": 0, "query": {"bool": {"filter": [window()]}},
            "aggs": {"agent": {"terms": {"field": "agent.name", "size": 50}, "aggs": {
                "urgent": {"filter": {"range": {"rule.level": {"gte": URGENT}}}},
                "notable": {"filter": {"range": {"rule.level": {"gte": NOTABLE, "lt": URGENT}}},
                            "aggs": {"rules": {"terms": {"field": "rule.id", "size": 5}, "aggs": {
                                "d": {"top_hits": {"size": 1, "_source": ["rule.description", "rule.level"]}}}}}},
            }}}}
    out = {}
    for b in search(body)["aggregations"]["agent"]["buckets"]:
        top = []
        for r in b["notable"]["rules"]["buckets"]:
            src = r["d"]["hits"]["hits"][0]["_source"]["rule"]
            top.append((r["doc_count"], r["key"], src.get("level"), src.get("description", "")))
        out[b["key"]] = {"total": b["doc_count"], "urgent": b["urgent"]["doc_count"],
                         "notable": b["notable"]["doc_count"], "top": top}
    return out


# --- helpers -----------------------------------------------------------------------------

def tz():
    try:
        from zoneinfo import ZoneInfo
        return ZoneInfo(TZ)
    except Exception:
        return timezone.utc


def when(ts):
    """'2026-12-07T23:46:59.799+0000' -> datetime in local time."""
    return datetime.strptime(ts[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc).astimezone(tz())


def fmt(dt):
    return dt.strftime("%a %d %b %H:%M")


def ev(src):
    return ((src.get("data") or {}).get("win") or {}).get("eventdata") or {}


def agent_of(src):
    return (src.get("agent") or {}).get("name", "?")


def clean(s):
    s = str(s or "").replace("&amp;", "&").replace("\\\\", "\\")
    return re.sub(r"\s+", " ", s).strip()


def agent_status():
    """{'LAPTOP-2': 'Disconnected', ...} from agent_control; empty if unavailable."""
    try:
        out = subprocess.run([AGENT_CONTROL, "-l"], capture_output=True, text=True, timeout=30).stdout
    except (OSError, subprocess.SubprocessError):
        return {}
    status = {}
    for m in re.finditer(r"ID:\s*\d+,\s*Name:\s*([^,]+),.*?,\s*([A-Za-z ]+?)\s*$", out, re.M):
        status[m.group(1).strip()] = m.group(2).strip()
    return status


# --- 1. what happened --------------------------------------------------------------------

def urgent_alerts():
    rows = hits([{"range": {"rule.level": {"gte": URGENT}}}],
                ["timestamp", "agent.name", "rule.id", "rule.description", "rule.level", "rule.groups",
                 "data.win.eventdata", "data.win.system.eventID", "syscheck.path", "data.alert.signature",
                 "data.srcip", "data.srcuser", "data.dstuser"])
    per = defaultdict(lambda: defaultdict(lambda: {"times": [], "details": [], "groups": set()}))
    for s in rows:
        r = s.get("rule", {})
        item = per[agent_of(s)][(r.get("id"), clean(r.get("description")))]
        item["times"].append(when(s["timestamp"]))
        item["groups"].update(r.get("groups") or [])
        d = alert_detail(s)
        if d and d not in item["details"]:
            item["details"].append(d)
    return per


def short(path):
    """C:\\Users\\you\\AppData\\Local\\Temp\\x\\a.exe -> ~\\AppData\\Local\\Temp\\x\\a.exe"""
    return re.sub(r"(?i)^c:\\users\\[^\\]+", "~", clean(path))


def alert_detail(s):
    """One line saying WHAT exactly the alert is about (file, program, user, device...)."""
    e = ev(s)
    image, target = e.get("image"), e.get("targetFilename")
    if target and image:
        return f"{short(target)} (made by {clean(image).rsplit(chr(92), 1)[-1]})"
    if e.get("queryName"):
        return f"looked up {clean(e['queryName'])}" + (f" (by {clean(image).rsplit(chr(92), 1)[-1]})" if image else "")
    if image:
        parent = clean(e.get("parentImage")).rsplit("\\", 1)[-1]
        return f"{short(image)}" + (f" (started by {parent})" if parent else "")
    if e.get("subcategory") or e.get("subcategoryGuid"):
        who = clean(e.get("subjectUserName"))
        return f"{clean(e.get('subcategory') or e.get('subcategoryGuid'))}" + (f", by {who}" if who else "")
    if e.get("targetUserName"):
        who = clean(e.get("subjectUserName"))
        return f"account {clean(e['targetUserName'])}" + (f", by {who}" if who else "")
    if e.get("deviceInstanceId") or e.get("deviceId"):
        return usb_name_from_id(clean(e.get("deviceInstanceId") or e.get("deviceId")))
    if e.get("threatName") or e.get("path"):
        return " ".join(x for x in (clean(e.get("threatName")), short(e.get("path"))) if x)
    sc = (s.get("syscheck") or {}).get("path")
    if sc:
        return short(sc)
    sig = ((s.get("data") or {}).get("alert") or {}).get("signature")
    if sig:
        return clean(sig)
    ip = (s.get("data") or {}).get("srcip")
    return f"from {ip}" if ip else ""


# What to do about each kind of urgent alert, in plain words. First match on rule id, then on rule groups.
DASH = "Dashboard (VPN on): https://10.10.0.1 > Threat Hunting > Events, search rule.id:{rule}"
HOWTO_CHECK = [
    (r"^92206$", "The printer service (spoolsv.exe) wrote a DLL. That happens when Windows adds or updates a printer "
                 "driver. If you didn't add a printer or run Windows Update then, look closer at the DLL."),
    (r"^(92213|92205|92217|92219|100140)$",
     "Look at 'made by': an installer, uninstaller or updater you ran at that time is normal. "
     "If you don't recognise the program or file, right-click the file > Scan with Microsoft Defender, "
     "or upload it to virustotal.com. (Installers delete their temp files afterwards, so a missing file is normal.)"),
    (r"^100231$", "Normal if you changed Windows audit settings yourself (e.g. with auditpol or a script). "
                  "If not you: PowerShell as admin, auditpol /get /category:* and look for what got switched off."),
    (r"^100230$", "Someone cleared a Windows event log. If it wasn't you, treat it as serious: "
                  "run a full Defender scan and check the dashboard for what happened just before."),
    (r"^100232$", "A Windows user account was created or re-enabled. Check: Settings > Accounts > Other users. "
                  "Delete it if you don't know it."),
    (r"^100233$", "Defender real-time protection was off. Check it's back on: Windows Security > "
                  "Virus & threat protection."),
    (r"^100234$", "AutoPlay settings changed. Re-run windows/audit-settings.ps1 as admin to switch it off again."),
    (r"^100221$", "Was it your device? If not, unplug it and run a full Defender scan."),
    (r"^(100240)$", "Network alert from Suricata. Check which program made the connection at that time; "
                    "if unknown, run a full Defender scan."),
    (r"^100250$", "Your browser started a program. Normal for downloads you opened; otherwise scan it with Defender."),
    (r"^(100251|100252)$", "Browser add-on or native app changed: check brave://extensions for anything you don't know."),
    (r"^100260$", "The laptop looked up a known malware / phishing site. Think what you clicked at that time; "
                  "run a full Defender scan."),
    (r"^(62123|62124|62125)$", "Defender found malware: open Windows Security > Protection history and check "
                               "it was removed or quarantined."),
    (r"^(100162)$", "Someone logged in with Remote Desktop. If it wasn't you, change your password now."),
    (r"^(100211|100212)$", "Many failed logins. If it wasn't you mistyping, change the password."),
    (r"^(202|203|204|205)$", "The Wazuh agent was overloaded for a moment (usually after a big update). "
                             "Harmless unless it repeats every day."),
]


def howto_check(rule, groups):
    for pattern, text in HOWTO_CHECK:
        if re.search(pattern, str(rule)):
            return text
    if "syscheck" in groups:
        return "A watched file or registry key changed. Normal after updates; otherwise check what changed."
    return "If you can't explain it from what you were doing at that time: " + DASH.format(rule=rule)


# --- 2. USB ------------------------------------------------------------------------------

GENERIC = re.compile(r"(?i)^(usb (composite|input|mass storage) device|usb attached scsi.*|"
                     r"hid[- ]compliant.*|hid keyboard device|generic usb hub|usb root hub.*|"
                     r"volume|generic volume.*|disk drive|unknown usb device.*|"
                     r"microsoft usbccid.*|wpd filesystem volume driver|.*\binterface\b.*)$")


def usb_connections():
    rows = hits([{"terms": {"rule.id": ["60227", "100221"]}}],
                ["timestamp", "agent.name", "rule.id", "data.win.eventdata"])
    per_agent = defaultdict(list)
    for s in rows:
        e = ev(s)
        dev_id = clean(e.get("deviceId") or e.get("deviceInstanceId"))
        name = clean(e.get("deviceDescription"))
        cls = clean(e.get("className"))
        if s["rule"]["id"] == "100221":
            name = name or usb_name_from_id(dev_id)
        per_agent[agent_of(s)].append({"t": when(s["timestamp"]), "id": dev_id, "name": name or usb_name_from_id(dev_id),
                                       "cls": cls, "new": s["rule"]["id"] == "100221"})
    result = {}
    for agent, evs in per_agent.items():
        clusters, cur = [], []
        for x in evs:
            if cur and (x["t"] - cur[-1]["t"]).total_seconds() > USB_GAP:
                clusters.append(cur)
                cur = []
            cur.append(x)
        if cur:
            clusters.append(cur)
        result[agent] = [describe_cluster(c) for c in clusters]
    return result


_USB_IDS = None


def usb_ids_name(vid, pid):
    """Vendor / product name from the usb.ids list (package hwdata / usbutils), if installed."""
    global _USB_IDS
    if _USB_IDS is None:
        _USB_IDS = {}
        for path in ("/usr/share/misc/usb.ids", "/usr/share/hwdata/usb.ids", "/var/lib/usbutils/usb.ids"):
            try:
                with open(path, encoding="utf-8", errors="replace") as f:
                    vendor = None
                    for line in f:
                        if line.startswith("#") or not line.strip():
                            continue
                        if line.startswith("C "):
                            break  # device classes start here
                        if not line.startswith("\t"):
                            vendor = line[:4].lower()
                            _USB_IDS[vendor] = line[6:].strip()
                        elif vendor and not line.startswith("\t\t"):
                            _USB_IDS[vendor + ":" + line[1:5].lower()] = line[7:].strip()
                break
            except OSError:
                continue
    v, p = vid.lower(), pid.lower()
    if v + ":" + p in _USB_IDS:
        return f"{_USB_IDS.get(v, '')} {_USB_IDS[v + ':' + p]}".strip()
    return _USB_IDS.get(v, "")


def usb_name_from_id(dev_id):
    """USBSTOR\\Disk&Ven_SanDisk&Prod_Cruzer_Blade&Rev_1.00\\... -> 'SanDisk Cruzer Blade'."""
    m = re.search(r"(?i)Ven_([^&\\]*)&Prod_([^&\\]*)", dev_id)
    if m:
        return clean(f"{m.group(1)} {m.group(2)}".replace("_", " "))
    m = re.search(r"(?i)VID_([0-9A-F]{4})&PID_([0-9A-F]{4})", dev_id)
    if m:
        known = usb_ids_name(m.group(1), m.group(2))
        return f"{known} [{m.group(1)}:{m.group(2)}]" if known else f"USB device {m.group(1)}:{m.group(2)}"
    return dev_id or "unknown device"


def describe_cluster(c):
    names, ids = [], set()
    for x in c:
        ids.add(x["id"] or x["name"])
        if x["name"] and x["name"] not in names:
            names.append(x["name"])
    specific = [n for n in names if not GENERIC.match(n)]
    if not specific:
        by_id = [usb_name_from_id(x["id"]) for x in c if re.search(r"(?i)VID_[0-9A-F]{4}&PID_", x["id"] or "")]
        specific = list(dict.fromkeys(by_id)) or names
    classes = sorted({x["cls"] for x in c if x["cls"]})
    # Name the maker from the USB vendor/product id ("Yubico.com Yubikey 4/5 [1050:0407]") when Windows didn't
    by_vid = list(dict.fromkeys(usb_name_from_id(x["id"]) for x in c
                                if re.search(r"(?i)^USB\\+VID_[0-9A-F]{4}&PID_[0-9A-F]{4}(\\|$)", x["id"] or "")))
    if by_vid and by_vid[0] not in specific and not by_vid[0].startswith("USB device "):
        specific = [by_vid[0]] + specific
    # One device (e.g. a YubiKey) shows up as several parts with the same vendor id; a laptop start
    # re-detects many devices from different vendors at once.
    vendors = {m.group(1).upper() for x in c for m in [re.search(r"(?i)VID_([0-9A-F]{4})", x["id"] or "")] if m}
    startup = len(vendors) >= STARTUP_VENDORS and not any(x["new"] for x in c)
    return {"t": c[0]["t"], "names": specific, "classes": classes, "new": any(x["new"] for x in c),
            "startup": startup, "n": len(ids)}


# --- 3. new files ------------------------------------------------------------------------

def ftype(path):
    ext = path.rsplit(".", 1)[-1].lower() if "." in path.rsplit("\\", 1)[-1] else ""
    for label, exts in FILE_TYPES:
        if re.fullmatch(exts, ext):
            return label, ext
    return None, ext


def folder_key(path):
    """Collapse random / versioned folder names so updater runs group together."""
    d = path.rsplit("\\", 1)[0]
    d = re.sub(r"(?i)^([a-z]:\\users\\)[^\\]+", r"\1<you>", d)
    d = re.sub(r"\{?[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}?", "{id}", d)
    d = re.sub(r"(?i)_[0-9a-f]{16}(?=\\|$)", "_<id>", d)  # DriverStore\...inf_amd64_<hash>
    d = re.sub(r"\\[^\\]*\.tmp(?=\\|$)", r"\\*.tmp", d, flags=re.I)
    d = re.sub(r"(?i)^(c:\\\$winreagent\\scratch)\\.*", r"\1\\* (Windows Update recovery image)", d)
    d = re.sub(r"\\\d+(\.\d+)+(?=\\|$)", r"\\<version>", d)
    d = re.sub(r"\\[0-9a-f]{12,}(?=\\|$)", r"\\<id>", d, flags=re.I)
    return d


def new_files():
    sysmon = hits([{"term": {"rule.id": "100140"}}],
                  ["timestamp", "agent.name", "data.win.eventdata.targetFilename", "data.win.eventdata.image"])
    fim = hits([{"term": {"rule.id": "554"}}, {"prefix": {"syscheck.path": "C:"}}],
               ["timestamp", "agent.name", "syscheck.path"]) + \
        hits([{"term": {"rule.id": "554"}}, {"prefix": {"syscheck.path": "c:"}}],
             ["timestamp", "agent.name", "syscheck.path"])
    seen = set()
    files = defaultdict(list)  # agent -> rows
    for s in sysmon:
        e = ev(s)
        path = clean(e.get("targetFilename")).replace("\\\\", "\\")
        by = clean(e.get("image")).replace("\\\\", "\\").rsplit("\\", 1)[-1]
        add_file(files, seen, agent_of(s), path, s["timestamp"], by)
    for s in fim:
        add_file(files, seen, agent_of(s), clean(s["syscheck"]["path"]), s["timestamp"], "")
    return files


def add_file(files, seen, agent, path, ts, by):
    label, ext = ftype(path)
    if not label or (agent, path.lower()) in seen:
        return
    seen.add((agent, path.lower()))
    files[agent].append({"t": when(ts), "path": path, "type": label, "ext": ext, "by": by})


# --- the emails (one per laptop) -----------------------------------------------------------

def server_agent_name():
    """Name of agent 000 (the Wazuh manager itself), so it can be left out of the laptop emails."""
    if os.environ.get("WAZUH_SERVER_AGENT"):
        return os.environ["WAZUH_SERVER_AGENT"]
    try:
        out = subprocess.run([AGENT_CONTROL, "-l"], capture_output=True, text=True, timeout=30).stdout
        m = re.search(r"ID:\s*000,\s*Name:\s*([^,]+),", out)
        return m.group(1).strip() if m else ""
    except (OSError, subprocess.SubprocessError):
        return ""


SERVER = server_agent_name()

USB_KINDS = [  # Windows device class -> plain words (first match wins)
    (r"SmartCard|SecurityDevices|FIDO", "Security key / smart card"),
    (r"DiskDrive|Volume|WPD|CDROM|USBSTOR", "Storage (USB stick, drive, phone)"),
    (r"Image|Camera", "Camera / scanner"),
    (r"Media|Audio", "Audio (headset, speaker, mic)"),
    (r"Bluetooth", "Bluetooth adapter"),
    (r"Net", "Network adapter"),
    (r"Printer|PrintQueue", "Printer"),
    (r"Ports|Modem", "Serial / modem device"),
    (r"Keyboard|Mouse|HID", "Keyboard / mouse / input"),
]


def usb_kind(classes):
    joined = " ".join(classes)
    for pattern, label in USB_KINDS:
        if re.search(pattern, joined, re.I):
            return label
    return "USB device"


def last_seen():
    """Newest alert per agent over all kept data (shows when a silent laptop was last heard from)."""
    body = {"size": 0, "aggs": {"agent": {"terms": {"field": "agent.name", "size": 50},
                                          "aggs": {"last": {"max": {"field": "timestamp"}}}}}}
    out = {}
    for b in search(body)["aggregations"]["agent"]["buckets"]:
        if b["last"].get("value_as_string"):
            out[b["key"]] = when(b["last"]["value_as_string"].replace("Z", "+0000"))
    return out


def background_label(folder, by):
    f = folder.lower()
    for pattern, label in [
        (r"\$winreagent", "Windows Update (recovery image)"),
        (r"softwaredistribution|\\winsxs\\|servicing", "Windows Update"),
        (r"driverstore", "Driver updates"),
        (r"microsoft office|clicktorun", "Microsoft Office update"),
        (r"\\microsoft\\(edge|edgecore|edgeupdate|temp)", "Microsoft Edge update"),
        (r"\\steam\\", "Steam (games)"),
        (r"electronic arts|ea desktop", "EA app"),
        (r"\\windowsapps", "Microsoft Store apps"),
        (r"\\adobe\\", "Adobe"),
        (r"\\google\\", "Google"),
        (r"\\brave", "Brave browser"),
    ]:
        if re.search(pattern, f):
            return label
    return by.rsplit(".", 1)[0] if by else folder.rsplit("\\", 1)[-1]


def agent_report(a, totals, urgent, usb, files, status, seen):
    """Everything one email needs, already in plain words."""
    t = totals.get(a, {"total": 0, "urgent": 0, "notable": 0, "top": []})
    st = status.get(a, "")
    offline = bool(st) and st.lower() not in ("active", "active/local")
    urgent_rows = []
    for (rid, desc), item in sorted(urgent.get(a, {}).items(), key=lambda kv: kv[1]["times"][0]):
        times, what = item["times"], re.sub(r"^URGENT:\s*", "", desc)
        urgent_rows.append({"when": fmt(times[0]), "what": what[:1].upper() + what[1:],
                            "times": len(times), "last": fmt(times[-1]), "rule": rid,
                            "details": item["details"][:3], "more": max(0, len(item["details"]) - 3),
                            "check": howto_check(rid, item["groups"])})
    usb_rows = [{"when": fmt(c["t"]), "device": "; ".join(c["names"][:3]), "kind": usb_kind(c["classes"]),
                 "new": c["new"]} for c in usb.get(a, []) if not c["startup"]]
    starts = [c for c in usb.get(a, []) if c["startup"]]
    fs = files.get(a, [])
    mine = sorted((f for f in fs if not is_system(f["path"])), key=lambda f: f["t"])
    file_rows = [{"when": fmt(f["t"]), "name": f["path"].rsplit("\\", 1)[-1], "type": f["type"],
                  "folder": re.sub(r"(?i)^c:\\users\\[^\\]+", "~", f["path"].rsplit("\\", 1)[0]),
                  "by": f["by"]} for f in mine]
    bg = defaultdict(lambda: {"n": 0, "exts": Counter()})
    for f in fs:
        if is_system(f["path"]):
            label = background_label(f["path"], f["by"])
            bg[label]["n"] += 1
            bg[label]["exts"]["." + f["ext"]] += 1
    bg_rows = sorted(({"what": k, "n": v["n"], "types": ", ".join(e for e, _ in v["exts"].most_common(3))}
                      for k, v in bg.items()), key=lambda r: -r["n"])
    if offline and not t["total"]:
        verdict = ("grey", f"No data this week: the laptop was off or not connected"
                           + (f" (last heard from {fmt(seen[a])})." if a in seen else "."))
    elif t["urgent"]:
        verdict = ("red", f"{t['urgent']} urgent alert{'s' if t['urgent'] != 1 else ''} this week. "
                          "Check the list below (you got emails about these at the time).")
    elif any(r["new"] for r in usb_rows):
        verdict = ("orange", "A USB device was connected for the first time this week. Check it was yours.")
    else:
        verdict = ("green", "Quiet week. Nothing urgent happened.")
    return {"agent": a, "status": st, "offline": offline, "t": t, "verdict": verdict,
            "urgent": urgent_rows, "usb": usb_rows, "starts": [fmt(c["t"]) for c in starts],
            "files": file_rows, "bg": bg_rows, "server": a == SERVER}


def display_name(a):
    return "Wazuh server" if a == SERVER else a


def subject_for(r, start, now):
    t = r["t"]
    if r["offline"] and not t["total"]:
        tail = "no data (laptop off)"
    else:
        parts = [f"{t['urgent']} urgent"]
        if not r["server"]:
            parts += [f"{len(r['usb'])} USB", f"{len(r['files'])} new files"]
        tail = ", ".join(parts)
    return f"Wazuh Alert - {display_name(r['agent'])} - weekly summary {start:%d %b} - {now:%d %b}: {tail}"


def render_text(r, start, now):
    t = r["t"]
    out = [f"{display_name(r['agent'])} - WEEKLY SUMMARY", f"{start:%a %d %b} - {now:%a %d %b %Y}", "",
           r["verdict"][1], ""]
    if r["offline"] and not t["total"]:
        return "\n".join(out) + "\n"
    out.append("THINGS TO LOOK AT")
    if r["urgent"]:
        for u in r["urgent"]:
            more = f" ({u['times']} times, last {u['last']})" if u["times"] > 1 else ""
            out.append(f"  {u['when']}  {u['what']}{more}")
            for d in u["details"]:
                out.append(f"      - {d}")
            if u["more"]:
                out.append(f"      - ... and {u['more']} more")
            out.append(f"      What to do: {u['check']}")
    else:
        out.append("  Nothing urgent.")
    out.append("")
    if not r["server"]:
        out.append("USB DEVICES CONNECTED")
        for u in r["usb"]:
            out.append(f"  {u['when']}  {u['device']}  -  {u['kind']}{'  - FIRST TIME EVER' if u['new'] else ''}")
        if not r["usb"]:
            out.append("  None.")
        out.append("")
        out.append("NEW FILES IN YOUR FOLDERS")
        for f in r["files"][:MAX_LISTED]:
            out.append(f"  {f['when']}  {f['name']}  ({f['type']})  in {f['folder']}")
        if len(r["files"]) > MAX_LISTED:
            out.append(f"  ... and {len(r['files']) - MAX_LISTED} more")
        if not r["files"]:
            out.append("  None.")
        out.append("")
        if r["bg"]:
            out.append("BACKGROUND: FILES INSTALLED BY UPDATES AND APPS (normal)")
            for b in r["bg"][:8]:
                out.append(f"  {b['n']:>5}  {b['what']} ({b['types']})")
            out.append("")
    out.append(f"In numbers: {t['total']} events, {t['urgent']} urgent, {t['notable']} worth a look on the dashboard.")
    return "\n".join(out) + "\n"


def h(s):
    import html
    return html.escape(str(s))


COLORS = {"red": ("#fdecea", "#b3261e"), "orange": ("#fff4e5", "#a15c00"),
          "green": ("#e8f5e9", "#1b5e20"), "grey": ("#f1f3f4", "#5f6368")}


def table(headers, rows):
    th = "".join(f'<th style="text-align:left;padding:6px 10px;border-bottom:2px solid #ddd;'
                 f'font-size:13px;color:#555">{h(x)}</th>' for x in headers)
    trs = []
    for i, row in enumerate(rows):
        bg = "#fafafa" if i % 2 else "#ffffff"
        tds = "".join(f'<td style="padding:6px 10px;border-bottom:1px solid #eee;font-size:14px;'
                      f'vertical-align:top">{cell}</td>' for cell in row)
        trs.append(f'<tr style="background:{bg}">{tds}</tr>')
    return (f'<table cellspacing="0" style="border-collapse:collapse;width:100%;margin:6px 0 18px">'
            f"<tr>{th}</tr>{''.join(trs)}</table>")


def section(title, body):
    return (f'<h2 style="font-size:17px;margin:22px 0 6px;color:#222;border-bottom:1px solid #eee;'
            f'padding-bottom:4px">{h(title)}</h2>{body}')


def muted(text):
    return f'<p style="color:#777;font-size:14px;margin:4px 0 14px">{text}</p>'


def render_html(r, start, now):
    t = r["t"]
    bg, fg = COLORS[r["verdict"][0]]
    parts = [
        '<div style="font-family:Segoe UI,Helvetica,Arial,sans-serif;max-width:760px;margin:auto;color:#222">',
        f'<h1 style="font-size:22px;margin:10px 0 2px">{h(display_name(r["agent"]))}</h1>',
        f'<div style="color:#666;font-size:14px">Weekly summary, {start:%a %d %b} - {now:%a %d %b %Y}</div>',
        f'<div style="background:{bg};color:{fg};padding:12px 16px;border-radius:8px;margin:14px 0;'
        f'font-size:16px;font-weight:600">{h(r["verdict"][1])}</div>',
    ]
    if r["offline"] and not t["total"]:
        parts.append("</div>")
        return "".join(parts)

    if r["urgent"]:
        rows = []
        for u in r["urgent"]:
            cell = "<b>" + h(u["what"]) + "</b>"
            if u["times"] > 1:
                cell += f'<br><span style="color:#777;font-size:12px">{u["times"]} times, last {h(u["last"])}</span>'
            if u["details"]:
                items = "".join(f"<li>{h(d)}</li>" for d in u["details"])
                if u["more"]:
                    items += f"<li>... and {u['more']} more</li>"
                cell += f'<ul style="margin:4px 0 4px 18px;padding:0;font-size:13px;color:#333">{items}</ul>'
            cell += (f'<div style="background:#f5f7fa;border-left:3px solid #1a73e8;padding:6px 10px;'
                     f'margin-top:4px;font-size:13px;color:#333"><b>What to do:</b> {h(u["check"])}</div>')
            rows.append([h(u["when"]), cell])
        parts.append(section("Things to look at", table(["When", "What happened"], rows)))
    else:
        parts.append(section("Things to look at", muted("Nothing urgent this week.")))

    if not r["server"]:
        if r["usb"]:
            rows = [[h(u["when"]), "<b>" + h(u["device"]) + "</b>", h(u["kind"]),
                     '<span style="color:#b3261e;font-weight:600">First time ever</span>' if u["new"] else "Seen before"]
                    for u in r["usb"]]
            body = table(["When", "Device", "Kind", ""], rows)
        else:
            body = muted("No USB devices were connected.")
        if r["starts"]:
            body += muted(f"Not counted: {len(r['starts'])} laptop start / wake-up(s), when Windows re-detects "
                          f"the built-in camera, Bluetooth and anything left plugged in.")
        parts.append(section("USB devices connected", body))

        if r["files"]:
            rows = [[h(f["when"]), "<b>" + h(f["name"]) + "</b>", h(f["type"]),
                     f'<span style="color:#555;font-size:13px">{h(f["folder"])}</span>']
                    for f in r["files"][:MAX_LISTED]]
            body = table(["When", "File", "Type", "Folder"], rows)
            if len(r["files"]) > MAX_LISTED:
                body += muted(f"... and {len(r['files']) - MAX_LISTED} more (see the dashboard).")
        else:
            body = muted("No new programs, documents or archives in your folders.")
        parts.append(section("New files in your folders", body))

        if r["bg"]:
            rows = [[h(b["what"]), str(b["n"]), h(b["types"])] for b in r["bg"][:8]]
            parts.append(section("Background: files installed by updates and apps",
                                 muted("Normal activity, shown so you can spot anything unfamiliar.")
                                 + table(["Who", "Files", "Types"], rows)))

    parts.append(f'<p style="color:#999;font-size:12px;margin-top:26px">In numbers: {t["total"]} events, '
                 f'{t["urgent"]} urgent, {t["notable"]} worth a look on the dashboard. Sources: Wazuh alerts '
                 f'(USB: Windows event 6416 / rule 60227, first-ever device: rule 100221; files: Wazuh file '
                 f'watch rule 554 and Sysmon rule 100140). How it works: docs/16-weekly-summary.md in the wazuh-homelab repo.</p></div>')
    return "".join(parts)


def build():
    status = agent_status()
    totals = counts()
    urgent = urgent_alerts()
    usb = usb_connections()
    files = new_files()
    seen = last_seen()
    agents = sorted(set(totals) | set(usb) | set(files) | set(urgent) | set(status), key=lambda a: (a == SERVER, a))
    now = datetime.now(tz())
    start = now - timedelta(days=DAYS)
    mails = []
    for a in agents:
        if a == SERVER and os.environ.get("SUMMARY_SERVER") != "1":
            continue  # laptops only (SUMMARY_SERVER=1 adds the Wazuh server's own email)
        r = agent_report(a, totals, urgent, usb, files, status, seen)
        if r["offline"] and not r["t"]["total"] and os.environ.get("SUMMARY_OFFLINE") != "1":
            continue  # laptop not connected to Wazuh all week: no email (SUMMARY_OFFLINE=1 sends a short one)
        mails.append((subject_for(r, start, now), render_text(r, start, now), render_html(r, start, now)))
    return mails


def main():
    import signal
    signal.signal(signal.SIGPIPE, signal.SIG_DFL)  # quiet exit when piped into head / less
    # Cron can run at two UTC hours on Sundays; only the run at SUMMARY_AT_HOUR in DIGEST_TZ sends
    # (so the local time stays the same in winter and summer time).
    at = os.environ.get("SUMMARY_AT_HOUR")
    if at and datetime.now(tz()).hour != int(at):
        return
    mails = build()
    only = os.environ.get("SUMMARY_AGENT")  # e.g. SUMMARY_AGENT=LAPTOP-1 to send just one
    if only:
        mails = [m for m in mails if f" - {only} - " in m[0]]
    if "--dry-run" in sys.argv:
        for subject, text, _ in mails:
            print("Subject:", subject)
            print()
            print(text)
            print("=" * 70)
        return
    if "--html" in sys.argv:  # write the HTML versions to /tmp to look at them in a browser
        for subject, _, html_ in mails:
            name = "/tmp/weekly-" + re.sub(r"\W+", "-", subject.split(" - ")[1]) + ".html"
            with open(name, "w") as f:
                f.write(html_)
            print("wrote", name)
        return
    if not MAIL_FROM or not MAIL_TO:
        sys.exit("DIGEST_FROM / DIGEST_TO not set")
    for subject, text, html_ in mails:
        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = formataddr(("Wazuh Alert", MAIL_FROM))
        msg["To"] = MAIL_TO
        msg.set_content(text)
        msg.add_alternative(html_, subtype="html")
        subprocess.run(["/usr/sbin/sendmail", "-t", "-oi", "-f", MAIL_FROM], input=msg.as_bytes(), check=True)
        print("SENT:", subject)


if __name__ == "__main__":
    main()
