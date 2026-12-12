"""Parse Windows-style logon logs, flag brute-force / password-spraying sources,
enrich them (geo/ASN + Tor exit check), and write a Markdown triage report.
Educational project (developed with AI assistance). Uses synthetic data; no API keys."""
import ipaddress
import re
import sys
import time
from collections import defaultdict
from datetime import datetime, timedelta

import requests

LOG_FILE = sys.argv[1] if len(sys.argv) > 1 else "sample_auth.log"
REPORT_FILE = "triage_report.md"
WINDOW = timedelta(seconds=60)
BURST_THRESHOLD = 5      # failures inside WINDOW to flag a source
SPRAY_MIN_USERS = 4      # distinct accounts from one source => spraying
TOR_LIST_URL = "https://check.torproject.org/torbulkexitlist"
GEO_URL = "http://ip-api.com/json/{ip}?fields=status,message,country,isp,as,query"

LINE_RE = re.compile(
    r"^(?P<ts>\S+) EventID=(?P<eid>\d+) TargetUser=(?P<user>\S+) "
    r"LogonType=(?P<ltype>\d+) SourceIP=(?P<ip>\S+) Status=(?P<status>\S+)$"
)


def parse_log(path):
    """Return (failed logons, successful logons, skipped line count)."""
    failures, successes, skipped = [], [], 0
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            m = LINE_RE.match(line)
            if not m:
                skipped += 1
                continue
            try:
                ts = datetime.strptime(m["ts"], "%Y-%m-%dT%H:%M:%SZ")
                ipaddress.ip_address(m["ip"])
            except ValueError:
                skipped += 1
                continue
            event = {"ts": ts, "user": m["user"], "ip": m["ip"]}
            if m["eid"] == "4625":
                failures.append(event)
            elif m["eid"] == "4624":
                successes.append(event)
    return failures, successes, skipped


def max_burst(times):
    """Largest number of events inside any WINDOW (sliding window)."""
    times = sorted(times)
    best, left = 0, 0
    for right, t in enumerate(times):
        while t - times[left] > WINDOW:
            left += 1
        best = max(best, right - left + 1)
    return best


def analyze(failures, successes):
    by_ip = defaultdict(list)
    for e in failures:
        by_ip[e["ip"]].append(e)

    findings = []
    for ip, events in by_ip.items():
        burst = max_burst([e["ts"] for e in events])
        if burst < BURST_THRESHOLD:
            continue
        users = defaultdict(int)
        for e in events:
            users[e["user"]] += 1
        first = min(e["ts"] for e in events)
        last = max(e["ts"] for e in events)
        success = [s for s in successes
                   if s["ip"] == ip and first <= s["ts"] <= last + timedelta(minutes=10)]
        if len(users) >= SPRAY_MIN_USERS:
            pattern, attack = "Password spraying suspected", "T1110.003"
        elif max(users.values()) >= BURST_THRESHOLD:
            pattern, attack = "Brute force suspected", "T1110.001"
        else:
            pattern, attack = "Burst of failures (pattern unclear)", "T1110"
        findings.append({"ip": ip, "total": len(events), "burst": burst, "users": dict(users),
                         "first": first, "last": last, "pattern": pattern, "attack": attack,
                         "success": success})
    return sorted(findings, key=lambda f: f["burst"], reverse=True)


def load_tor_exits():
    try:
        r = requests.get(TOR_LIST_URL, timeout=15)
        r.raise_for_status()
        return {line.strip() for line in r.text.splitlines() if line.strip()}
    except requests.RequestException as exc:
        print(f"[!] Could not load Tor exit list ({type(exc).__name__})")
        return None


def geo_lookup(ip):
    if ipaddress.ip_address(ip).is_private:
        return {"note": "private/internal address"}
    try:
        data = requests.get(GEO_URL.format(ip=ip), timeout=10).json()
    except (requests.RequestException, ValueError) as exc:
        return {"note": f"lookup failed ({type(exc).__name__})"}
    if data.get("status") != "success":
        return {"note": data.get("message", "lookup failed")}
    return {"country": data["country"], "isp": data["isp"], "asn": data["as"]}


def geo_text(geo):
    if "note" in geo:
        return geo["note"]
    return f"{geo['country']} / {geo['isp']} / {geo['asn']}"


def enrich(findings):
    tor_exits = load_tor_exits()
    for f in findings:
        f["tor"] = "Unknown" if tor_exits is None else ("Yes" if f["ip"] in tor_exits else "No")
        f["geo"] = geo_lookup(f["ip"])
        time.sleep(1.5)  # stay under ip-api's free limit (45 requests/minute)


def write_report(findings, n_fail, n_succ, skipped):
    today = datetime.now().strftime("%Y-%m-%d")
    out = [
        "# Failed-Logon Triage Report",
        f"_Generated {today} from synthetic data. Draft notes require analyst review._\n",
        f"* Failed logons parsed (4625): **{n_fail}**",
        f"* Successful logons parsed (4624): **{n_succ}**",
        f"* Lines skipped (unparseable): **{skipped}**",
        f"* Sources flagged (>= {BURST_THRESHOLD} failures in 60s): **{len(findings)}**\n",
        "| Source IP | Failures | Peak / 60s | Accounts | Pattern | ATT&CK | Tor exit | Geo / ISP / ASN | Success after failures |",
        "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for f in findings:
        out.append(f"| `{f['ip']}` | {f['total']} | {f['burst']} | {len(f['users'])} | {f['pattern']} | "
                   f"{f['attack']} | {f['tor']} | {geo_text(f['geo'])} | {'YES' if f['success'] else 'No'} |")

    for f in findings:
        severity = "High" if f["success"] else "Medium"
        out += [
            f"\n## Ticket draft: `{f['ip']}`",
            "```text",
            f"SUMMARY: {f['pattern']} from {f['ip']} ({geo_text(f['geo'])}; Tor exit: {f['tor']}). "
            f"{f['total']} failed logons against {len(f['users'])} account(s); peak {f['burst']} in 60 seconds.",
            f"WINDOW (UTC): {f['first']:%H:%M:%S} to {f['last']:%H:%M:%S}",
            f"ACCOUNTS: {', '.join(sorted(f['users']))}",
            f"SUCCESSFUL LOGON AFTER FAILURES: {'YES - possible compromise' if f['success'] else 'None observed'}",
            f"SEVERITY: {severity}",
            "RECOMMENDED: block the source at the perimeter; "
            + ("reset credentials and revoke sessions for the affected account(s); escalate to Tier 2."
               if f["success"] else "monitor the targeted accounts and review for further attempts."),
            "```",
        ]
    with open(REPORT_FILE, "w", encoding="utf-8") as fh:
        fh.write("\n".join(out) + "\n")


def main():
    try:
        failures, successes, skipped = parse_log(LOG_FILE)
    except FileNotFoundError:
        sys.exit(f"Log file not found: {LOG_FILE} (run make_sample_log.py first)")
    print(f"[*] Parsed {len(failures)} failed and {len(successes)} successful logons ({skipped} lines skipped)")
    findings = analyze(failures, successes)
    print(f"[*] Flagged {len(findings)} source IP(s): {', '.join(f['ip'] for f in findings) or 'none'}")
    enrich(findings)
    write_report(findings, len(failures), len(successes), skipped)
    print(f"[done] Report saved to {REPORT_FILE}")


if __name__ == "__main__":
    main()