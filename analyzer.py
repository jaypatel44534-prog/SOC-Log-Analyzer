import argparse, csv, json, re
from collections import defaultdict
from pathlib import Path
from datetime import datetime

AUTH_RE = re.compile(
    r"(?P<ts>\S+)\s+(?P<host>\S+)\s+sshd\[\d+\]: "
    r"(?P<action>Failed password|Accepted password) for "
    r"(?:invalid user )?(?P<user>\S+) from (?P<ip>\S+)"
)
WEB_RE = re.compile(r'(?P<ip>\S+) - - \[(?P<ts>[^\]]+)\] "(?P<method>\S+) (?P<path>\S+) [^"]+" (?P<status>\d+)')

def analyze(lines, threshold=5):
    failures = defaultdict(list)
    events = []
    for line_no, line in enumerate(lines, 1):
        m = AUTH_RE.search(line)
        if m:
            d = m.groupdict()
            events.append({"line": line_no, "type": "auth", **d})
            if d["action"].startswith("Failed"):
                failures[d["ip"]].append((line_no, d["user"], d["ts"]))
            continue
        w = WEB_RE.search(line)
        if w:
            d = w.groupdict()
            events.append({"line": line_no, "type": "web", **d})
    alerts = []
    for ip, attempts in failures.items():
        if len(attempts) >= threshold:
            alerts.append({
                "id": f"AUTH-{len(alerts)+1:03d}", "severity": "HIGH",
                "category": "Repeated authentication failures", "source_ip": ip,
                "count": len(attempts), "evidence_lines": [x[0] for x in attempts],
                "users": sorted({x[1] for x in attempts}),
                "recommendation": "Validate whether the source is expected; review MFA, account lockout, and surrounding successful logins."
            })
    by_ip = defaultdict(list)
    for e in events:
        if e["type"] == "web":
            by_ip[e["ip"]].append(e)
    for ip, evs in by_ip.items():
        probes = [e for e in evs if any(x in e["path"].lower() for x in ("/.env", "/wp-admin", "/phpmyadmin", "/etc/passwd"))]
        if probes:
            alerts.append({
                "id": f"WEB-{len(alerts)+1:03d}", "severity": "MEDIUM",
                "category": "Sensitive-path probing", "source_ip": ip,
                "count": len(probes), "evidence_lines": [e["line"] for e in probes],
                "users": [], "recommendation": "Check whether requests reached sensitive resources; verify access controls and review adjacent requests."
            })
    return {"event_count": len(events), "alert_count": len(alerts), "alerts": alerts}

def main():
    ap = argparse.ArgumentParser(description="Analyze supported SSH auth and Apache-style access log lines.")
    ap.add_argument("--input", required=True)
    ap.add_argument("--output", default="reports/run")
    ap.add_argument("--threshold", type=int, default=5)
    args = ap.parse_args()
    result = analyze(Path(args.input).read_text(errors="replace").splitlines(), args.threshold)
    out = Path(args.output); out.parent.mkdir(parents=True, exist_ok=True)
    out.with_suffix(".json").write_text(json.dumps(result, indent=2))
    with out.with_suffix(".csv").open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=["id","severity","category","source_ip","count","evidence_lines","recommendation"])
        writer.writeheader()
        for a in result["alerts"]:
            row = {k:a.get(k) for k in writer.fieldnames}
            row["evidence_lines"] = ";".join(map(str, a["evidence_lines"]))
            writer.writerow(row)
    print(f"Analyzed {result['event_count']} events; generated {result['alert_count']} alerts.")
    print(f"Reports: {out.with_suffix('.json')} and {out.with_suffix('.csv')}")

if __name__ == "__main__":
    main()
