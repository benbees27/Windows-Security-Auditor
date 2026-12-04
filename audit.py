"""Windows Security Auditor: read-only health check of this PC's security settings.

python audit.py               run every check -> report.html + results.json
python audit.py --selfcheck   offline test of every check using canned outputs
Nothing is changed; each check only reads settings. Some checks need an admin terminal and show "unknown" otherwise.
"""
import argparse
import html
import json
import subprocess
import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).parent
RISKY_PORTS = {21: "FTP", 23: "Telnet", 135: "RPC", 139: "NetBIOS", 445: "SMB file sharing", 3389: "Remote Desktop",
               5900: "VNC", 5985: "WinRM", 3306: "MySQL", 5432: "PostgreSQL", 27017: "MongoDB"}
WEIGHT = {"pass": 1.0, "warn": 0.5, "fail": 0.0}


def ps(cmd):
    """Run a read-only PowerShell command and return parsed JSON (or None if it failed)."""
    p = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                        f"{cmd} | ConvertTo-Json -Depth 3 -Compress"], capture_output=True, text=True, timeout=60)
    out = p.stdout.strip()
    if p.returncode or not out:
        return None
    try:
        return json.loads(out)
    except ValueError:
        return None


def as_list(x):
    return [] if x is None else x if isinstance(x, list) else [x]


def check_firewall(run):
    data = as_list(run("Get-NetFirewallProfile | Select-Object Name,Enabled"))
    if not data:
        return "unknown", "Couldn't read firewall profiles.", ""
    off = [d["Name"] for d in data if not d.get("Enabled")]
    if off:
        return "fail", f"Firewall is OFF for: {', '.join(off)}.", "Settings > Privacy & security > Windows Security > Firewall: turn it on for every network type."
    return "pass", "Firewall is on for every profile (Domain, Private, Public).", ""


def check_defender(run):
    d = run("Get-MpComputerStatus | Select-Object AntivirusEnabled,RealTimeProtectionEnabled,AntivirusSignatureAge")
    if not d:
        return "unknown", "Couldn't read Microsoft Defender status (another antivirus may be installed).", ""
    if not d.get("AntivirusEnabled") or not d.get("RealTimeProtectionEnabled"):
        return "fail", "Antivirus or real-time protection is turned off.", "Windows Security > Virus & threat protection: turn on real-time protection."
    age = d.get("AntivirusSignatureAge") or 0
    if age > 7:
        return "warn", f"Virus definitions are {age} days old.", "Windows Security > Virus & threat protection > Protection updates > Check for updates."
    return "pass", f"Defender is on with real-time protection; definitions are {age} day(s) old.", ""


def check_updates(run):
    d = as_list(run("Get-HotFix | Where-Object InstalledOn | Sort-Object InstalledOn -Descending | Select-Object -First 1 "
                    "@{n='Days';e={[int]((Get-Date)-$_.InstalledOn).TotalDays}},HotFixID"))
    if not d:
        return "unknown", "Couldn't read installed updates.", ""
    days = d[0]["Days"]
    if days > 60:
        return "fail", f"The last update was installed {days} days ago.", "Settings > Windows Update > Check for updates."
    if days > 30:
        return "warn", f"The last update was installed {days} days ago.", "Settings > Windows Update > Check for updates."
    return "pass", f"The last update ({d[0]['HotFixID']}) was installed {days} day(s) ago.", ""


def check_uac(run):
    d = run("Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' | "
            "Select-Object EnableLUA,ConsentPromptBehaviorAdmin")
    if not d:
        return "unknown", "Couldn't read User Account Control settings.", ""
    if d.get("EnableLUA") != 1:
        return "fail", "User Account Control (UAC) is disabled.", "Search 'Change User Account Control settings' and set it to the default level."
    if d.get("ConsentPromptBehaviorAdmin") == 0:
        return "warn", "UAC never asks admins before elevating.", "Search 'Change User Account Control settings' and move the slider up to the default."
    return "pass", "User Account Control is on.", ""


def check_rdp(run):
    d = run("Get-ItemProperty 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server' | Select-Object fDenyTSConnections")
    if not d:
        return "unknown", "Couldn't read the Remote Desktop setting.", ""
    if d.get("fDenyTSConnections") == 0:
        return "warn", "Remote Desktop is enabled, so other machines can try to log in.", "Settings > System > Remote Desktop: turn it off unless you use it."
    return "pass", "Remote Desktop is off.", ""


def check_ports(run):
    d = as_list(run("Get-NetTCPConnection -State Listen | Where-Object { $_.LocalAddress -in '0.0.0.0','::' } | "
                    "Select-Object LocalPort,@{n='Process';e={(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName}}"))
    if not d:
        return "unknown", "Couldn't list listening ports.", ""
    seen = {(x["LocalPort"], x.get("Process") or "?") for x in d}
    risky = sorted((p, n) for p, n in seen if p in RISKY_PORTS)
    listing = ", ".join(f"{p} ({n})" for p, n in sorted(seen))
    if risky:
        names = ", ".join(f"{p} {RISKY_PORTS[p]} ({n})" for p, n in risky)
        return "warn", f"Open to the network: {names}. All listening ports: {listing}.", \
            "If you don't need these services, turn them off. Make sure the firewall blocks them on Public networks."
    return "pass", f"No commonly attacked ports are open. Listening: {listing}.", ""


def check_admins(run):
    d = as_list(run("Get-LocalGroupMember -Group Administrators | Select-Object Name,ObjectClass"))
    if not d:
        return "unknown", "Couldn't list administrators.", ""
    users = [x["Name"] for x in d if x.get("ObjectClass") == "User"]
    if len(users) > 2:
        return "warn", f"{len(users)} accounts have admin rights: {', '.join(users)}.", "Remove admin rights from accounts that don't need them."
    return "pass", f"Admin accounts: {', '.join(users) or 'none listed'}.", ""


def check_guest(run):
    d = run("Get-LocalUser -Name Guest -ErrorAction SilentlyContinue | Select-Object Enabled")
    if d is None:
        return "pass", "No Guest account found.", ""
    if d.get("Enabled"):
        return "fail", "The built-in Guest account is enabled.", "Run in an admin terminal: Disable-LocalUser -Name Guest"
    return "pass", "The Guest account is disabled.", ""


def check_smb1(run):
    d = run("Get-SmbServerConfiguration | Select-Object EnableSMB1Protocol")
    if not d:
        return "unknown", "Couldn't read SMB settings (needs an admin terminal).", ""
    if d.get("EnableSMB1Protocol"):
        return "fail", "SMBv1, the old file-sharing protocol abused by WannaCry, is on.", \
            "Run in an admin terminal: Set-SmbServerConfiguration -EnableSMB1Protocol $false"
    return "pass", "SMBv1 is off.", ""


def check_bitlocker(run):
    d = run("Get-BitLockerVolume -MountPoint C: | Select-Object ProtectionStatus")
    if not d:
        return "unknown", "Couldn't read BitLocker status (needs an admin terminal, or isn't available on Windows Home).", \
            "On Windows Home, check Settings > Privacy & security > Device encryption."
    if d.get("ProtectionStatus") != 1:
        return "warn", "Drive C: isn't encrypted, so a stolen laptop's files would be readable.", "Turn on BitLocker or Device encryption."
    return "pass", "Drive C: is encrypted with BitLocker.", ""


def check_startup(run):
    d = as_list(run("Get-CimInstance Win32_StartupCommand | Select-Object Name,Command"))
    names = sorted({x["Name"] for x in d})
    if len(names) > 12:
        return "warn", f"{len(names)} programs start automatically: {', '.join(names)}.", \
            "Task Manager > Startup apps: disable anything you don't recognise or need."
    return "pass", f"{len(names)} startup programs: {', '.join(names) or 'none'}.", ""


CHECKS = [("Firewall", check_firewall), ("Antivirus", check_defender), ("Windows Update", check_updates),
          ("User Account Control", check_uac), ("Remote Desktop", check_rdp), ("Open network ports", check_ports),
          ("Administrator accounts", check_admins), ("Guest account", check_guest), ("SMBv1", check_smb1),
          ("Disk encryption", check_bitlocker), ("Startup programs", check_startup)]


def run_all(run=ps):
    results = []
    for name, fn in CHECKS:
        try:
            status, detail, fix = fn(run)
        except Exception as e:  # one broken check shouldn't sink the whole audit
            status, detail, fix = "unknown", f"Check crashed: {e!r}", ""
        results.append({"check": name, "status": status, "detail": detail, "fix": fix})
    scored = [r for r in results if r["status"] in WEIGHT]
    score = round(100 * sum(WEIGHT[r["status"]] for r in scored) / len(scored)) if scored else 0
    return results, score


def write_report(results, score):
    (ROOT / "results.json").write_text(json.dumps({"score": score, "results": results}, indent=1), encoding="utf-8")
    icon = {"pass": "✅", "warn": "⚠️", "fail": "❌", "unknown": "❔"}
    order = {"fail": 0, "warn": 1, "unknown": 2, "pass": 3}
    e = html.escape
    rows = "".join(f"<tr class={r['status']}><td>{icon[r['status']]}</td><td><b>{e(r['check'])}</b></td>"
                   f"<td>{e(r['detail'])}{'<div class=fix>How to fix: ' + e(r['fix']) + '</div>' if r['fix'] and r['status'] != 'pass' else ''}</td></tr>"
                   for r in sorted(results, key=lambda r: order[r["status"]]))
    grade = "Good" if score >= 85 else "Needs work" if score >= 60 else "At risk"
    page = f"""<!doctype html><meta charset=utf-8><title>Security audit</title>
<style>body{{font:15px/1.5 system-ui;background:#0f1115;color:#e6e6e6;max-width:900px;margin:40px auto;padding:0 20px}}
.score{{font-size:48px;font-weight:700}} table{{border-collapse:collapse;width:100%;margin-top:20px}}
td{{padding:10px;border-bottom:1px solid #23262d;vertical-align:top}} .fail td:first-child{{background:#3a1515}}
.warn td:first-child{{background:#33290f}} .fix{{color:#9ecbff;margin-top:4px}} small{{color:#8a8f98}}</style>
<h1>Windows Security Audit</h1><small>{datetime.now():%Y-%m-%d %H:%M} · read-only checks</small>
<div class=score>{score}/100 <small>{grade}</small></div><table>{rows}</table>
<p><small>Unknown checks aren't scored. Run from an admin terminal to fill them in.</small></p>"""
    (ROOT / "report.html").write_text(page, encoding="utf-8")


def selfcheck():
    canned = {
        "Get-NetFirewallProfile": [{"Name": "Domain", "Enabled": True}, {"Name": "Public", "Enabled": False}],
        "Get-MpComputerStatus": {"AntivirusEnabled": True, "RealTimeProtectionEnabled": True, "AntivirusSignatureAge": 1},
        "Get-HotFix": {"Days": 45, "HotFixID": "KB0000001"},
        "Policies\\System": {"EnableLUA": 1, "ConsentPromptBehaviorAdmin": 5},
        "Terminal Server": {"fDenyTSConnections": 0},
        "Get-NetTCPConnection": [{"LocalPort": 445, "Process": "System"}, {"LocalPort": 7680, "Process": "svchost"}],
        "Get-LocalGroupMember": [{"Name": "PC\\me", "ObjectClass": "User"}],
        "Get-LocalUser": {"Enabled": False},
        "Get-SmbServerConfiguration": None,
        "Get-BitLockerVolume": {"ProtectionStatus": 1},
        "Win32_StartupCommand": [{"Name": "OneDrive", "Command": "x"}],
    }

    def fake(cmd):
        return next(v for k, v in canned.items() if k in cmd)
    results, score = run_all(fake)
    s = {r["check"]: r["status"] for r in results}
    assert s["Firewall"] == "fail" and s["Antivirus"] == "pass" and s["Windows Update"] == "warn", s
    assert s["Remote Desktop"] == "warn" and s["Open network ports"] == "warn" and s["SMBv1"] == "unknown", s
    assert s["Guest account"] == "pass" and s["Disk encryption"] == "pass", s
    assert 0 < score < 100
    print(f"selfcheck passed (sample score {score})")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--selfcheck", action="store_true")
    a = ap.parse_args()
    if a.selfcheck:
        return selfcheck()
    if sys.platform != "win32":
        sys.exit("This auditor is for Windows.")
    results, score = run_all()
    write_report(results, score)
    for r in results:
        print(f"{r['status']:8} {r['check']:24} {r['detail'][:90]}")
    print(f"\nScore: {score}/100. Full report: {ROOT / 'report.html'}")


if __name__ == "__main__":
    main()
