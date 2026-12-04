# Windows Security Auditor

A read-only health check of your PC's security. It runs 11 checks, scores the machine out of 100, and writes `report.html` with a step-by-step fix for anything that isn't right. **It never changes a setting.**

| Check | What it looks at |
|---|---|
| Firewall | Is it on for Domain, Private and Public networks? |
| Antivirus | Is Defender on, with real-time protection and fresh definitions? |
| Windows Update | How long ago was the last update installed? |
| User Account Control | Is UAC enabled, and does it prompt? |
| Remote Desktop | Is RDP open to logins? |
| Open network ports | Are commonly attacked ports (SMB, RDP, VNC, Telnet, databases...) listening on the network? |
| Administrator accounts | How many accounts have admin rights? |
| Guest account | Is the built-in Guest account enabled? |
| SMBv1 | Is the old file-sharing protocol abused by WannaCry on? |
| Disk encryption | Is BitLocker protecting drive C:? |
| Startup programs | How many programs launch automatically? |

```
python audit.py              # -> report.html, results.json
python audit.py --selfcheck  # tests every check with fake data, no system access
```

Some checks (BitLocker, SMB) need an **admin terminal**. Without one they show as "unknown" and aren't scored. Uses only the Python standard library and PowerShell.
