# YARA-X and AIDE: file scanning and integrity monitoring
> YARA-X matches malware "signatures" in a file; AIDE detects any change in system files.

## YARA-X
- VirusTotal's official tool (faster Rust version of YARA) with the `yr` executable.
- Rules live in `/opt/defense-panel/yara-rules`.
- Scan any suspicious file from the "Scan" page in the panel: type the path → "Start scan".
- On a match a **high** alert is recorded with the rule name and file, and the file is neither run nor deleted automatically — the decision is yours.
- For a quick terminal scan: `yr scan -w --ignore-invalid-rules /opt/defense-panel/yara-rules /path/to/file`

## AIDE
- Takes hashes of important system files, then compares them every day at 03:15.
- Latest report: `/var/log/defense-panel/aide/latest.txt`.
- If a file shows "added/removed/changed": review it. If it came from a legitimate package update, rebuild the baseline:
  `sudo aideinit && sudo cp /var/lib/aide/aide.db.new /var/lib/aide/aide.db`
- A change you cannot explain in `/etc` or `/usr/bin` is a classic compromise indicator (stealth installation).

