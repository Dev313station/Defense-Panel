# Suricata: the network eyes
> Reads packets on the network interface and matches them against thousands of signature rules (ET Open) to detect scans, exploitation and C2 traffic.

## What you see in the panel
Each alert has: source and destination address and port, signature name, and category.
- **SCAN**: port scanning — usually reconnaissance before an attack.
- **EXPLOIT/RCE**: known exploitation attempt — high risk.
- **TROJAN/C2/MALWARE**: traffic resembling command-and-control or malware.
- **POLICY**: unusual traffic (policy alert) — highest false-positive chance.

## Important notes for a personal machine
- Suricata monitors the WiFi interface (`wlp3s0`) in IDS-only mode (observe, no blocking) to avoid cutting your connection.
- For encrypted traffic (HTTPS) only the address, port and SNI are visible, not the content.
- Your own scan of a lab machine will show as SCAN; if intentional, mark the alert as handled.

## First action on EXPLOIT/C2
Isolate the network temporarily, inspect the connecting process (osquery/OpenSnitch), then scan files with YARA-X, and stop the targeted service if you do not need it.

