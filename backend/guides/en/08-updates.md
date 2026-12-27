# Safe updates for the panel's tools
> A daily 09:00 check only alerts you when an update is available — it upgrades nothing and holds nothing — then you choose when and how to update without breaking the panel.

## How the check works
- The `defense-panel-updates.service` unit (oneshot) is scheduled by `defense-panel-updates.timer` daily at 09:00 (with catch-up if the machine was off at that time).
- It refreshes the apt indexes (`apt-get update`), reads `apt list --upgradable` and accepts **panel tool packages only**:
  falco, osquery, crowdsec, crowdsec-firewall-bouncer(-nftables), suricata, opensnitch, aide, plus YARA-X via its latest GitHub release.
- It compares installed package versions against the previous day's snapshot, and if a version changed (after a manual upgrade) it records a dedicated alert.
- It writes a summary to `/var/lib/defense-panel/updates.json`, records events in the panel under the "Updates" source, and sends one desktop notification per new event.
- It never installs, upgrades or deletes any package: the decision is yours.

## How do I upgrade safely (one tool at a time)?
1. To get oriented: open the "Services" page and note the service status before upgrading (`systemctl status` in a terminal works too).
2. Upgrade a single package only:
   `sudo apt update && sudo apt install --only-upgrade falco`
3. If the new version replaced a config file, re-apply the panel patching in order:
   - The tool itself: `sudo bash install/install.sh --phase 10` (Falco) or `40` (Suricata) or `50`/`60` depending on the tool.
   - Then `sudo bash install/install.sh --phase 70` and `--phase 80` to redeploy the collector and UI.
4. Verify: `sudo bash install/install.sh --phase 90` (expected result: all checks PASS), and check `journalctl -u <unit> -n 50` on any failure.
5. Confirm stability: if the posture score drops or unexpected events appear, go back to the previous version:
   `sudo apt install <pkg>=<old version>` then repeat steps 2-3.

## YARA-X
- Not an apt package: it is downloaded from GitHub releases (install logic in `install/60-yara-aide.sh`).
- To upgrade: re-run phase `sudo bash install/install.sh --phase 60` after updating the release URL, then verify with `yr --version` and `--phase 90`.

## On failure
- `updates.json` carries the state: `degraded` means the check failed (network or apt lock) and "detail" explains why.
- To run the check manually right now: `sudo systemctl start defense-panel-updates.service` then `journalctl -u defense-panel-updates.service -n 30`.
- A failed notification does not break the check; the alert stays on the Events page.

## What not to do
- Do not `apt-mark hold` the panel's tools (it blocks silent security updates).
- Do not run a full upgrade (`apt upgrade` for every package) during an active security investigation; update one tool, verify, then move to the next.

