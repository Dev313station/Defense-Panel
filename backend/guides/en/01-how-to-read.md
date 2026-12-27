# How to read panel alerts?
> A quick guide to understanding severity levels, insight cards, and making a decision.

## Severity levels
- **critical**: direct indicator of compromise or remote control (e.g. reverse shell). Act immediately.
- **high**: dangerous behavior that deserves immediate investigation (reading /etc/shadow, exploitation attempt).
- **medium**: needs review; may be legitimate or the start of an attack.
- **low**: information about unusual activity, or a policy alert.
- **info**: normal record (e.g. new outbound connection) used for context.

## The insight card
Every alert has a card explaining: **what happened**, **why it matters**, **false-positive likelihood**, and **what to do**.
"High false positive" means the event may be your own normal activity — it does not mean you should ignore it without reading.

## Steps for handling any alert
1. Read the process and its parent (who launched it?), and the destination/file.
2. Ask: is this my activity? If it is something you installed, mark the alert as handled ("Handled" button).
3. If it is strange: stop the process, scan the file with YARA-X, and block the address via CrowdSec if it is external.
4. Open "unhandled" alerts reduce the posture score on the Overview; handle them so the real score shows.

