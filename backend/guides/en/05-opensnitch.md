# OpenSnitch: who is connecting out?
> An interactive application firewall that records every outbound connection: which program, to which address and port, and the decision.

## Our setup
- Runs as a service only (no GUI) in "allow by default with logging" mode so it does not cut your connection.
- Every new connection is logged to `/var/log/defense-panel/opensnitch/opensnitchd.log` and read by the collector.
- For interactive control (allow/deny dialog) you can install `opensnitch-ui` later if you want.

## How to read the results
- **New outbound connection (info)**: useful info — you learn who talks to where. Much of it is normal (browser, updates).
- **Denied outbound connection (high)**: a program tried to leave and was denied — worth investigating.

## Accuracy note
OpenSnitch log format may change between versions; if few or strange events appear, tell me to adjust the parser.
A format-independent permanent alternative: the **osquery** source, which queries active connections directly from the kernel.

