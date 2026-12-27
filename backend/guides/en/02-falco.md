# Falco: syscall guardian (eBPF)
> Watches every system call and compares it against behavioral rules, alerting you the moment suspicious behavior happens.

## How it works
- Runs in the kernel via modern eBPF, with no kernel module built by hand.
- Every event is evaluated against the default Falco rules + our local rules, and written as JSON.

## Top alerts and what they mean
- **Terminal shell spawned**: a shell spawned from an unexpected process (browser, document, or stealthy program).
- **Read sensitive file untrusted**: an unauthorized process opened /etc/shadow or an SSH key.
- **Write below etc / binary**: modification of system files (stealth installation indicator).
- **Outbound connection**: a network connection from a process you would not expect to make one.

## When should I really worry?
If you do not recognize the process or its parent, or the process comes from an office app/browser, or the alert repeats after reboot.
If you are installing packages right now, "Package management binary executed" is expected.

## What Falco does not do
It does not block or delete; it only observes. Blocking can be done by Tetragon (not installed) or CrowdSec for IP addresses.

