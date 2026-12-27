# CrowdSec: responsive ban guardian
> Collects signals from system and network logs, bans malicious IP addresses via nftables, and benefits from community reputation lists.

## How it reads your logs
It reads journald (sshd, sudo, system services) through the official parsers `crowdsecurity/linux` and `crowdsecurity/sshd`.
When a scenario matches (SSH brute force, web probing...) it issues a **ban decision** and the bouncer enforces it via nftables.

## What a "ban decision" means in the panel
- The source address, decision type (ban), the scenario that triggered it, and the ban duration.
- The ban actually appears in `nft list ruleset` under the `crowdsec` table.

## Allow-list rules (important for your lab)
Addresses `192.168.0.0/16`, `10.0.0.0/8` and `172.16.0.0/12` are allow-listed so your lab or virtual machines are not banned.
**If a lab address is still banned**, remove it: `sudo cscli decisions delete --ip <IP>` or tell me to adjust the list.

## Useful commands
- `sudo cscli decisions list` — current decisions.
- `sudo cscli metrics` — how many lines the engine read and how many decisions it issued.
- `sudo cscli alerts list` — alert history.

