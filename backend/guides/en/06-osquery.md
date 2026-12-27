# osquery: system inventory in SQL
> Turns machine state (processes, connections, users, services) into SQL tables you can query.

## What the panel collects from it
- Every 15 seconds: active outbound connections (`process_open_sockets` ← `processes`).
- **New** connections to non-local addresses are logged as alerts; if the program is a shell/language interpreter (bash, python, nc...) severity rises to **high** because it is a reverse-shell pattern.
- Local addresses (LAN) are ignored to reduce noise.

## How to read the results
- **Outbound connection from an interpreter process (high)**: bash/python connecting to the internet — rarely normal; inspect pid and command immediately.
- **New outbound connection (low)**: info; recognize it or ignore after checking.

## Useful queries yourself
```
osqueryi "SELECT pid, name, cmdline FROM processes WHERE name IN ('bash','python3','nc');"
osqueryi "SELECT * FROM listening_ports;"
osqueryi "SELECT * FROM process_open_sockets WHERE remote_address != '';"
```

