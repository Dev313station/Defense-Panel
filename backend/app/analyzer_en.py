"""English rendering of the analyzer's rule text and guidance (i18n batch 2).

Kept separate from analyzer.py so the rule patterns stay in one place while the
English wording lives next to its Arabic counterpart; a test asserts every rule
id in analyzer.RULES has an entry here.
"""
from __future__ import annotations

RULES: dict[str, dict[str, str]] = {
    "reverse_shell": {
        "title": "Reverse shell indicator",
        "why": "These patterns open an interactive shell between your machine and another party — full remote control with no visible program.",
        "action": "Kill the process immediately, isolate the machine from the network, and save the command line and destination as evidence before anything else.",
    },
    "obfuscated_exec": {
        "title": "Obfuscated/encoded execution over the network or via base64",
        "why": "Running code that comes from the network or was decoded from base64 straight into a shell bypasses review and hides what it actually does.",
        "action": "Do not re-run the command. Open the link/file in an isolated environment and inspect the process that ran it and the network logs.",
    },
    "download_exec": {
        "title": "Download from the network to a temp path or executing it with an interpreter",
        "why": "Downloading a file and running it directly skips review, and the temp path hides the file from the user.",
        "action": "Do not run the file. Save its URL and hash (sha256sum), then scan it with YARA-X before any step.",
    },
    "chmod_temp_exec": {
        "title": "Granting execute permission to a file in a temp path",
        "why": "Files in /tmp and /dev/shm are usually written without execute permission; adding +x is a classic step before running a downloaded tool.",
        "action": "Inspect the file, its owner and creation time, then delete it if you do not know its origin.",
    },
    "decode_exec": {
        "title": "Decode (base64/xxd) then execute through an interpreter",
        "why": "Decoding base64 text and executing it hides the real command from direct reading.",
        "action": "Rewrite the text before executing (base64 -d without a pipe into a shell) and read what it contains first.",
    },
    "persistence": {
        "title": "Persistence attempt (Cron / SSH keys / LD_PRELOAD)",
        "why": "These are common ways an attacker ensures access comes back after a reboot or a new login.",
        "action": "Review the modified file and the added task, remove them, then find in the logs what added them.",
    },
    "user_change": {
        "title": "User account or sudo permission change",
        "why": "Adding a user or granting sudo without your knowledge gives an attacker permanent access even after a reboot.",
        "action": "Review /etc/passwd, /etc/sudoers and /etc/sudoers.d, remove any entry you do not know, then find who added it.",
    },
    "firewall_defense_disable": {
        "title": "Disabling the firewall or a monitoring tool",
        "why": "The first step after a compromise is often silencing monitoring or opening the firewall so the attacker can work undetected.",
        "action": "Restart the stopped tools immediately and review who ran the command (journalctl/_audit) first.",
    },
    "sensitive_read": {
        "title": "Access to credential/key files",
        "why": "These files hold passwords or access keys; reading them from an unknown process is a credential-theft indicator.",
        "action": "Identify the reading process, compare the read time with your normal activity, and rotate any credential you believe leaked.",
    },
    "memfd_exec": {
        "title": "Execution from memory or a deleted file",
        "why": "Running without a permanent file on disk (memfd or a deleted file) is a common stealth technique for malware.",
        "action": "Isolate the machine if the process is unknown, and save /proc/<pid>/maps output before killing it.",
    },
    "container_escape": {
        "title": "Container escape attempt or unrestricted privileges",
        "why": "A container with full privileges or Docker socket access can escape to the host, and a container escape grants full system privileges.",
        "action": "Check the container and who created it. If it was not you, stop it and inspect its image.",
    },
    "kernel_module": {
        "title": "Kernel module load",
        "why": "Loading a kernel module runs code with the highest privilege in the system; rare in daily use.",
        "action": "Review lsmod/recently loaded modules and compare the module name with known system paths.",
    },
    "history_clear": {
        "title": "Attempt to clear the shell command history",
        "why": "Clearing history deprives you of the trace of what ran on the machine; used to hide previous steps.",
        "action": "Review the Falco/journalctl log for the same period to recover what was erased.",
    },
    "temp_exec": {
        "title": "Execution from a temp path (/tmp or /dev/shm)",
        "why": "Temp paths are wiped on reboot, so attackers use them for files that go unnoticed.",
        "action": "Scan the file with YARA-X and save its hash (sha256sum) before deleting it, and trace the process that created it.",
    },
    "listen_public": {
        "title": "Port listening on all interfaces (0.0.0.0)",
        "why": "A service listening on all interfaces may be intentional (e.g. sshd) or a backdoor opened by an unexpected program.",
        "action": "Match the port to its owning process (ss -tulpn): if you do not recognize it, stop it.",
    },
    "suid": {
        "title": "SUID file (privilege escalation)",
        "why": "SUID files grant root privileges; ones in /tmp or a user path indicate privilege escalation.",
        "action": "Check the file owner and path; any SUID outside system paths must be inspected and removed.",
    },
    "aide_diff": {
        "title": "AIDE report lists system file differences",
        "why": "AIDE compares file integrity against a baseline; any unexpected change may be a stealth installation.",
        "action": "Review the changed files one by one; if they come from a legitimate package update, rebuild the baseline.",
    },
    "root_context": {
        "title": "Root privilege context",
        "why": "Commands running as root are more dangerous when unexpected; reading them in context helps you judge.",
        "action": "Compare the command with your usual commands (sudo); any unknown root command warrants an investigation.",
    },
    "external_conn": {
        "title": "Established (ESTAB) connection to an external address",
        "why": "An open connection to a public address; could be your browser or a usual tool, or a hidden C2 connection.",
        "action": "Match the address and port with the owning process (ss -tnp) and confirm it is a connection you expect.",
    },
    "osquery_process": {
        "title": "osquery process card (extracted facts)",
        "why": "These fields (user, parent, directory, command line) were read from osquery JSON and the rules evaluate them instead of guessing from free text.",
        "action": "Compare the command line, parent and directory with what you know; anything you do not recognize needs a deeper check with the commands below.",
    },
}

VERDICT: dict[str, str] = {
    "malicious": "Danger — compromise indicators",
    "suspicious": "Suspicious — needs investigation",
    "review": "Needs review",
    "clean": "No clear indicators",
}

NEXT_STEPS: dict[str, list[str]] = {
    "malicious": [
        "Run the inspection commands above, then stop the suspicious process — do not share lines that contain sensitive data.",
        "Save the text you analyzed as evidence before any cleanup.",
        "Search the Alerts page for the IP or pid to link the event to its sources.",
    ],
    "suspicious": [
        "Verify the process and destination with the commands above before any action.",
        "Compare the timing and the command with your usual activity.",
        "If it stays unclear, submit the suspect file to YARA-X from the \"File Scan\" page.",
    ],
    "review": [
        "Review the items above and confirm they are expected on your machine.",
        "If you do not recognize a port or file, inspect it with the suggested commands.",
    ],
    "clean": [
        "No urgent action. If you suspect a file, scan it with YARA-X from the \"File Scan\" page.",
        "Re-run the analysis after any change in activity.",
    ],
}
