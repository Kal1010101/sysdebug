# 🔍 System Debug & Security Audit Script

A comprehensive system debugging tool with network device discovery, anomaly detection, and security auditing capabilities.

![Status](https://img.shields.io/badge/status-production_ready-brightgreen)

## 🔒 Also Check Out
[Ultimate System Hardening Script](https://github.com/Kal1010101/ultimate-sys-hardening) - CIS-aligned security hardening

## ⭐ Support This Project
If this script helped you, please consider starring this repository!
It helps others find it and motivates continued development.

**113 sysadmins have already cloned this script in the last 14 days.** Join them!

## Features

| Category | Checks |
|----------|--------|
| **Network** | Active connections, listening ports, ARP cache, DNS config, firewall status |
| **Security** | SUID binaries, SSH keys, cron jobs, sudoers, world-writable files |
| **System** | CPU/Memory/Disk usage, top processes, load average, kernel messages |
| **Threat Detection** | Suspicious ports, ARP spoofing, hidden files, processes from /tmp |

## Requirements

- **OS:** Linux (Ubuntu, Debian, Fedora, RHEL, Arch). macOS support is partial: it needs bash 4+ from Homebrew, and the process, memory and failed-login checks are skipped there.
- **Privileges:** Run as root for full results. Without root, checks that can't read what they need are skipped and listed in the summary.
- **Dependencies:** bash 4+, `awk`, `ss`, `ip`, `arp`, `lsof` (installed by default on most systems); `nft` or `iptables` for the firewall check

## What It Detects

- 🚨 Suspicious listening ports (backdoors, trojans)
- 🚨 Processes running from /tmp or /dev/shm
- 🚨 ARP spoofing attempts
- 🚨 Unauthorized SUID/SGID binaries
- 🚨 Suspicious cron jobs
- 🚨 World-writable files
- 🚨 Hidden executables in home directories
- 🚨 Passwordless sudo rules
- 🚨 High CPU/memory usage
- 🚨 Failed login attempts (brute force)

## Screenshots

<details>
<summary>📸 Click to view screenshots</summary>

| Section | Screenshot |
|---------|------------|
| System Overview | ![Overview](images/overview.png) |
| Network Analysis | ![Network](images/network.png) |
| Listening Ports | ![Listening](images/listening.png) |
| Firewall Status | ![Firewall](images/firewall.png) |
| Process Monitor | ![Process](images/process.png) |
| Login History | ![History](images/history.png) |
| Cron Jobs | ![Crontab](images/crontab.png) |

</details>

## Quick Start
```bash
# Clone the repository
git clone https://github.com/Kal1010101/sysdebug.git
cd sysdebug

# Run as root (required for full access)
sudo ./sysdebug.sh

# Quick mode (skips the full-disk SUID/SGID and world-writable scans)
sudo ./sysdebug.sh --quick

# Plain text output (no colors)
sudo ./sysdebug.sh --no-color
```

Exit status: `0` no abnormalities, `1` abnormalities found, `2` bad option. Use it to alert from cron or monitoring.
