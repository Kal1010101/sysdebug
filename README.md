# sysdebug

A single Bash script that audits a Linux machine and tells you what looks wrong: unexpected listeners, open firewalls, planted cron jobs and SSH keys, SUID binaries in odd places, tampered system binaries, programs eating memory, and pending security fixes for CVEs that are being exploited right now.

It only reads; it doesn't change anything on the system. The vulnerability check (`--cve`) is the only part that downloads anything, and it's off unless you ask for it.

## Quick start

```bash
git clone https://github.com/Kal1010101/sysdebug.git
cd sysdebug

sudo ./sysdebug.sh            # full audit
sudo ./sysdebug.sh --quick    # skip the two full-disk scans (SUID/SGID, world-writable)
sudo ./sysdebug.sh --cve      # add the vulnerability check (goes online)
sudo ./sysdebug.sh --no-color # plain text, for logs and pipes
```

Run it as root. Without root it still runs, but it skips the checks that need root and lists them in the summary.

## What it checks

| Area | Checks |
|------|--------|
| **System** | Load, memory, disk usage, top CPU processes, memory per program, recent kernel messages |
| **Network** | Listening ports and who owns them, established connections, ARP cache and spoofing, DNS servers, `/etc/hosts` redirects |
| **Firewall** | Whether anything actually drops incoming traffic, in iptables or nftables (firewalld and ufw included) |
| **Persistence** | Cron jobs for every user, systemd timers, SSH authorized keys and their `command=` options, hidden executables in home directories |
| **Privileges** | UID 0 accounts, accounts without a password, sudoers and `sudoers.d` rules, SUID/SGID binaries outside standard paths |
| **Tampering** | System binaries changed since the last package install, processes running from `/tmp`, `/dev/shm` or a deleted file, world-writable files, hidden files in temp directories |
| **Logins** | Recent logins, logins from public IPs, failed login count |
| **Vulnerabilities** (`--cve`) | Pending security updates, cross-checked against CISA's list of actively exploited CVEs; pending kernel reboot |

## Reading the results

Each problem is printed where it's found, as `⚠️ ABNORMALITY DETECTED`, and listed again in the summary at the end.

If some checks couldn't run (no root, a missing tool), the summary starts with a **Scan incomplete** list. A short abnormality list under that warning doesn't mean the machine is clean.

Use the exit status to alert from cron or monitoring:

| Exit | Meaning |
|------|---------|
| `0` | No abnormalities |
| `1` | Abnormalities found |
| `2` | Unknown option |

Control characters are stripped from text taken from the audited machine (file names, cron lines, process names) before it's printed, so planted escape sequences can't hide a warning.

## The vulnerability check (`--cve`)

Off by default, because it's the only part that goes online.

- Pending security fixes come from your distro's own advisory data: `dnf` on Fedora and RHEL (needs root), `debsecan` on Debian and Ubuntu, `arch-audit` on Arch. Critical and important ones are reported. Package versions are not compared with NVD directly: distros backport fixes without changing version numbers, so that would report CVEs that are already fixed.
- Pending CVEs are then checked against CISA's [Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) catalog. Any match gets its own warning. The catalog is downloaded over HTTPS at most once a day and cached in `/var/cache/sysdebug/` (or `~/.cache/sysdebug/` without root). If the download fails, the cached copy is used.
- It warns when a newer kernel is installed than the one running, since kernel fixes only apply after a reboot.

The package manager also refreshes its metadata during this check. With an outbound firewall such as OpenSnitch, allow `curl` to reach `www.cisa.gov`.

## Requirements

- Linux: tested on Fedora; written for Ubuntu, Debian, RHEL and Arch too.
- macOS: partial. It needs bash 4 or newer (`brew install bash`), and the process, memory and failed-login checks are skipped.
- Tools: bash 4+, `awk`, `ss`, `ip`, `lsof`; `nft` or `iptables` for the firewall check; `curl` or `wget` for `--cve`. Most distros ship these.

## Screenshots

<div align="center">
<table>
<tr>
<td align="center" width="33%">
  <a href="images/overview.png"><img src="images/overview.png" width="250"
     alt="Overview: hostname, OS and kernel, load average, memory, the top memory users by program measured as PSS, and disk usage with a nearly full USB drive flagged."></a>
  <br><sub><b>Overview</b><br>memory per program, disk</sub>
</td>
<td align="center" width="33%">
  <a href="images/network.png"><img src="images/network.png" width="250"
     alt="Network section: local IP addresses, interfaces, the ARP cache, and the ARP spoofing check passing."></a>
  <br><sub><b>Network</b><br>interfaces and ARP cache</sub>
</td>
<td align="center" width="33%">
  <a href="images/connections.png"><img src="images/connections.png" width="250"
     alt="Established connections from ss, each public one labelled as a public internet connection."></a>
  <br><sub><b>Connections</b><br>established, public ones labelled</sub>
</td>
</tr>
<tr>
<td align="center" width="33%">
  <a href="images/listening.png"><img src="images/listening.png" width="250"
     alt="Listening ports with the program that owns each one."></a>
  <br><sub><b>Listening ports</b><br>and the program on each</sub>
</td>
<td align="center" width="33%">
  <a href="images/firewall.png"><img src="images/firewall.png" width="250"
     alt="Firewall check reading iptables, nftables and firewalld and reporting that incoming traffic is filtered, then the DNS servers."></a>
  <br><sub><b>Firewall</b><br>iptables, nftables, DNS</sub>
</td>
<td align="center" width="33%">
  <a href="images/process.png"><img src="images/process.png" width="250"
     alt="Top CPU processes, then the check for processes running from /tmp, /dev/shm or a deleted file, which finds none."></a>
  <br><sub><b>Processes</b><br>top CPU, suspicious locations</sub>
</td>
</tr>
<tr>
<td align="center" width="33%">
  <a href="images/history.png"><img src="images/history.png" width="250"
     alt="Authorized SSH keys with their owner and key count, the UID 0 and empty-password checks, the sudoers rules, and recent logins."></a>
  <br><sub><b>Keys and logins</b><br>SSH keys, sudoers, logins</sub>
</td>
<td align="center" width="33%">
  <a href="images/crontab.png"><img src="images/crontab.png" width="250"
     alt="System cron jobs and the commands each systemd timer runs."></a>
  <br><sub><b>Cron and timers</b><br>what each one runs</sub>
</td>
<td align="center" width="33%">
  <a href="images/cve.png"><img src="images/cve.png" width="250"
     alt="The --cve section: three pending Fedora security advisories, none on CISA&#x27;s known exploited list, the newest kernel running; then the abnormality summary."></a>
  <br><sub><b>--cve</b><br>pending fixes vs. exploited CVEs</sub>
</td>
</tr>
</table>
<sub><i>Click any shot to open it full size.</i></sub>
</div>

## Also from me

[Ultimate Hardening](https://github.com/Kal1010101/ultimate-sys-hardening): Linux hardening that fixes what it finds, with backup, dry-run and full revert.

## How this was built

This project is written with AI assistance: much of the code and documentation was drafted with an AI coding assistant. I decide what it does, review every change, run it on real machines, and maintain it.

## Support

If sysdebug helped you, a star on the repository helps other people find it. Bug reports are welcome through the issue templates.

## License

MIT. See [LICENSE](LICENSE).
