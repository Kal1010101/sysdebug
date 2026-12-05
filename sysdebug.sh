#!/usr/bin/env bash
#
# =============================================================================
#  SYSTEM DEBUG & SECURITY AUDIT SCRIPT
#  Network Device Discovery | Anomaly Detection | Security Hardening Audit
# =============================================================================
#  Version: 1.0
#  Author: Kal1010101
#  Usage: sudo ./sysdebug.sh [--no-color] [--quick]
# =============================================================================

# Associative arrays and mapfile need bash 4+. macOS ships bash 3.2, which
# would otherwise fail halfway through with a confusing error.
if [[ -z "${BASH_VERSINFO[0]}" ]] || [[ "${BASH_VERSINFO[0]}" -lt 4 ]]; then
    echo "sysdebug: needs bash 4 or newer (this is ${BASH_VERSION:-not bash})." >&2
    echo "On macOS: brew install bash, then run: \"\$(brew --prefix)/bin/bash\" $0" >&2
    exit 2  # same as EXIT_USAGE, which is not defined yet
fi

# Exit codes, so cron or monitoring can act on the result
EXIT_CLEAN=0
EXIT_ABNORMALITIES=1
EXIT_USAGE=2

USAGE="Usage: sudo $0 [--no-color] [--quick] [--cve]
  --no-color  plain text output
  --quick     skip the full-disk SUID/SGID and world-writable scans
  --cve       check pending security updates against CISA's list of actively
              exploited CVEs. Goes online: downloads that list and lets the
              package manager refresh its metadata. Other checks stay offline.
Exit status: $EXIT_CLEAN no abnormalities, $EXIT_ABNORMALITIES abnormalities found, $EXIT_USAGE bad option"

# Options are parsed before the color block so --no-color takes effect there.
QUICK_MODE=0
CVE_MODE=0
for arg in "$@"; do
    case "$arg" in
        --no-color) NO_COLOR=1 ;;
        --quick) QUICK_MODE=1 ;;
        --cve) CVE_MODE=1 ;;
        -h|--help) echo "$USAGE"; exit "$EXIT_CLEAN" ;;
        *) echo "sysdebug: unknown option '$arg'" >&2; echo "$USAGE" >&2; exit "$EXIT_USAGE" ;;
    esac
done

# Color definitions
if [[ -t 1 ]] && [[ -z "$NO_COLOR" ]]; then
    RED='\033[0;31m'
    GREEN='\033[0;32m'
    YELLOW='\033[1;33m'
    BLUE='\033[0;34m'
    MAGENTA='\033[0;35m'
    CYAN='\033[0;36m'
    WHITE='\033[1;37m'
    NC='\033[0m'
    BOLD='\033[1m'
else
    RED=''; GREEN=''; YELLOW=''; BLUE=''; MAGENTA=''; CYAN=''; WHITE=''; NC=''; BOLD=''
fi

# Abnormality counters
TOTAL_ABNORMALITIES=0
ABNORMALITIES=()
# Checks that could not run fully; listed in the summary so a short
# abnormality list is not mistaken for a clean bill of health.
INCOMPLETE_REASONS=()

# Configurable thresholds (override via environment if needed)
SSH_KEY_WARNING_THRESHOLD=${SSH_KEY_WARNING_THRESHOLD:-3}

CPU_WARNING_PERCENT=50
MEMORY_CRITICAL_PERCENT=90
MEMORY_WARNING_PERCENT=75

# Succeed when decimal number $1 is greater than $2. awk instead of bc,
# which minimal installs (Fedora, containers) often lack.
is_greater() {
    awk -v left="$1" -v right="$2" 'BEGIN { exit !(left > right) }'
}

# Function to check if command exists
command_exists() {
    command -v "$1" >/dev/null 2>&1
}

# Print the mount points of local disk and tmpfs filesystems, one per line.
# `find / -xdev` alone skips /home, /var or /tmp whenever they are separate
# filesystems or btrfs subvolumes, which is where planted files usually land.
# Snapshot mounts are left out: they hold old copies of the same files.
local_mount_points() {
    if ! command_exists findmnt; then
        echo /
        return
    fi
    # -r escapes odd characters as \xNN; printf %b turns them back
    findmnt -rn -o TARGET -t ext2,ext3,ext4,xfs,btrfs,f2fs,zfs,jfs,tmpfs \
        | grep -v '/\.snapshots\|timeshift' \
        | while read -r mount_point; do printf '%b\n' "$mount_point"; done
}

# Get OS type
OS_TYPE="$(uname -s)"

# Known legitimate ports for privacy tools (WHITELIST)
declare -A LEGIT_PORTS=(
    ["6668"]="i2pd-irc"
    ["6667"]="i2pd-irc-alt"
    ["6669"]="i2pd-irc-alt"
    ["4444"]="i2pd-http"
    ["4445"]="i2pd-https"
    ["4447"]="i2pd-socks"
    ["7070"]="i2pd-console"
    ["7656"]="i2pd-sam"
    ["7654"]="i2p-i2cp"
    ["7657"]="i2p-console"
    ["9050"]="tor-socks"
    ["9051"]="tor-control"
    ["9150"]="tor-browser"
    ["8118"]="privoxy"
    ["2222"]="ssh-alt"
)

# Process names allowed to hold each whitelisted port (regex). A port number
# alone proves nothing: 4444 is also Metasploit's default listener.
declare -A LEGIT_PORT_PROCESSES=(
    ["6668"]="i2pd|java"
    ["6667"]="i2pd|java"
    ["6669"]="i2pd|java"
    ["4444"]="i2pd|java"
    ["4445"]="i2pd|java"
    ["4447"]="i2pd|java"
    ["7070"]="i2pd"
    ["7656"]="i2pd|java"
    ["7654"]="i2pd|java"
    ["7657"]="java|i2prouter"
    ["9050"]="tor"
    ["9051"]="tor"
    ["9150"]="tor|firefox.*"
    ["8118"]="privoxy"
    ["2222"]="sshd"
)

print_header() {
    echo -e "\n${BOLD}${CYAN}╔════════════════════════════════════════════════════════════╗${NC}"
    echo -e "${BOLD}${CYAN}║  🔍 SYSTEM DEBUG - $(date)  ║${NC}"
    echo -e "${BOLD}${CYAN}╚════════════════════════════════════════════════════════════╝${NC}\n"
}

print_section() {
    echo -e "\n${BOLD}${YELLOW}$1${NC}"
    echo -e "${BLUE}──────────────────────────────────────────────────────────────${NC}"
}

# Make text from the audited system (file names, cron lines, process names,
# log lines) safe to pass to `echo -e`. Control characters become '?' so a
# planted ESC sequence cannot move the cursor or erase warnings, and
# backslashes are doubled so echo -e prints them instead of interpreting them.
sanitize() {
    # Tabs are harmless and common (sudoers, crontabs): keep them as spaces
    local text="${1//$'\t'/ }"
    text="${text//[[:cntrl:]]/?}"
    printf '%s' "${text//\\/\\\\}"
}

add_abnormality() {
    local message
    message=$(sanitize "$1")
    TOTAL_ABNORMALITIES=$((TOTAL_ABNORMALITIES + 1))
    ABNORMALITIES+=("$message")
    echo -e "${RED}⚠️  ABNORMALITY DETECTED: $message${NC}"
}

network_connections() {
    print_section "🔌 ACTIVE NETWORK CONNECTIONS"

    # Truly suspicious ports (actual malware/backdoor ports)
    truly_suspicious=("31337" "12345" "54321" "27374" "6666" "6665" "1234" "9999")

    # Active Internet connections
    if command_exists ss; then
        echo -e "${GREEN}Established Connections:${NC}"
        while read -r line; do
            echo -e "  $(sanitize "$line")"
            # Check for connections to public internet
            if [[ $line =~ [0-9]+\.[0-9]+\.[0-9]+\.[0-9]+: ]]; then
                ip=$(echo "$line" | grep -oE '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' | tail -1)
                if [[ ! $ip =~ ^(10\.|172\.(1[6-9]|2[0-9]|3[0-1])\.|192\.168\.|127\.) ]]; then
                    echo -e "    ${YELLOW}(Public internet connection)${NC}"
                fi
            fi
        done < <(ss -tunap 2>/dev/null | grep ESTAB | head -20)

        echo -e "\n${GREEN}Listening Ports:${NC}"
        while read -r line; do
            # Column 4 is the local address; the port follows its last colon,
            # which also holds for IPv6 like [2001:db8::1]:443
            local_address=$(echo "$line" | awk '{print $4}')
            port="${local_address##*:}"
            [[ "$port" =~ ^[0-9]+$ ]] || port=""
            # ss -p shows the owner as users:(("name",pid=..)); empty when not root
            listener=$(echo "$line" | sed -n 's/.*users:(("\([^"]*\)".*/\1/p')
            echo -e "  $(sanitize "$line")"

            # Known port: legitimate only if the expected program holds it
            if [[ -n "$port" ]] && [[ -n "${LEGIT_PORTS[$port]}" ]]; then
                if [[ -z "$listener" ]]; then
                    echo -e "    ${YELLOW}(Usually ${LEGIT_PORTS[$port]} - owning process not visible, run as root to verify)${NC}"
                elif [[ "$listener" =~ ^(${LEGIT_PORT_PROCESSES[$port]})$ ]]; then
                    echo -e "    ${GREEN}✓ Legitimate ${LEGIT_PORTS[$port]} port${NC}"
                else
                    add_abnormality "Port $port is normally ${LEGIT_PORTS[$port]} but is held by '$listener'"
                fi
            # Check truly suspicious ports list
            elif [[ -n "$port" ]] && [[ " ${truly_suspicious[*]} " == *" $port "* ]]; then
                add_abnormality "Suspicious port $port listening (possible backdoor/trojan)"
            # Check for high ports (above 49152 - dynamic/private ports)
            elif [[ -n "$port" ]] && [[ "$port" -gt 49152 ]]; then
                if command_exists lsof; then
                    proc_name=$(lsof -i :"$port" -sTCP:LISTEN -Fc 2>/dev/null | head -1 | cut -c2-)
                    if [[ -n "$proc_name" ]]; then
                        echo -e "    ${YELLOW}(High port - used by: $(sanitize "$proc_name"))${NC}"
                    else
                        echo -e "    ${YELLOW}(High port number - verify service)${NC}"
                    fi
                else
                    echo -e "    ${YELLOW}(High port number - verify service)${NC}"
                fi
            fi
        done < <(ss -tlnp 2>/dev/null | grep LISTEN)
    elif command_exists netstat; then
        echo -e "${GREEN}Established Connections:${NC}"
        while read -r line; do
            echo -e "  $(sanitize "$line")"
        done < <(netstat -tunap 2>/dev/null | grep ESTABLISHED | head -20)

        echo -e "\n${GREEN}Listening Ports:${NC}"
        while read -r line; do
            echo -e "  $(sanitize "$line")"
        done < <(netstat -tlnp 2>/dev/null | grep LISTEN | head -20)
    fi
}

network_devices() {
    print_section "🌐 NETWORK DEVICES & CONNECTIONS"

    # Local IP Addresses
    echo -e "${GREEN}Local IP Addresses:${NC}"
    if [[ "$OS_TYPE" == "Darwin" ]]; then
        if command_exists ifconfig; then
            ifconfig | grep -E 'inet.[0-9]' | grep -v '127.0.0.1' | awk '{print $2}' | while read -r ip; do
                echo "  • $ip"
            done
        fi
    else
        if command_exists ip; then
            ip -4 addr show | grep -oP '(?<=inet\s)\d+(\.\d+){3}' | grep -v '127.0.0.1' | while read -r ip; do
                if [[ $ip =~ ^(10\.|172\.(1[6-9]|2[0-9]|3[0-1])\.|192\.168\.) ]]; then
                    echo -e "  • $ip ${GREEN}(Private IP)${NC}"
                else
                    echo -e "  • $ip ${YELLOW}(Public IP - exposed to internet)${NC}"
                fi
            done
        elif command_exists ifconfig; then
            ifconfig | grep -E 'inet.[0-9]' | grep -v '127.0.0.1' | awk '{print $2}' | while read -r ip; do
                echo "  • $ip"
            done
        fi
    fi

    # Network Interfaces
    echo -e "\n${GREEN}Network Interfaces:${NC}"
    if command_exists ip; then
        while read -r iface_line; do
            iface_name=$(echo "$iface_line" | awk -F': ' '{print $2}' | awk '{print $1}')
            echo -e "  • $(sanitize "$iface_name")"
            if ip link show "$iface_name" 2>/dev/null | grep -q "PROMISC"; then
                add_abnormality "Interface $iface_name is in PROMISCUOUS mode (possible packet sniffing)"
            fi
        done < <(ip link show | grep -E '^[0-9]')
    elif command_exists ifconfig; then
        ifconfig -a 2>/dev/null | grep -E '^[a-z0-9]' | awk '{print "  • " $1}'
    fi

    # ARP Cache (Connected Devices)
    echo -e "\n${GREEN}Connected Devices (ARP Cache):${NC}"
    if command_exists arp; then
        while read -r line; do
            # arp -a prints reverse-DNS names, which whoever runs the DNS server controls
            if [[ $line =~ "incomplete" ]]; then
                echo -e "  ${YELLOW}$(sanitize "$line") (Incomplete - possible scan)${NC}"
            else
                echo -e "  $(sanitize "$line")"
            fi
        done < <(arp -a 2>/dev/null | head -15)
    elif [ -f /proc/net/arp ]; then
        while read -r line; do
            ip=$(echo "$line" | awk '{print $1}')
            hw=$(echo "$line" | awk '{print $4}')
            # Incomplete entries are routine (a device went offline), so note only
            if [[ "$hw" == "00:00:00:00:00:00" ]]; then
                echo -e "  ${YELLOW}$ip - incomplete${NC}"
            else
                echo "  $ip - $hw"
            fi
        done < <(tail -n +2 /proc/net/arp | head -10)
    fi

    # The kernel keeps one MAC per IP, so a spoofer shows up the other way
    # round: one MAC answering for several IPs on the same interface
    # (typically the gateway's IP plus its own). Runs whether or not `arp`
    # is installed.
    if [ -r /proc/net/arp ]; then
        echo -e "\n${GREEN}Checking for ARP Spoofing:${NC}"
        local spoof_found=0
        while read -r hw_addr device ip_list; do
            add_abnormality "Possible ARP spoofing: MAC $hw_addr on $device answers for several IPs: $ip_list"
            spoof_found=1
        done < <(awk 'NR > 1 && $4 != "00:00:00:00:00:00" {
                          key = $4 " " $6; ips[key] = ips[key] " " $1; count[key]++
                      }
                      END { for (key in count) if (count[key] > 1) print key, ips[key] }' /proc/net/arp)
        [[ $spoof_found -eq 0 ]] && echo -e "  ${GREEN}✓ No MAC address claims more than one IP${NC}"
    fi
}

# Print "<input hook chains> <of those that drop or reject>" for nftables.
# iptables-nft rules, firewalld and ufw on nft backends all show up here.
nft_input_chain_counts() {
    nft list ruleset 2>/dev/null | awk '
        /^[[:space:]]*chain /                     { in_chain = 1; is_input = 0; filters = 0; next }
        in_chain && /hook input/                  { is_input = 1 }
        in_chain && /policy drop|(^|[[:space:]])(drop|reject)([[:space:];]|$)/ { filters = 1 }
        in_chain && /^[[:space:]]*}/              { if (is_input) { hooks++; if (filters) filtered++ }; in_chain = 0 }
        END                                       { print hooks + 0, filtered + 0 }'
}

firewall_status() {
    print_section "🛡️ FIREWALL STATUS"

    # Reading rules needs root. Calling sudo here used to stop the scan at a
    # password prompt, or fail and report "no firewall" when run without a tty.
    if [[ $EUID -ne 0 ]]; then
        echo -e "  ${YELLOW}Skipped: firewall rules need root to read${NC}"
        INCOMPLETE_REASONS+=("Firewall check skipped (not root)")
        return
    fi

    # Incoming traffic counts as filtered when some INPUT path drops or rejects:
    # an iptables INPUT policy/rule, or an nftables input-hook chain.
    local input_filtered=0 any_rules=0

    if command_exists iptables; then
        local input_policy append_rules input_blocking
        input_policy=$(iptables -S INPUT 2>/dev/null | awk '$1 == "-P" {print $3}')
        append_rules=$(iptables -S 2>/dev/null | grep -c '^-A')
        input_blocking=$(iptables -S INPUT 2>/dev/null | grep -cE -- '-j (DROP|REJECT)')
        echo -e "  iptables: INPUT policy ${input_policy:-unknown}, $append_rules rules ($input_blocking DROP/REJECT in INPUT)"
        [[ $append_rules -gt 0 ]] && any_rules=1
        if [[ "$input_policy" == "DROP" ]] || [[ $input_blocking -gt 0 ]]; then
            input_filtered=1
        fi
    fi

    if command_exists nft; then
        local nft_hooks nft_filtered
        read -r nft_hooks nft_filtered < <(nft_input_chain_counts)
        echo -e "  nftables: $nft_hooks input chain(s), $nft_filtered drop or reject"
        [[ $nft_hooks -gt 0 ]] && any_rules=1
        [[ $nft_filtered -gt 0 ]] && input_filtered=1
    fi

    if command_exists ufw; then
        echo -e "  ufw: $(ufw status 2>/dev/null | head -1)"
    fi
    if command_exists firewall-cmd; then
        echo -e "  firewalld: $(firewall-cmd --state 2>/dev/null || echo 'not running')"
    fi

    if [[ $input_filtered -eq 1 ]]; then
        echo -e "${GREEN}✅ Incoming traffic is filtered${NC}"
    elif [[ $any_rules -eq 1 ]]; then
        echo -e "${RED}❌ Firewall rules exist but nothing drops incoming traffic${NC}"
        add_abnormality "Firewall allows ALL incoming connections (no INPUT drop/reject)"
    elif command_exists iptables || command_exists nft; then
        echo -e "${RED}❌ No firewall rules filter incoming traffic${NC}"
        add_abnormality "No firewall rules detected"
    else
        echo -e "  ${YELLOW}Neither iptables nor nft found - cannot check${NC}"
        INCOMPLETE_REASONS+=("Firewall check skipped (no iptables or nft)")
    fi
}

dns_config() {
    print_section "📖 DNS CONFIGURATION"

    if [ -f /etc/resolv.conf ]; then
        echo -e "${GREEN}DNS Servers:${NC}"
        grep "nameserver" /etc/resolv.conf | while read -r line; do
            echo -e "  $(sanitize "$line")"
            dns_ip=$(echo "$line" | awk '{print $2}')
            if [[ "$dns_ip" =~ ^(8\.8\.8\.8|8\.8\.4\.4|1\.1\.1\.1|9\.9\.9\.9)$ ]]; then
                echo -e "    ${GREEN}(Public DNS)${NC}"
            elif [[ "$dns_ip" =~ ^(208\.67\.222\.222|208\.67\.220\.220)$ ]]; then
                echo -e "    ${GREEN}(OpenDNS)${NC}"
            elif [[ "$dns_ip" =~ ^127\. ]]; then
                echo -e "    ${GREEN}(Local resolver on this machine)${NC}"
            elif [[ ! "$dns_ip" =~ ^(192\.168\.|10\.|172\.) ]]; then
                echo -e "    ${YELLOW}(External DNS - verify)${NC}"
            fi
        done

        if grep -q "127.0.0.1" /etc/resolv.conf && ! ss -lnup 2>/dev/null | grep -q ':53\b'; then
            add_abnormality "DNS points to localhost but no local DNS listener found (possible DNS hijacking)"
        fi
    fi

    if [ -f /etc/hosts ]; then
        suspicious_hosts=$(grep -cE "127\.0\.0\.1.*(facebook|google|youtube|twitter|bank|paypal)" /etc/hosts)
        if [[ $suspicious_hosts -gt 0 ]]; then
            add_abnormality "Hosts file contains redirections for common sites (possible malware)"
        fi
    fi
}

system_overview() {
    print_section "📋 SYSTEM OVERVIEW"

    hostname=$(hostname 2>/dev/null || cat /etc/hostname 2>/dev/null || echo "unknown")
    kernel=$(uname -r 2>/dev/null || echo "unknown")

    if [[ "$hostname" =~ ^(localhost|ubuntu|debian|fedora|centos|arch)$ ]] || [[ "$hostname" =~ ^[a-f0-9]{12}$ ]]; then
        add_abnormality "Default/generic hostname detected: $hostname"
    fi

    if [[ "$OS_TYPE" == "Linux" ]]; then
        if [ -f /etc/os-release ]; then
            os_name=$(grep "^PRETTY_NAME" /etc/os-release | cut -d'"' -f2)
        else
            os_name="Linux"
        fi
    elif [[ "$OS_TYPE" == "Darwin" ]]; then
        os_name="macOS $(sw_vers -productVersion 2>/dev/null)"
    else
        os_name="$OS_TYPE"
    fi

    uptime_info=$(uptime | awk -F'up' '{print $2}' | awk -F',' '{print $1}' | xargs)
    users=$(who | wc -l | xargs)

    printf "${GREEN}Hostname:${NC} %-25s ${GREEN}OS:${NC} %s\n" "$hostname" "$os_name"
    printf "${GREEN}Kernel:${NC} %-25s ${GREEN}Uptime:${NC} %s\n" "$kernel" "$uptime_info"
    printf "${GREEN}Users:${NC} %-25s\n" "$users"
}

memory_usage() {
    print_section "💾 MEMORY USAGE"

    if command_exists free; then
        while read -r line; do
            if [[ $line == *"Mem:"* ]]; then
                used=$(echo "$line" | awk '{print $3}')
                total=$(echo "$line" | awk '{print $2}')
                if [[ "$used" =~ ^[0-9]+$ ]] && [[ "$total" =~ ^[0-9]+$ ]] && [[ "$total" != "0" ]]; then
                    usage_percent=$(awk -v used="$used" -v total="$total" 'BEGIN { printf "%.2f", used / total * 100 }')
                    if is_greater "$usage_percent" "$MEMORY_CRITICAL_PERCENT"; then
                        echo -e "${RED}$line (${usage_percent}% used)${NC}"
                        add_abnormality "Memory usage critical: ${usage_percent}%"
                    elif is_greater "$usage_percent" "$MEMORY_WARNING_PERCENT"; then
                        echo -e "${YELLOW}$line (${usage_percent}% used)${NC}"
                    else
                        echo -e "${GREEN}$line (${usage_percent}% used)${NC}"
                    fi
                else
                    echo -e "$line"
                fi
            else
                echo -e "$line"
            fi
        done < <(free -m | awk 'NR==1{printf "%-10s %-8s %-8s %-8s %-8s %-8s\n", $1, $2, $3, $4, $5, $6}
                       NR==2{printf "%-10s %-8s %-8s %-8s %-8s %-8s\n", $1, $2, $3, $4, $5, $6}')
    else
        echo -e "  ${YELLOW}Skipped: needs free (Linux only)${NC}"
        INCOMPLETE_REASONS+=("Memory check skipped (no free command)")
    fi
}

TOP_MEMORY_PROGRAMS=10

# Print "<kB> <program name>" for every process with memory in use.
# PSS (root, Linux) splits shared pages between the processes using them, so
# a browser's 40 processes add up to what it really uses. Without root, or on
# macOS, fall back to RSS, which counts shared libraries in every process.
process_memory_kb() {
    if [[ $EUID -eq 0 ]] && [[ -r /proc/self/smaps_rollup ]]; then
        local rollup pid key value name
        for rollup in /proc/[0-9]*/smaps_rollup; do
            value=""
            # Builtins only: a fork per process would make this slow
            while read -r key value _; do
                [[ "$key" == "Pss:" ]] && break
                value=""
            done 2>/dev/null < "$rollup"
            [[ "$value" =~ ^[0-9]+$ ]] && [[ $value -gt 0 ]] || continue
            pid="${rollup#/proc/}"; pid="${pid%%/*}"
            read -r name 2>/dev/null < "/proc/$pid/comm" || continue
            echo "$value $name"
        done
    else
        ps axo rss=,comm= 2>/dev/null
    fi
}

top_memory_programs() {
    print_section "🧠 TOP MEMORY USERS (by program)"

    local measure="RSS - shared memory counted in every process, so totals run high"
    if [[ $EUID -eq 0 ]] && [[ -r /proc/self/smaps_rollup ]]; then
        measure="PSS - shared memory split between the processes using it"
    fi
    echo -e "${GREEN}Measured as $measure${NC}"

    local size plural
    while IFS=$'\t' read -r total_kb process_count name; do
        size=$(awk -v kb="$total_kb" 'BEGIN { if (kb >= 1048576) printf "%9.1f GB", kb / 1048576; else printf "%9.0f MB", kb / 1024 }')
        plural="es"; [[ $process_count -eq 1 ]] && plural=""
        echo -e "  $size  $(sanitize "$name") ($process_count process$plural)"
    done < <(process_memory_kb | awk '
        $1 > 0 {
            kb = $1; $1 = ""; name = substr($0, 2)
            if (name ~ /^\//) sub(/^.*\//, "", name)   # macOS ps gives full paths
            total[name] += kb; count[name]++
        }
        END { for (name in total) printf "%d\t%d\t%s\n", total[name], count[name], name }' \
        | sort -rn | head -"$TOP_MEMORY_PROGRAMS")
}

disk_usage() {
    print_section "💿 DISK USAGE"

    if command_exists df; then
        # btrfs subvolumes (/ and /home) share one device: report it once
        local -A reported_devices=()
        while read -r line; do
            device="${line%% *}"
            if [[ $line == *"Filesystem"* ]]; then
                echo -e "${CYAN}$(sanitize "$line")${NC}"
            elif [[ $line == *"100%"* ]] || [[ $line == *"9"?"%"* ]]; then
                echo -e "${RED}$(sanitize "$line")${NC}"
                if [[ -z "${reported_devices[$device]}" ]]; then
                    add_abnormality "Disk partition nearly full: $line"
                    reported_devices[$device]=1
                fi
            elif [[ $line == *"8"?"%"* ]] || [[ $line == *"7"?"%"* ]]; then
                echo -e "${YELLOW}$(sanitize "$line")${NC}"
            else
                echo -e "${GREEN}$(sanitize "$line")${NC}"
            fi
        # Snap and similar squashfs images are read-only and always 100% full.
        # -x is GNU df; BSD/macOS df falls back to listing everything.
        done < <({ df -h -x squashfs 2>/dev/null || df -h 2>/dev/null; } | grep -E "^(/dev/|Filesystem|/)" | awk '{printf "%-20s %-8s %-8s %-8s %-6s %s\n", $1, $2, $3, $4, $5, $6}')
    fi
}

top_processes() {
    print_section "🔥 TOP CPU PROCESSES"

    if command_exists ps; then
        if [[ "$OS_TYPE" == "Darwin" ]] || [[ "$OS_TYPE" == "FreeBSD" ]]; then
            while read -r line; do
                pid=$(echo "$line" | awk '{print $2}')
                cpu=$(echo "$line" | awk '{print $3}')
                cmd=$(echo "$line" | awk '{print $11}')
                echo -e "$(sanitize "$line")"

                if [[ $cpu =~ ^[0-9]+(\.[0-9]+)?$ ]] && is_greater "$cpu" "$CPU_WARNING_PERCENT"; then
                    # Exclude ps and this script by PID/name only; skipping every
                    # "bash" also hid busy shell scripts such as miners
                    if [[ "${cmd##*/}" != "ps" ]] && [[ "$pid" != "$$" ]]; then
                        add_abnormality "Process $pid ($cmd) using >${CPU_WARNING_PERCENT}% CPU"
                    fi
                fi
            done < <(ps auxr | head -11 | tail -10)
        else
            while read -r line; do
                pid=$(echo "$line" | awk '{print $2}')
                cpu=$(echo "$line" | awk '{print $3}')
                cmd=$(echo "$line" | awk '{print $11}')
                echo -e "$(sanitize "$line")"

                if [[ $cpu =~ ^[0-9]+(\.[0-9]+)?$ ]] && is_greater "$cpu" "$CPU_WARNING_PERCENT"; then
                    # Exclude ps and this script by PID/name only; skipping every
                    # "bash" also hid busy shell scripts such as miners
                    if [[ "${cmd##*/}" != "ps" ]] && [[ "$pid" != "$$" ]]; then
                        add_abnormality "Process $pid ($cmd) using >${CPU_WARNING_PERCENT}% CPU"
                    fi
                fi
            done < <(ps aux --sort=-%cpu 2>/dev/null | head -11 | tail -10)
        fi
    fi
}

load_average() {
    print_section "📈 LOAD AVERAGE"

    if command_exists uptime; then
        # Linux says "load average:", macOS "load averages:"
        load=$(uptime | awk -F'load averages?:' '{print $2}' | xargs)

        if [[ "$OS_TYPE" == "Darwin" ]]; then
            cores=$(sysctl -n hw.ncpu 2>/dev/null)
        elif [[ "$OS_TYPE" == "Linux" ]]; then
            cores=$(nproc 2>/dev/null || grep -c ^processor /proc/cpuinfo 2>/dev/null)
        else
            cores="N/A"
        fi

        printf "${GREEN}Load Average (1,5,15 min):${NC} %s\n" "$load"
        printf "${GREEN}CPU Cores:${NC} %s\n" "$cores"

        if [[ "$cores" =~ ^[0-9]+$ ]]; then
            # First value; Linux separates with ", ", macOS with spaces
            load1=$(awk -F'[, ]+' '{print $1}' <<< "$load")
            if is_greater "$load1" "$(awk -v cores="$cores" 'BEGIN { print cores * 1.5 }')"; then
                echo -e "${RED}⚠️  CRITICAL: High system load detected!${NC}"
                add_abnormality "System load critically high: $load1 (cores: $cores)"
            elif is_greater "$load1" "$cores"; then
                echo -e "${YELLOW}⚠️  Warning: Moderate system load detected${NC}"
            fi
        fi
    fi
}

kernel_messages() {
    print_section "📌 KERNEL MESSAGES (last 10)"

    if command_exists dmesg; then
        local kernel_log error_lines=0
        kernel_log=$(dmesg -T 2>/dev/null | tail -10)
        # kernel.dmesg_restrict hides the log from non-root users
        if [[ -z "$kernel_log" ]]; then
            echo -e "  ${YELLOW}Skipped: kernel log not readable${NC}"
            INCOMPLETE_REASONS+=("Kernel message check skipped (dmesg not readable)")
            return
        fi
        while read -r line; do
            if [[ $line == *"error"* ]] || [[ $line == *"fail"* ]] || [[ $line == *"Error"* ]]; then
                echo -e "${RED}$(sanitize "$line")${NC}"
                error_lines=$((error_lines + 1))
            else
                echo -e "${WHITE}$(sanitize "$line")${NC}"
            fi
        done <<< "$kernel_log"
        # One summary entry: each line on its own flooded the abnormality list
        if [[ $error_lines -gt 0 ]]; then
            add_abnormality "$error_lines error/failure line(s) in the last 10 kernel messages (shown in red above)"
        fi
    fi
}

wifi_networks() {
    if command_exists iwconfig; then
        print_section "📡 WIFI INFORMATION"

        iwconfig 2>/dev/null | grep -E "ESSID|Mode|Frequency|Quality" | while read -r line; do
            echo -e "  $(sanitize "$line")"
        done
    fi
}

check_suid_binaries() {
    print_section "🔑 SUID/SGID BINARY AUDIT"

    if [[ $QUICK_MODE -eq 1 ]]; then
        echo -e "  ${YELLOW}Skipped (--quick)${NC}"
        INCOMPLETE_REASONS+=("SUID/SGID scan skipped (--quick)")
        return
    fi

    echo -e "${GREEN}Scanning for SUID/SGID binaries...${NC}"
    local scan_roots
    mapfile -t scan_roots < <(local_mount_points)
    # Exclude: /timeshift/ (backup snapshots of live system), /opt (browser sandboxes like chrome-sandbox are legitimate)
    while read -r file; do
        dir=$(dirname "$file")
        # Anchor at a path boundary so /optx or /usr/binfoo do not pass
        if [[ ! "$dir" =~ ^(/usr/bin|/usr/sbin|/bin|/sbin|/usr/lib|/usr/lib64|/usr/libexec|/usr/local/bin|/usr/local/sbin|/opt)(/|$) ]]; then
            echo -e "  ${RED}⚠️  Suspicious SUID/SGID: $(sanitize "$file")${NC}"
            add_abnormality "Suspicious SUID/SGID binary outside standard path: $file"
        else
            echo -e "  ${GREEN}✓ $(sanitize "$file")${NC}"
        fi
    done < <(find "${scan_roots[@]}" -xdev \( -perm -4000 -o -perm -2000 \) -type f 2>/dev/null | grep -v "^/timeshift/\|^/var/lib/containerd/\|^/var/lib/docker/\|^/var/lib/snapd/\|^/usr/share/code/\|/\.local/share/containers/storage/")
}

# Commands that download and run code, open reverse shells or run from temp
# dirs. Shared by the cron and systemd timer checks. The /tmp patterns need a
# space before the path; cron lines always have one after the schedule, and
# the timer check adds one.
SUSPICIOUS_COMMAND_REGEX='((curl|wget)[^|;]*\|[[:space:]]*(sudo[[:space:]]+)?(ba|da|z|k)?sh([[:space:]]|$)|wget[[:space:]]+http|wget[^|;]*-O[[:space:]]*-([[:space:]]|$)|curl[[:space:]]+-[a-zA-Z]*[oO][[:space:]]|base64[[:space:]]+(-d|--decode)|[[:space:]]/(tmp|var/tmp|dev/shm)/[^[:space:]]|bash[[:space:]]+-i|/dev/(tcp|udp)/|nc[[:space:]]+-e|ncat[[:space:]]+-e|python[0-9.]*[[:space:]]+-c[[:space:]]|perl[[:space:]]+-e[[:space:]].*socket)'

check_crontabs() {
    print_section "⏰ CRONTAB INSPECTION (ALL USERS)"

    # System-wide cron files
    echo -e "${GREEN}System cron jobs:${NC}"
    for cronfile in /etc/crontab /etc/cron.d/* /etc/cron.daily/* /etc/cron.hourly/* /etc/cron.weekly/* /etc/cron.monthly/*; do
        if [ -f "$cronfile" ]; then
            entries=$(grep -v "^#\|^$" "$cronfile" 2>/dev/null)
            if [[ -n "$entries" ]]; then
                echo -e "  ${CYAN}[$(sanitize "$cronfile")]${NC}"
                while read -r entry; do
                    echo -e "    $(sanitize "$entry")"
                    # Flag lines that actually execute suspicious commands (not just check if tools exist with -x/-f)
                    if [[ "$entry" =~ $SUSPICIOUS_COMMAND_REGEX ]]; then
                        add_abnormality "Suspicious cron entry in $cronfile: $entry"
                        echo -e "    ${RED}⚠️  Suspicious command detected!${NC}"
                    fi
                done <<< "$entries"
            fi
        fi
    done

    # Per-user crontabs
    echo -e "\n${GREEN}User crontabs:${NC}"
    while read -r user; do
        cron_out=$(crontab -u "$user" -l 2>/dev/null | grep -v "^#\|^$")
        if [[ -n "$cron_out" ]]; then
            echo -e "  ${CYAN}[$(sanitize "$user")]${NC}"
            while read -r entry; do
                echo -e "    $(sanitize "$entry")"
                if [[ "$entry" =~ $SUSPICIOUS_COMMAND_REGEX ]]; then
                    add_abnormality "Suspicious cron entry for user $user: $entry"
                    echo -e "    ${RED}⚠️  Suspicious command detected!${NC}"
                fi
            done <<< "$cron_out"
        fi
    done < <(cut -f1 -d: /etc/passwd)

    # systemd timers are the other common way to schedule a command
    if command_exists systemctl; then
        echo -e "\n${GREEN}Systemd timers:${NC}"
        while read -r timer; do
            service=$(systemctl show -p Unit --value "$timer" 2>/dev/null)
            # ExecStart reads "{ path=... ; argv[]=cmd args ; ... }"; keep argv
            command_line=$(systemctl show -p ExecStart --value "$service" 2>/dev/null \
                | sed -n 's/.*argv\[\]=\([^;]*\);.*/\1/p' | head -1)
            echo -e "  ${CYAN}[$(sanitize "$timer") → $(sanitize "$service")]${NC} $(sanitize "$command_line")"
            if [[ " $command_line" =~ $SUSPICIOUS_COMMAND_REGEX ]]; then
                add_abnormality "Suspicious systemd timer $timer runs: $command_line"
                echo -e "    ${RED}⚠️  Suspicious command detected!${NC}"
            fi
        done < <(systemctl list-units --type=timer --all --no-legend --plain 2>/dev/null | awk '{print $1}')
    fi
}

# Succeed when $1 is a regular file (not a symlink) owned by root, under a
# system directory, and not writable by group or others: a place only root
# or the package manager can put a binary.
is_root_owned_system_file() {
    [[ "$1" =~ ^/(usr|bin|sbin|lib|lib64|opt)/ ]] || return 1
    [[ -n "$(find "$1" -maxdepth 0 -type f -user root ! -perm -020 ! -perm -002 2>/dev/null)" ]]
}

check_tmp_processes() {
    print_section "👻 PROCESSES RUNNING FROM SUSPICIOUS LOCATIONS"

    # Reads /proc/<pid>/exe, which only Linux has
    if [[ ! -d /proc/1 ]]; then
        echo -e "  ${YELLOW}Skipped: needs /proc (Linux only)${NC}"
        INCOMPLETE_REASONS+=("Process location check skipped (no /proc)")
        return
    fi

    echo -e "${GREEN}Checking process binary locations...${NC}"
    found=0
    while read -r procpath; do
        if [ -L "$procpath" ]; then
            target=$(readlink -f "$procpath" 2>/dev/null)
            pid=$(echo "$procpath" | grep -oE '[0-9]+')
            cmdline=$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null | head -c 80)

            # "(deleted)" with a root-owned system file back at the same path is
            # a binary replaced by a package update: routine, the process just
            # needs a restart. Anywhere else a user could delete their own
            # running binary and drop a decoy at the path, so it stays
            # suspicious, as do memfd and temp-dir binaries.
            original_path="${target% (deleted)}"
            if [[ "$target" == *" (deleted)" ]] && is_root_owned_system_file "$original_path"; then
                echo -e "  ${YELLOW}PID $pid runs an old copy of $(sanitize "$original_path") (updated on disk; restart it)${NC}"
            elif [[ "$target" =~ ^(/tmp|/dev/shm|/var/tmp) ]] || [[ "$target" == *"(deleted)"* ]]; then
                echo -e "  ${RED}⚠️  PID $pid binary: $(sanitize "$target")${NC}"
                echo -e "     CMD: $(sanitize "$cmdline")"
                add_abnormality "Process PID $pid running from suspicious location: $target"
                found=1
            fi
        fi
    done < <(ls /proc/*/exe 2>/dev/null)

    # Also check /dev/shm and memfd (fileless malware)
    echo -e "\n${GREEN}Checking /dev/shm for executables:${NC}"
    while read -r f; do
        echo -e "  ${RED}⚠️  Executable in /dev/shm: $(sanitize "$f")${NC}"
        add_abnormality "Executable found in /dev/shm: $f"
        found=1
    done < <(find /dev/shm /run/shm -type f \( -perm -100 -o -perm -010 -o -perm -001 \) 2>/dev/null)

    if [[ $found -eq 0 ]]; then
        echo -e "  ${GREEN}✓ No suspicious processes found${NC}"
    fi
}

# A public key in authorized_keys: key type, then a base64 blob ("AAAA...").
# Covers ssh-rsa/ed25519, ecdsa-sha2-* and the sk-* security-key types.
SSH_KEY_REGEX='(^|[[:space:],"])(ssh-|ecdsa-sha2-|sk-)[a-zA-Z0-9@.-]+[[:space:]]+AAAA'

# Print every authorized_keys file sshd may read, one per line: the
# AuthorizedKeysFile paths for each account in /etc/passwd (service accounts
# often live outside /home), plus the old fixed locations.
authorized_key_files() {
    local key_paths=(.ssh/authorized_keys .ssh/authorized_keys2)
    local configured
    # sshd -T prints the effective config; it needs root, else keep the defaults
    configured=$(sshd -T 2>/dev/null | awk '$1 == "authorizedkeysfile" {$1 = ""; print}')
    [[ -n "$configured" ]] && read -ra key_paths <<< "$configured"

    {
        while IFS=: read -r user _ uid _ _ home _; do
            [[ -n "$home" ]] || continue
            for path in "${key_paths[@]}"; do
                [[ "$path" == "none" ]] && continue
                path="${path//%h/$home}"; path="${path//%u/$user}"
                path="${path//%U/$uid}"; path="${path//%%/%}"
                [[ "$path" == /* ]] || path="$home/$path"
                [[ -f "$path" ]] && echo "$path"
            done
        done < /etc/passwd
        find /home /root /etc/ssh -name "authorized_keys*" -type f 2>/dev/null
    } | sort -u
}

check_ssh_keys() {
    print_section "🔐 SSH AUTHORIZED KEYS AUDIT"

    echo -e "${GREEN}Scanning authorized_keys files...${NC}"
    found=0
    while read -r keyfile; do
        if [[ "$OS_TYPE" == "Darwin" ]]; then
            owner=$(stat -f '%Su' "$keyfile" 2>/dev/null)
        else
            owner=$(stat -c '%U' "$keyfile" 2>/dev/null)
        fi
        key_count=$(grep -cE "$SSH_KEY_REGEX" "$keyfile" 2>/dev/null)
        key_count=${key_count:-0}
        echo -e "  ${CYAN}$(sanitize "$keyfile")${NC} (owner: $(sanitize "$owner"), keys: $key_count)"

        if [[ "$key_count" -gt "$SSH_KEY_WARNING_THRESHOLD" ]]; then
            add_abnormality "Large number of SSH keys ($key_count) in $keyfile"
            echo -e "    ${YELLOW}⚠️  Unusually high number of keys${NC}"
        fi

        # Flag command= overrides and tunnelling options. Options are a comma
        # list before the key type and may come in any order (from="..." first).
        while read -r keyline; do
            key_options=$(sed -E "s/$SSH_KEY_REGEX.*//" <<< "$keyline")
            if [[ "$key_options" =~ (^|,)(command|permitopen|permitlisten|tunnel)= ]]; then
                echo -e "    ${YELLOW}⚠️  Restricted key with command override: $(sanitize "${keyline:0:60}")...${NC}"
                add_abnormality "SSH key with command restriction in $keyfile (possible backdoor)"
            fi
        done < <(grep -v "^#\|^$" "$keyfile" 2>/dev/null)
        found=1
    done < <(authorized_key_files)

    if [[ $found -eq 0 ]]; then
        echo -e "  ${GREEN}✓ No authorized_keys files found${NC}"
    fi
}

# Linux Mint / KDE system tools that ship with NOPASSWD sudo rules.
SAFE_NOPASSWD_TOOLS='mintdrivers|mintupdate|mint-refresh-cache|dpkg_lock_check|kdesu_stub'
# Directories those tools live in: /usr/bin, /usr/sbin, anywhere under
# /usr/lib/linuxmint, and KDE's libexec for any architecture and Frameworks
# version (/usr/lib/<arch>/libexec/kf<N>, e.g. x86_64-linux-gnu/libexec/kf5).
# Other /usr paths such as /usr/local/bin or /usr/tmp (often a link to the
# world-writable /var/tmp) are not where the distro puts them.
SAFE_NOPASSWD_DIRS='^/usr/(s?bin|lib/linuxmint(/[^/]+)*|lib/[^/]+/libexec/kf[0-9]+)/[^/]+$'
SUDO_TAG_REGEX='^(NO)?(PASSWD|SETENV|EXEC|LOG_INPUT|LOG_OUTPUT|MAIL|FOLLOW|INTERCEPT)$'

# True only when every command a sudoers rule grants is a known system tool
# in one of SAFE_NOPASSWD_DIRS. Matching anywhere in the line let a trailing
# comment or one extra command ("NOPASSWD: ALL # mintupdate") pass as safe.
# Rules with several host specs, Cmnd_Aliases or ALL are never whitelisted.
sudo_rule_is_whitelisted() {
    local rule="${1%%#*}"
    [[ "$rule" == *=* ]] || return 1
    local grants token command_path found_command=1
    # Drop run-as specs like (ALL:ALL) so their colon is not read as a separator
    # shellcheck disable=SC2001  # removes every (...) group; ${//} can't match lazily
    grants=$(sed 's/([^)]*)//g' <<< "${rule#*=}")
    while read -r token; do
        [[ -z "$token" ]] && continue
        [[ "$token" =~ $SUDO_TAG_REGEX ]] && continue
        [[ "$token" == *=* ]] && return 1
        # /usr/bin/../../tmp/mintupdate would match the pattern but run /tmp
        [[ "$token" == *..* ]] && return 1
        # A wildcard grants more than the one tool
        [[ "$token" == *[\*\?\[\\]* ]] && return 1
        command_path="${token%%[[:space:]]*}"
        [[ "$command_path" =~ $SAFE_NOPASSWD_DIRS ]] || return 1
        # Match the file name exactly: /usr/bin/mintupdate-foo and
        # /usr/lib/mintupdate/anything are not the tool, and a trailing / (a
        # whole directory) leaves an empty name
        [[ "${command_path##*/}" =~ ^($SAFE_NOPASSWD_TOOLS)(\.py|\.sh)?$ ]] || return 1
        found_command=0
    done < <(tr ',:' '\n' <<< "$grants")
    return $found_command
}

check_passwd_integrity() {
    print_section "👤 PASSWD & SUDOERS INTEGRITY"

    # Check for extra UID 0 accounts
    echo -e "${GREEN}UID 0 (root-equivalent) accounts:${NC}"
    found_uid0=0
    while read -r line; do
        uname=$(echo "$line" | cut -d: -f1)
        if [[ "$uname" != "root" ]]; then
            echo -e "  ${RED}⚠️  Non-root UID 0 account: $(sanitize "$uname")${NC}"
            add_abnormality "Unexpected UID 0 account found: $uname"
            found_uid0=1
        else
            echo -e "  ${GREEN}✓ $(sanitize "$uname") (expected)${NC}"
        fi
    done < <(awk -F: '($3 == 0) {print}' /etc/passwd)
    [[ $found_uid0 -eq 0 ]] && echo -e "  ${GREEN}✓ Only root has UID 0${NC}"

    # Check for accounts with no password (empty hash)
    echo -e "\n${GREEN}Accounts with no password:${NC}"
    found_nopass=0
    while read -r line; do
        uname=$(echo "$line" | cut -d: -f1)
        hash=$(echo "$line" | cut -d: -f2)
        if [[ "$hash" == "" ]] || [[ "$hash" == "::" ]]; then
            echo -e "  ${RED}⚠️  No password set for: $(sanitize "$uname")${NC}"
            add_abnormality "Account with no password: $uname"
            found_nopass=1
        fi
    done < <(cat /etc/shadow 2>/dev/null)
    # Without root /etc/shadow is unreadable; /etc/passwd only says "x"
    if [[ ! -r /etc/shadow ]]; then
        echo -e "  ${YELLOW}Skipped: /etc/shadow not readable (run as root)${NC}"
        INCOMPLETE_REASONS+=("Empty-password check skipped (/etc/shadow not readable)")
    elif [[ $found_nopass -eq 0 ]]; then
        echo -e "  ${GREEN}✓ All accounts have passwords${NC}"
    fi

    # Sudoers check
    echo -e "\n${GREEN}Sudo privileges:${NC}"
    if [ -f /etc/sudoers ]; then
        while read -r line; do
            echo -e "  $(sanitize "$line")"
            # NOPASSWD: skip if it's a known safe system path (Mint/Ubuntu system tools)
            if [[ "$line" =~ NOPASSWD ]] && [[ ! "$line" =~ ^# ]]; then
                if ! sudo_rule_is_whitelisted "$line"; then
                    echo -e "  ${YELLOW}⚠️  NOPASSWD sudo rule detected${NC}"
                    add_abnormality "Passwordless sudo rule: $line"
                fi
            fi
            # ALL=(ALL) ALL: skip the distros' default admin groups: %sudo and
            # %admin (Ubuntu/Mint), %wheel (Fedora/RHEL/Arch). Anchored with a
            # space so a group like %sudoers does not ride along.
            if [[ "$line" =~ ALL.*ALL.*ALL ]] && [[ ! "$line" =~ ^(root|%sudo|%admin|%wheel)[[:space:]] ]] && [[ ! "$line" =~ ^# ]]; then
                add_abnormality "Unrestricted sudo ALL rule for non-root: $line"
                echo -e "  ${RED}⚠️  Unrestricted sudo ALL rule!${NC}"
            fi
        done < <(grep -v "^#\|^$" /etc/sudoers 2>/dev/null)
    fi
    # Also check sudoers.d
    if [ -d /etc/sudoers.d ]; then
        for f in /etc/sudoers.d/*; do
            [ -f "$f" ] || continue
            echo -e "  ${CYAN}[sudoers.d: $(sanitize "$(basename "$f")")]${NC}"
            while read -r line; do
                echo -e "    $(sanitize "$line")"
                # Whitelist known Linux Mint system NOPASSWD rules and standard Defaults entries
                if [[ "$line" =~ NOPASSWD|ALL.*ALL ]]; then
                    if [[ ! "$line" =~ ^Defaults.*(pwfeedback|use_pty) ]] && ! sudo_rule_is_whitelisted "$line"; then
                        add_abnormality "Suspicious sudoers.d rule in $f: $line"
                        echo -e "    ${RED}⚠️  Suspicious rule!${NC}"
                    fi
                fi
            done < <(grep -v "^#\|^$" "$f" 2>/dev/null)
        done
    fi
}

check_recent_modifications() {
    print_section "📝 RECENTLY MODIFIED SYSTEM BINARIES"

    # Baseline: the newest package-manager record. Binaries changed after the
    # last install/upgrade were not changed by the package manager. Only files
    # written by real transactions are used, so a metadata refresh cannot move
    # the baseline past a tampered binary.
    # ctime (-cnewer/-cmin), not mtime: `touch` can fake mtime, not ctime.
    # Falls back to 24 hours when no package record is found.
    local package_records=(
        /var/log/apt/history.log /var/log/dpkg.log          # Debian, Ubuntu, Mint
        /var/lib/rpm/rpmdb.sqlite /var/lib/rpm/Packages.db  # Fedora, RHEL, SUSE
        /var/lib/rpm/Packages /var/log/zypp/history
        /var/lib/pacman/local                               # Arch
    )
    local newest_record=""
    for record in "${package_records[@]}"; do
        [[ -e "$record" ]] || continue
        if [[ -z "$newest_record" ]] || [[ "$record" -nt "$newest_record" ]]; then
            newest_record="$record"
        fi
    done

    local baseline=()
    local baseline_desc=""
    if [[ -n "$newest_record" ]]; then
        baseline=(-cnewer "$newest_record")
        baseline_desc="since last package operation ($newest_record, $(date -r "$newest_record" '+%F %T' 2>/dev/null))"
    else
        baseline=(-cmin -1440)
        baseline_desc="in last 24 hours"
    fi

    # Build a deduplicated list of search dirs (handles merged-usr systems
    # where /bin -> /usr/bin and /sbin -> /usr/sbin, which would otherwise
    # cause the same binary to be reported twice)
    local search_dirs=()
    for d in /usr/bin /usr/sbin /bin /sbin; do
        [ -d "$d" ] || continue
        real=$(readlink -f "$d" 2>/dev/null || echo "$d")
        skip=0
        for existing in "${search_dirs[@]}"; do
            [[ "$existing" == "$real" ]] && skip=1 && break
        done
        [[ $skip -eq 0 ]] && search_dirs+=("$real")
    done

    echo -e "${GREEN}Checking for modified binaries $baseline_desc...${NC}"
    found=0
    while read -r file; do
        if [[ "$OS_TYPE" == "Darwin" ]]; then
            mod_time=$(stat -f '%Sm' "$file" 2>/dev/null)
        else
            mod_time=$(stat -c '%y' "$file" 2>/dev/null | cut -d'.' -f1)
        fi
        echo -e "  ${RED}⚠️  Modified: $(sanitize "$file") ($mod_time)${NC}"
        add_abnormality "System binary recently modified: $file"
        found=1
    done < <(find "${search_dirs[@]}" "${baseline[@]}" -type f 2>/dev/null)

    if [[ $found -eq 0 ]]; then
        echo -e "  ${GREEN}✓ No recently modified system binaries${NC}"
    fi
}

check_login_history() {
    print_section "🕵️  LOGIN HISTORY & ANOMALIES"

    echo -e "${GREEN}Recent successful logins:${NC}"
    while read -r line; do
        # Flag logins from public IPs
        ip=$(echo "$line" | grep -oE '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' | head -1)
        if [[ -n "$ip" ]] && [[ ! "$ip" =~ ^(10\.|172\.(1[6-9]|2[0-9]|3[0-1])\.|192\.168\.|127\.) ]]; then
            echo -e "  ${YELLOW}⚠️  Login from public IP: $(sanitize "$line")${NC}"
            add_abnormality "Login from public IP detected: $ip"
        else
            echo -e "  $(sanitize "$line")"
        fi
    done < <(last -n 15 2>/dev/null | head -15)

    # Failed logins (brute force indicator)
    echo -e "\n${GREEN}Recent failed logins:${NC}"
    if command_exists lastb; then
        # Skip lastb's "btmp begins ..." footer, which also starts with a letter
        fail_count=$(lastb -n 20 2>/dev/null | grep -v '^btmp begins' | grep -c "^[a-zA-Z]")
        fail_count=${fail_count:-0}
    else
        fail_count=0
    fi
    # lastb needs to read /var/log/btmp, which is root-only
    if [[ $EUID -ne 0 ]]; then
        echo -e "  ${YELLOW}Skipped: failed logins need root to read${NC}"
        INCOMPLETE_REASONS+=("Failed-login check skipped (not root)")
    elif ! command_exists lastb; then
        echo -e "  ${YELLOW}Skipped: lastb not available${NC}"
        INCOMPLETE_REASONS+=("Failed-login check skipped (no lastb)")
    elif [[ "$fail_count" -gt 10 ]]; then
        echo -e "  ${RED}⚠️  High number of failed logins: $fail_count (possible brute force)${NC}"
        add_abnormality "High failed login count: $fail_count attempts"
        lastb -n 10 2>/dev/null | head -10 | while read -r line; do
            echo -e "  $(sanitize "$line")"
        done
    elif [[ "$fail_count" -gt 0 ]]; then
        echo -e "  ${YELLOW}$fail_count failed attempts (last 20 records)${NC}"
        lastb -n 5 2>/dev/null | head -5 | while read -r line; do
            echo -e "  $(sanitize "$line")"
        done
    else
        echo -e "  ${GREEN}✓ No recent failed logins${NC}"
    fi

    # Currently logged in users
    echo -e "\n${GREEN}Currently logged in:${NC}"
    who | while read -r line; do
        echo -e "  $(sanitize "$line")"
    done
}

check_world_writable() {
    print_section "🌍 WORLD-WRITABLE FILES (outside /tmp & /proc)"

    if [[ $QUICK_MODE -eq 1 ]]; then
        echo -e "  ${YELLOW}Skipped (--quick)${NC}"
        INCOMPLETE_REASONS+=("World-writable scan skipped (--quick)")
        return
    fi

    echo -e "${GREEN}Scanning for world-writable files...${NC}"
    local scan_roots
    mapfile -t scan_roots < <(local_mount_points)
    found=0
    while read -r file; do
        echo -e "  ${YELLOW}⚠️  World-writable: $(sanitize "$file")${NC}"
        add_abnormality "World-writable file found: $file"
        found=1
    done < <(find "${scan_roots[@]}" -xdev -type f -perm -0002 2>/dev/null | grep -v "^/tmp\|^/proc\|^/sys\|^/dev\|^/home/.*\.ecryptfs\|^/home/.*\.Private\|^/var/lib/containerd/\|^/var/lib/docker/\|/\.local/share/containers/storage/\|^/var/ossec/")

    if [[ $found -eq 0 ]]; then
        echo -e "  ${GREEN}✓ No suspicious world-writable files found${NC}"
    fi
}

check_hidden_files() {
    print_section "🫥 HIDDEN FILES IN SUSPICIOUS LOCATIONS"

    echo -e "${GREEN}Scanning /tmp, /var/tmp, /dev/shm for hidden files...${NC}"
    found=0
    # Exclude normal X11/display manager socket files which legitimately live as hidden files in /tmp
    while read -r file; do
        echo -e "  ${RED}⚠️  Hidden file: $(sanitize "$file")${NC}"
        add_abnormality "Hidden file in temp directory: $file"
        found=1
    done < <(find /tmp /var/tmp /dev/shm -name ".*" -not -name ".." -not -name "." 2>/dev/null \
        | grep -v "^/tmp/\.X[0-9]*-lock$\|^/tmp/\.X11-unix\|^/tmp/\.XIM-unix\|^/tmp/\.ICE-unix\|^/tmp/\.font-unix\|^/tmp/\.org\.chromium\.Chromium\.[A-Za-z0-9]*$\|^/tmp/\.xfsm-ICE-[A-Z0-9]*$")

    echo -e "\n${GREEN}Scanning home directories for unexpected hidden executables:${NC}"
    # Exclude by exact file name or directory only. A substring match on
    # ".config" would hide ~/.config/autostart and ~/.config/systemd/user,
    # two common persistence spots.
    while read -r file; do
        echo -e "  ${YELLOW}⚠️  Hidden executable: $(sanitize "$file")${NC}"
        add_abnormality "Hidden executable in home directory: $file"
        found=1
    done < <(find /home /root -maxdepth 4 -name ".*" -type f \( -perm -100 -o -perm -010 -o -perm -001 \) \
        -not -name .bashrc -not -name .bash_profile -not -name .profile -not -name .bash_logout \
        -not -path '*/.ssh/*' -not -path '*/.gnupg/*' 2>/dev/null)

    if [[ $found -eq 0 ]]; then
        echo -e "  ${GREEN}✓ No suspicious hidden files found${NC}"
    fi
}

# --- Vulnerability check (--cve) -------------------------------------------
# CVEs are matched through the distro's own advisories, not by comparing
# package versions with NVD: distros backport fixes without changing the
# upstream version, so version matching reports CVEs that are already fixed.

# CISA Known Exploited Vulnerabilities: CVEs being attacked in the wild.
KEV_URL="https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
KEV_MAX_AGE_MINUTES=1440        # refresh the cached copy once a day
KEV_STALE_DAYS=7                # warn when the copy in use is older than this
KEV_MIN_ENTRIES=500             # a real catalog has over 1000; fewer means a bad download
CVE_ID_REGEX='CVE-[0-9]{4}-[0-9]{4,}'
# Fedora, EPEL, RHEL and its rebuilds
ADVISORY_ID_REGEX='(FEDORA(-EPEL)?-[0-9]{4}-[0-9a-f]+|(RHSA|RLSA|ALSA|ELSA)-[0-9]{4}:[0-9]+)'

# Set by pending_security_updates
PENDING_SOURCE=""
ALL_PENDING_CVES=""
SEVERE_PENDING_CVES=""
SEVERE_PENDING_ITEMS=""

kev_cache_file() {
    if [[ $EUID -eq 0 ]]; then
        echo /var/cache/sysdebug/known_exploited_vulnerabilities.json
    else
        echo "${XDG_CACHE_HOME:-$HOME/.cache}/sysdebug/known_exploited_vulnerabilities.json"
    fi
}

# Succeed when $1 looks like the KEV catalog: the JSON is only ever grepped
# for CVE IDs, never executed, but a captive portal page must not replace it.
kev_file_is_valid() {
    grep -q '"catalogVersion"' "$1" 2>/dev/null || return 1
    [[ $(grep -oE "$CVE_ID_REGEX" "$1" | sort -u | wc -l) -ge $KEV_MIN_ENTRIES ]]
}

# Fetch $1 to file $2 over HTTPS only (redirects included).
download_https() {
    if command_exists curl; then
        curl --proto '=https' --proto-redir '=https' --tlsv1.2 --fail --silent --show-error \
            --location --max-time 60 --output "$2" "$1"
    elif command_exists wget; then
        wget --https-only --timeout=60 --quiet --output-document="$2" "$1"
    else
        echo "neither curl nor wget is installed" >&2
        return 1
    fi
}

# Refresh the cached KEV catalog when it is older than a day. Keeps the old
# copy if the download fails, so offline runs still have something to use.
update_kev_cache() {
    local cache_file="$1" temp_file
    if [[ -n "$(find "$cache_file" -mmin -"$KEV_MAX_AGE_MINUTES" 2>/dev/null)" ]]; then
        echo -e "  CISA KEV list: cached copy is less than a day old"
        return 0
    fi
    if ! mkdir -p "${cache_file%/*}" || ! temp_file=$(mktemp "$cache_file.XXXXXX"); then
        echo -e "  ${YELLOW}Cannot write the KEV cache at ${cache_file%/*}${NC}"
        return 1
    fi
    echo -e "  Downloading CISA KEV list from ${KEV_URL%%/sites*}..."
    if download_https "$KEV_URL" "$temp_file" && kev_file_is_valid "$temp_file"; then
        chmod 644 "$temp_file"
        mv -f "$temp_file" "$cache_file"
        echo -e "  ${GREEN}✓ KEV list updated${NC}"
        return 0
    fi
    rm -f "$temp_file"
    # Outbound firewalls (OpenSnitch and the like) commonly block this
    echo -e "  ${YELLOW}KEV download failed or was not a valid catalog (blocked by an outbound firewall?)${NC}"
    return 1
}

# Fill the PENDING_* globals from the package manager's security data.
# Returns 1 when no supported tool could answer.
pending_security_updates() {
    local all_output severe_output
    if command_exists dnf5 || { command_exists dnf && dnf --version 2>/dev/null | grep -q dnf5; }; then
        PENDING_SOURCE="dnf5 advisories"
        all_output=$(dnf -q advisory info --security 2>/dev/null) || return 1
        severe_output=$(dnf -q advisory info --security --advisory-severities=critical,important 2>/dev/null) || return 1
        SEVERE_PENDING_ITEMS=$(grep -oE "$ADVISORY_ID_REGEX" <<< "$severe_output" | sort -u)
    elif command_exists dnf; then
        PENDING_SOURCE="dnf advisories"
        all_output=$(dnf -q updateinfo info --security 2>/dev/null) || return 1
        severe_output=$(dnf -q updateinfo info --security --sec-severity=Critical --sec-severity=Important 2>/dev/null) || return 1
        SEVERE_PENDING_ITEMS=$(grep -oE "$ADVISORY_ID_REGEX" <<< "$severe_output" | sort -u)
    elif command_exists debsecan; then
        # Lines look like: CVE-2024-1234 openssl (fixed, high urgency)
        PENDING_SOURCE="debsecan"
        local codename
        codename=$(sed -n 's/^VERSION_CODENAME=//p' /etc/os-release 2>/dev/null | tr -d '"')
        all_output=$(debsecan ${codename:+--suite "$codename"} --only-fixed 2>/dev/null) || return 1
        severe_output=$(grep 'high urgency' <<< "$all_output")
        SEVERE_PENDING_ITEMS=$(grep -oE "$CVE_ID_REGEX" <<< "$severe_output" | sort -u)
    elif command_exists arch-audit; then
        # Lines look like: Package curl is affected by CVE-2023-38545. High risk!
        PENDING_SOURCE="arch-audit"
        all_output=$(arch-audit --upgradable 2>/dev/null) || return 1
        severe_output=$(grep -E '(High|Critical) risk' <<< "$all_output")
        SEVERE_PENDING_ITEMS=$(grep -oE '^Package [^ ]+' <<< "$severe_output" | sort -u)
    else
        return 1
    fi
    ALL_PENDING_CVES=$(grep -oE "$CVE_ID_REGEX" <<< "$all_output" | sort -u)
    SEVERE_PENDING_CVES=$(grep -oE "$CVE_ID_REGEX" <<< "$severe_output" | sort -u)
}

# Print "<running> <newest installed>" kernel versions when a reboot is needed
# to run the newest installed kernel; print nothing otherwise.
kernel_reboot_needed() {
    local running newest
    running=$(uname -r)
    if [[ -e /run/reboot-required ]] || [[ -e /var/run/reboot-required ]]; then
        echo "$running (/run/reboot-required is set)"
    elif command_exists rpm && rpm -q kernel-core >/dev/null 2>&1; then
        newest=$(rpm -q kernel-core --qf '%{INSTALLTIME} %{VERSION}-%{RELEASE}.%{ARCH}\n' | sort -n | tail -1 | cut -d' ' -f2)
        [[ -n "$newest" ]] && [[ "$newest" != "$running" ]] && echo "$running $newest"
    elif [[ -d /usr/lib/modules ]] && [[ ! -d "/usr/lib/modules/$running" ]]; then
        # Arch removes the running kernel's modules when it upgrades
        echo "$running (its modules are gone: kernel was upgraded)"
    fi
}

check_vulnerabilities() {
    print_section "🧬 VULNERABILITIES (--cve)"

    # Package manager advisories (need root on Fedora/RHEL)
    if ! pending_security_updates; then
        echo -e "  ${YELLOW}Skipped: no supported advisory tool answered (dnf as root, debsecan, arch-audit)${NC}"
        INCOMPLETE_REASONS+=("Security advisory check skipped (no advisory data${PENDING_SOURCE:+ from $PENDING_SOURCE})")
    else
        local all_count severe_count severe_cve_count
        all_count=$(grep -c . <<< "$ALL_PENDING_CVES")
        severe_count=$(grep -c . <<< "$SEVERE_PENDING_ITEMS")
        severe_cve_count=$(grep -c . <<< "$SEVERE_PENDING_CVES")
        echo -e "${GREEN}Pending security fixes ($PENDING_SOURCE):${NC} $all_count CVE(s); $severe_count critical/important item(s) covering $severe_cve_count CVE(s)"
        while read -r item; do
            [[ -n "$item" ]] && echo -e "  ${YELLOW}• $(sanitize "$item")${NC}"
        done < <(head -15 <<< "$SEVERE_PENDING_ITEMS")
        [[ $severe_count -gt 15 ]] && echo "  ... and $((severe_count - 15)) more"
        if [[ $severe_count -gt 0 ]]; then
            add_abnormality "$severe_count critical/important security update(s) pending ($severe_cve_count CVEs) - install updates"
        fi
    fi

    # Cross-reference with CISA KEV
    echo -e "\n${GREEN}Actively exploited CVEs (CISA KEV):${NC}"
    local kev_file
    kev_file=$(kev_cache_file)
    update_kev_cache "$kev_file"
    if ! kev_file_is_valid "$kev_file"; then
        echo -e "  ${YELLOW}Skipped: no usable copy of the KEV list${NC}"
        INCOMPLETE_REASONS+=("KEV cross-check skipped (list could not be downloaded)")
    else
        if [[ -z "$(find "$kev_file" -mtime -"$KEV_STALE_DAYS" 2>/dev/null)" ]]; then
            echo -e "  ${YELLOW}Using a KEV list older than $KEV_STALE_DAYS days: newly exploited CVEs may be missing${NC}"
        fi
        local kev_matches=0 cve
        if [[ -n "$ALL_PENDING_CVES" ]]; then
            while read -r cve; do
                echo -e "  ${RED}⚠️  $cve is being exploited in the wild and its fix is not installed${NC}"
                add_abnormality "Actively exploited CVE pending a fix (CISA KEV): $cve - update now"
                kev_matches=$((kev_matches + 1))
            done < <(grep -oE "$CVE_ID_REGEX" "$kev_file" | sort -u | comm -12 - <(echo "$ALL_PENDING_CVES"))
        fi
        [[ $kev_matches -eq 0 ]] && echo -e "  ${GREEN}✓ No pending CVE is on the KEV list${NC}"
    fi

    # Kernel fixes only apply after a reboot
    echo -e "\n${GREEN}Kernel:${NC}"
    local reboot_info
    reboot_info=$(kernel_reboot_needed)
    if [[ -n "$reboot_info" ]]; then
        echo -e "  ${YELLOW}Running ${reboot_info%% *}, but a newer kernel is installed: ${reboot_info#* }${NC}"
        add_abnormality "Reboot needed to run the newest installed kernel (running ${reboot_info%% *})"
    else
        echo -e "  ${GREEN}✓ Running the newest installed kernel ($(uname -r))${NC}"
    fi
}

print_summary() {
    echo -e "\n${BOLD}${MAGENTA}════════════════════════════════════════════════════════════${NC}"
    echo -e "${BOLD}${MAGENTA}  📊 ABNORMALITY SUMMARY${NC}"
    echo -e "${BOLD}${MAGENTA}════════════════════════════════════════════════════════════${NC}"

    if [[ ${#INCOMPLETE_REASONS[@]} -gt 0 ]]; then
        echo -e "${YELLOW}⚠️  Scan incomplete - a clean result here is not a clean system:${NC}"
        for reason in "${INCOMPLETE_REASONS[@]}"; do
            echo -e "  • ${YELLOW}$reason${NC}"
        done
        echo
    fi

    if [[ $TOTAL_ABNORMALITIES -eq 0 ]] && [[ ${#INCOMPLETE_REASONS[@]} -gt 0 ]]; then
        echo -e "${YELLOW}No abnormalities detected in the checks that ran${NC}"
    elif [[ $TOTAL_ABNORMALITIES -eq 0 ]]; then
        echo -e "${GREEN}✅ No abnormalities detected - System appears healthy${NC}"
    else
        echo -e "${RED}⚠️  Found $TOTAL_ABNORMALITIES abnormalities:${NC}\n"
        for i in "${!ABNORMALITIES[@]}"; do
            echo -e "  $((i+1)). ${RED}${ABNORMALITIES[$i]}${NC}"
        done
    fi
}

# Main execution
main() {
    print_header

    if [[ $EUID -ne 0 ]]; then
        echo -e "${RED}${BOLD}⚠️  Not running as root: shadow, failed logins, other users' crontabs,"
        echo -e "   process owners and kernel messages cannot be read. Results will be incomplete.${NC}"
        echo -e "${RED}   Run: sudo $0${NC}"
        INCOMPLETE_REASONS+=("Not run as root (other users' crontabs, process owners and dmesg unreadable)")
    fi
    system_overview
    load_average
    memory_usage
    top_memory_programs
    disk_usage
    top_processes
    network_devices
    network_connections
    firewall_status
    dns_config
    kernel_messages
    wifi_networks
    check_suid_binaries
    check_crontabs
    check_tmp_processes
    check_ssh_keys
    check_passwd_integrity
    check_recent_modifications
    check_login_history
    check_world_writable
    check_hidden_files
    [[ $CVE_MODE -eq 1 ]] && check_vulnerabilities

    print_summary

    echo -e "\n${BOLD}${CYAN}════════════════════════════════════════════════════════════${NC}"
    echo -e "${BOLD}${GREEN}✅ Debug scan complete - $(date)${NC}\n"

    [[ $TOTAL_ABNORMALITIES -eq 0 ]] && return "$EXIT_CLEAN"
    return "$EXIT_ABNORMALITIES"
}

# Run main function; its status is the script's exit status
main "$@"
