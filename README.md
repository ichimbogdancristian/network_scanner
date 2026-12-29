# Enhanced Network Scanner v2.3

A comprehensive PowerShell-based network scanning tool with intelligent resource management, hostname resolution, network anomaly detection, banner grabbing, and detailed reporting capabilities.

## Features

### 🔍 **Advanced Network Discovery**

- **ICMP Primary Discovery**: Up to `-MaxRetries` (default 3) attempts per host with early exit on hard failures (unreachable/network unreachable)
- **Automatic Fallback Chain**: Fallback behavior is controlled by the `-Discovery` parameter — `Both` (default) adds a parallel TCP probe on 10 common ports, then on the configured `-Ports` when no ARP check covered the host (an open **or refused** port proves the host is up, and the probe stops at the first answer); `Aggressive` also adds a UDP DNS probe as last resort
- **ARP-Assisted Discovery**: On directly connected ranges, a device that answers ARP counts as live even if its firewall drops ping and TCP (needs [Npcap](https://npcap.com))
- **Auto-Detection**: Automatically detects the local network range from the active adapter
- **Flexible Range Support**: Supports CIDR notation (e.g. `192.168.1.0/24`, `10.0.0.0/16`); a non-aligned address such as `192.168.1.50/24` is aligned to its network (`192.168.1.0/24`)

### 🚀 **High-Performance Scanning**

- **Adaptive Threading**: Starts at 16 workers per logical CPU (capped by target count and memory) and re-checks CPU, free RAM and scanner memory every 20 s, growing or shrinking concurrency up to a computed ceiling
- **Batched Job Submission**: Only the current worker count of runspace jobs is active at a time — prevents OOM on large ranges like `/16`
- **Memory Monitoring**: Background timer checks process working set every 5 seconds, forces GC above the limit, and logs the peak at the end of the scan
- **Parallel Port Scanning**: `-PortConcurrency` (default 16) ports are probed at once per host; only ports that **timed out** are retried — refused ports are final

### 🖥️ **Hostname Resolution**

- **DNS PTR Lookup**: Reverse DNS lookup via `[System.Net.Dns]::GetHostEntry()`
- **NetBIOS Fallback**: `nbtstat -A` launched as a non-blocking subprocess with a 3-second hard timeout when DNS returns no result
- **Hostname Column**: Resolved name shown between IP Address and MAC Address in the HTML report and included in CSV export

### 🔍 **Network Anomaly Detection**

- **Multiple IPs per Device**: Detects when the same MAC address appears on multiple IP addresses, including the scanning PC itself. Routers, failover pairs and VM hosts can do this legitimately
- **IP Conflicts (multiple MACs per IP)**: Sends several ARP requests to every address through Npcap, before and after the scan, and records *every* reply. The Windows neighbor cache keeps one MAC per IP, so it is only used as a fallback to show a MAC, never as proof that there is no conflict
- **Windows Conflict Events**: Lists conflicts Windows logged for this PC (Tcpip events 4198/4199, last 7 days) in the scanned range. They may come from another network that uses the same range
- **Coverage**: Reports how many live hosts were really checked, and warns instead of showing a clean result when some were not
- **Automatic Flagging**: `AllMACs`, `MultipleIPs`, `DuplicateIP` and `ConflictChecked` in the CSV and HTML reports

**Limits:** ARP does not cross routers, so run the scan from inside each subnet. Both devices must be online during the scan. Proxy ARP, load balancers and hosts with two network cards on the same subnet can look like conflicts.

### � **Service & Banner Detection**

- **Real Banner Grabbing**: TCP connect + stream read; sends an HTTP GET probe on ports 80/8080; extracts version numbers and refines service names from banner content; skips TLS ports (443, 8443, 636, 993, 995)
- **Expanded Port Coverage**: 61 ports across file transfer, email, web, DNS, Windows/SMB/RPC, remote access, databases, containers, message brokers, monitoring, VPN, NFS, and proxy categories

### 📊 **Professional Reporting**

- **HTML Report**: 10-column table — Status, IP Address, Hostname, MAC Address (all observed), Open Ports, Services, Response Time, Multiple IPs, Duplicate IP, Conflict Checked — with the conflict check result and anomaly section above it
- **Live Host Filter**: "Show Live Hosts" button hides dead hosts using a `data-alive` attribute on each row
- **CSV Export**: PowerShell-written `.csv` includes Status, IPAddress, Hostname, MACAddress, AllMACs, OpenPorts, Services, Latency, MultipleIPs, DuplicateIP, ConflictChecked; browser "Export CSV" button exports the visible rows of the HTML table
- **Real-time Logging**: Timestamped log file with INFO / WARNING / ERROR / DEBUG levels
- **Email Notifications**: Optional SMTP message on scan completion, including conflicts and multi-IP devices

### 🎛️ **User-Friendly Interface**

- **Interactive Mode**: Guided setup that auto-detects network range and prompts for port scanning and service detection options
- **Command-Line Interface**: Fully scriptable with all options exposed as parameters
- **Progress Tracking**: Console progress with ETA every 30 seconds
- **Flexible Configuration**: Timeout, thread count, memory limit, output path, and discovery method all configurable

## Core Infrastructure Map (Region 2)

This region provides the foundational building blocks for the script, supporting all other modules:

| Component              | Function(s)                                                 | Purpose                                |
| ---------------------- | ----------------------------------------------------------- | -------------------------------------- |
| Logging System         | `Write-Log`, `Initialize-LoggingSystem`                     | Centralized logging, color/file output |
| Performance Monitoring | `Start-PerformanceMonitoring`, `Stop-PerformanceMonitoring` | Memory/resource monitoring, auto-GC    |
| Error Handling         | `Invoke-ErrorHandler`                                       | Consistent error handling and logging  |
| System Diagnostics     | `Test-SystemInformation`                                    | System info and diagnostics            |

All functions are reusable and robust, designed to support the main scanning engine and all other script regions.

---

## Execution Timeline & Logic Diagram

```mermaid
gantt
    title Enhanced Network Scanner Execution Timeline
    dateFormat  HH:mm
    section Main Flow
    Environment Setup         :done,    env, 00:00, 1m
    Host Discovery           :done,    host, after env, 1m
    Port Scanning            :active,  port, after host, 2m
    Service Detection        :         svc,  after port, 1.5m
    Reporting & Output       :         rep,  after svc, 0.5m
    Cleanup                  :         clean, after rep, 0.2m
```

### Execution Logic (If-This-Then-That Diagram)

```mermaid
flowchart TD
    Start([Start Script])
    Interactive{Interactive Mode?}
    Interactive -- Yes --> InitSession[Initialize Interactive Session]
    Interactive -- No  --> SetRange[Set Network Range]
    InitSession --> InitEnv[Initialize Environment]
    SetRange --> InitEnv
    InitEnv --> HostDisc[Host Discovery]
    HostDisc --> PortScan[Port Scanning]
    PortScan --> SvcDetect{Service Detection Enabled?}
    SvcDetect -- Yes --> Svc[Service Detection]
    SvcDetect -- No  --> Report[Reporting & Output]
    Svc --> Report
    Report --> Clean[Cleanup]
    Clean --> End([End])

    %% If-This-Then-That logic
    click Interactive "#parameters" "If Interactive mode is enabled, start session, else set range"
    click SvcDetect "#parameters" "If Service Detection is enabled, run Service Detection, else go to Reporting"
```

## Phases

- **Environment Setup**: Initializes logging, parameters, and diagnostics.
- **Host Discovery**: Identifies live hosts in the target range.
- **Port Scanning**: Scans discovered hosts for open ports.
- **Service Detection** (optional): Identifies services on open ports.
- **Reporting & Output**: Generates HTML/CSV reports and sends notifications.
- **Cleanup**: Finalizes and cleans up resources.

---

## Requirements

- **PowerShell**: Version 5.1 or higher
- **Operating System**: Windows 10/11, Windows Server 2016+
- **Network Access**: Appropriate permissions for network scanning
- **Npcap**: Required for IP conflict detection; without it the scan still runs but warns that conflicts were not checked
- **Memory**: Minimum 4GB RAM recommended for large scans

## Quick Start

### Interactive Mode (Recommended for new users)

```powershell
.\Enhanced_Network_Scanner.ps1 -Interactive
```

### Command Line Examples

```powershell
# Basic scan — ICMP first, TCP fallback, auto-calculated threads
.\Enhanced_Network_Scanner.ps1 -NetworkRange "192.168.1.0/24"

# Full scan with verbose output
.\Enhanced_Network_Scanner.ps1 -NetworkRange "192.168.1.0/24" -VerboseOutput

# Custom port list and output directory
.\Enhanced_Network_Scanner.ps1 -NetworkRange "10.0.0.0/16" -Ports @(80,443,22,3389) -OutputPath "C:\Scans"

# Aggressive discovery for networks that block ICMP
.\Enhanced_Network_Scanner.ps1 -NetworkRange "192.168.0.0/24" -Discovery "Aggressive"

# Conservative scan on a low-resource machine
.\Enhanced_Network_Scanner.ps1 -NetworkRange "192.168.1.0/24" -MaxThreads 50 -MemoryLimitMB 512
```

## Parameters

| Parameter       | Type   | Description                                                 | Default                      |
| --------------- | ------ | ----------------------------------------------------------- | ---------------------------- |
| `NetworkRange`  | String | Network range in CIDR notation                              | Auto-detected                |
| `NetworkName`   | String | Network name placed at the start of the output file names   | Asked at start               |
| `Ports`         | Int[]  | Array of ports to scan                                      | 61 common ports (see below)  |
| `OutputPath`    | String | Output directory for reports                                | Current directory            |
| `MaxThreads`    | Int    | Concurrent host workers (hard ceiling when set)             | Auto (adaptive)              |
| `Timeout`       | Int    | Network timeout in milliseconds                             | 2000                         |
| `Discovery`     | String | Host discovery method (`ICMP`, `TCP`, `Both`, `Aggressive`) | `Both`                       |
| `MemoryLimitMB` | Int    | Scanner memory budget in MB (0 = 25% of physical RAM)       | 0 (auto)                     |
| `PortConcurrency` | Int  | Ports probed in parallel per host (1-64)                    | 16                           |
| `MaxRetries`    | Int    | Attempts per ICMP probe / timed-out port (1-20)             | 3                            |
| `ArpRounds`     | Int    | ARP requests per address, before and after the scan (0 = off, max 20) | 3                  |
| `VerboseOutput` | Switch | Enable detailed DEBUG-level logging                         | False                        |
| `Interactive`   | Switch | Enable interactive guided setup                             | False                        |
| `EnableEmail`   | Switch | Send email notification on completion                       | False                        |
| `EmailTo`       | String | Recipient address for email notifications                   | —                            |
| `SMTPServer`    | String | SMTP server hostname                                        | `smtp.gmail.com`             |
| `SMTPUsername`  | String | SMTP authentication username                                | —                            |

## Default Port List (61 TCP ports)

| Category              | Ports                                                                                                                         |
| --------------------- | ----------------------------------------------------------------------------------------------------------------------------- |
| File Transfer         | 21 (FTP), 22 (SSH/SFTP)                                                                                                       |
| Email                 | 25 (SMTP), 110 (POP3), 143 (IMAP), 465 (SMTPS), 587 (Submission), 993 (IMAPS), 995 (POP3S)                                    |
| Web                   | 80 (HTTP), 443 (HTTPS), 8080, 8443, 8888, 9090                                                                                |
| DNS (TCP)             | 53                                                                                                                            |
| Windows / SMB / LDAP  | 135 (RPC), 139 (NetBIOS), 389 (LDAP), 445 (SMB), 636 (LDAPS)                                                |
| Remote Access         | 23 (Telnet), 3389 (RDP), 5900/5800 (VNC), 5985/5986 (WinRM)                                                                   |
| Databases             | 1433 (SQL Server), 1521 (Oracle), 3306 (MySQL), 5432 (PostgreSQL), 6379 (Redis), 27017 (MongoDB)                              |
| Monitoring / Infra    | 1723 (PPTP), 2049 (NFS), 3128 (Proxy), 6443 (K8s API), 9200/9300 (Elasticsearch), 10000 (Webmin) |
| App Servers / Brokers | 4848 (GlassFish), 7001 (WebLogic), 8161 (ActiveMQ Web), 9418 (Git), 11211 (Memcached), 15672 (RabbitMQ), 61616 (ActiveMQ)     |
| Misc                  | 3000, 4444, 5000, 5001, 6000, 8000, 8008, 8009, 8180, 9000, 9100 (Printer), 9101 (Bacula), 9999, 37777 (Dahua DVR/NVR)                                                              |

All probes are TCP connects, so UDP-only services (DHCP 67, TFTP 69, NTP 123, NetBIOS-NS 137, SNMP 161/162, IKE 500) are not in the default list — a TCP connect to them never succeeds.

## Discovery Methods

| Method             | Behavior                                                               |
| ------------------ | ---------------------------------------------------------------------- |
| `ICMP`             | Ping only — fast, but blocked by many firewalls                        |
| `TCP`              | Parallel TCP connect to 10 common ports, then the configured `-Ports` (open or refused = up) |
| `Both` _(default)_ | ICMP first; if no response, falls back to the same TCP probe |
| `Aggressive`       | ICMP → TCP probe → UDP DNS probe                                       |

## Output Files

The script first asks for the network name and puts it at the start of each file name, e.g. `Office_NetworkScan_Report_YYYYMMDD_HHMMSS.html`. Leave it empty for no prefix, or pass `-NetworkName "Office"` to skip the question (recommended for unattended runs).

| File                                      | Description                                                       |
| ----------------------------------------- | ----------------------------------------------------------------- |
| `NetworkScan_Report_YYYYMMDD_HHMMSS.html` | Full interactive HTML report with live-host filter and CSV export |
| `NetworkScan_Report_YYYYMMDD_HHMMSS.csv`  | CSV export of every scanned host                                  |
| `NetworkScan_YYYYMMDD_HHMMSS.log`         | Timestamped log file (INFO/WARNING/ERROR/DEBUG)                   |

The HTML report's built-in **Export to CSV** button exports only the currently visible rows (respects the live-host and column filters, which can be combined).

## Performance Optimization

The scanner automatically optimizes performance based on:

- **Starting workers**: `min(16 × logical CPUs, ceiling, target count)` — scanning is network-I/O bound, so workers mostly wait on sockets
- **Ceiling**: `min(128 × logical CPUs, min(50% of free RAM, 80% of MemoryLimitMB) / 3 MB, 2000)` (a runspace measured ~1.3 MB; 3 MB leaves margin)
- **Adaptive loop** (30 s warm-up, then every 20 s): −15% when CPU > 90%, free RAM < 10% or scanner memory > 90% of the limit; +10% when CPU < 70%, free RAM > 20% and scanner memory < 70% of the limit
- **Batching**: Only the current worker count of runspace jobs is active at a time, preventing OOM on `/16`+ ranges

### Manual Tuning

```powershell
# High-performance system — large range
.\Enhanced_Network_Scanner.ps1 -NetworkRange "10.0.0.0/8" -MaxThreads 1500 -MemoryLimitMB 8192 -PortConcurrency 32

# Resource-constrained system
.\Enhanced_Network_Scanner.ps1 -NetworkRange "192.168.1.0/24" -MaxThreads 50 -MemoryLimitMB 512 -PortConcurrency 4
```

## Security Considerations

- **Network Permissions**: Ensure you have authorization to scan target networks
- **Firewall Rules**: May trigger security alerts; coordinate with network administrators
- **Rate Limiting**: Use appropriate thread counts to avoid overwhelming target systems
- **Legal Compliance**: Only scan networks you own or have explicit permission to test

## Troubleshooting

### Common Issues

1. **"Access Denied" Errors**
   - Run PowerShell as Administrator
   - Check execution policy: `Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser`

2. **High Memory Usage**
   - Reduce thread count with `-MaxThreads` parameter
   - Lower memory limit with `-MemoryLimitMB` parameter

3. **No Hosts Discovered**
   - Try different discovery methods (`-Discovery "Aggressive"`)
   - Verify network connectivity and routing
   - Check firewall settings

4. **Slow Performance**
   - Increase thread count for faster scanning
   - Reduce timeout values for unresponsive networks
   - Use smaller network ranges for testing

### Debug Mode

```powershell
# Enable maximum verbosity for troubleshooting
.\Enhanced_Network_Scanner.ps1 -NetworkRange "192.168.1.0/24" -VerboseOutput
```

## Contributing

We welcome contributions! Please feel free to submit issues, feature requests, or pull requests.

### Development Setup

1. Fork the repository
2. Create a feature branch
3. Test your changes thoroughly
4. Submit a pull request with detailed descriptions

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## Changelog

### Version 2.3 (December 2026)

- ✨ **New**: Active ARP conflict check through Npcap (`-ArpRounds`), conflict-check coverage, Windows conflict events, `AllMACs` and `ConflictChecked` columns, anomalies in the email
- 🐛 **Bug Fixes**:
  - IP conflicts were almost never detected, because only the one-MAC-per-IP neighbor cache was read
  - Firewalled devices that only answer ARP were reported as not responding
  - "None detected" was shown even when live hosts had no MAC to check
  - The scanning PC had no MAC address in its own report
  - MAC lookups could mix adapters connected to different networks
  - Live host count was wrong with exactly one live host
  - Hosts whose scan failed were never retried
  - TCP discovery ignored the configured ports, so a host answering only on e.g. 9000 was never scanned
  - Devices first seen in the second ARP check were listed without a hostname or port scan
  - Column filters in the HTML report cancelled the live-host filter
  - Range auto-detection now prefers the adapter with the default route
- ⚡ **Performance**: No more `arp -a` process per host; starting threads reduced from 64 to 16 per logical CPU; unanswered local addresses are probed once

### Version 2.2 (December 2026)

- 🐛 **Bug Fixes**:
  - False network anomalies: all-zero/broadcast MACs from stale neighbor entries are no longer treated as devices (caused every "Duplicate-IP" warning and a bogus Multi-IP group)
  - Resource monitor never ran (`$script:` state is invisible inside `Register-ObjectEvent` actions, and it read a non-existent `TotalPhysicalMemory` property); replaced with a synchronous check in the scan loop
  - Non-aligned ranges (e.g. `192.168.1.50/24`) scanned the wrong addresses; the network address is now masked
  - `Not Responding` hosts got the "unknown" badge in the HTML report (class lookup used `NotResponding`)
  - Banner refinement fell through `switch -Regex`, so OpenSSH was always reported as plain "SSH"; HTTP status lines no longer produce a bogus "1.1" version
  - TCP discovery treated "connection refused" as no answer, missing live hosts and wasting retries
  - Latency showed `N/A` for TCP-discovered hosts and sub-millisecond ICMP replies (now real connect time / `<1 ms`)
  - Thread calculation was silently overridden by a hard 200 minimum; one calculation now decides
  - Email said the report was attached but attached nothing; the SMTP password is now asked for before the scan, not after it
  - Log lines written during interactive setup were overwritten when logging initialised
  - `Get-WmiObject` fallback (removed in PowerShell 6+) is skipped when unavailable
- ⚡ **Performance**: Ports are probed in parallel and only timed-out ports are retried — a firewalled host previously took up to ~7 minutes (68 ports × 3 × 2 s)
- 🔧 **Changes**:
  - CSV/HTML column `DuplicateMAC` renamed to `DuplicateIP` (it flags an IP answered by several MACs)
  - New `-PortConcurrency` parameter; `-MemoryLimitMB` now defaults to 25% of physical RAM
  - UDP-only ports removed from the default TCP port list

### Version 2.1 (April 2026)

- 🐛 **Bug Fixes**:
  - Fixed `$using:` variable capture in `Register-ObjectEvent` action block (memory monitor)
  - Fixed hardcoded `$currentThreads = 1000` — now honours the `-MaxThreads` parameter correctly
  - Fixed `filterLiveHosts()` JavaScript checking the wrong column; now uses a `data-alive` attribute on each row
  - Fixed `Test-LocalNetwork` byte-order error in subnet math (`[Array]::Reverse` before `ToUInt32`)
  - Fixed `$EnablePortScanning` / `$EnableServiceDetection` scoping inside the scan runspace
  - Fixed `FreeMemoryMB = 0` constant being passed to thread-tier calculator; now queries CIM for real value
  - Fixed CSS column widths — updated from 6 → 7 visible + 2 hidden columns
  - Replaced deprecated `[System.Reflection.Assembly]::LoadWithPartialName` with `Add-Type -AssemblyName System.Web`
  - Fixed all-jobs-at-once OOM risk for `/16` and larger ranges with batched runspace submission
  - Fixed `-NetworkRange` validation — IP octets now checked to be ≤ 255 (e.g. `999.0.0.0/24` previously passed)
  - Fixed interactive mode CIDR validation — now enforces the same `/8`–`/30` and octet-bounds rules as the parameter validator
  - Fixed `-Discovery` parameter having no effect — `ICMP`-only now skips TCP/UDP fallbacks; `TCP`-only skips ICMP; `Aggressive` adds UDP DNS probe
  - Fixed `Stop-ResourceMonitor` blanket-killing all timer-based event subscribers (including the perf-monitor timer); now uses named subscriber references
  - Fixed resource monitor timer leak when scan ends within the 30-second initial-wait window
  - Reduced port-scan and ICMP retry count from 12 → 3; eliminates worst-case ~22-minute dead-host scan time
  - `nbtstat` now runs as a non-blocking subprocess with a 3-second timeout instead of blocking indefinitely
  - Thread-calculation diagnostic log lines demoted from `INFO` → `DEBUG` (only visible with `-VerboseOutput`)
- ✨ **New Features**:
  - ICMP discovery with up to 3 retries and early-exit on hard network errors
  - TCP fallback probe (10 ports, 3 retries each); UDP DNS probe available via `-Discovery Aggressive`
  - 3-retry port scanning per individual port
  - Hostname resolution: DNS PTR lookup with nbtstat NetBIOS fallback (3-second non-blocking timeout)
  - Hostname column in HTML report (between IP and MAC) and in CSV export
  - Status column moved to first position in HTML report and CSV
  - Multiple-IP-per-device and duplicate-MAC detection tracked in CSV and hidden HTML columns
  - Real TCP banner grabbing with version extraction and service name refinement
  - Expanded port list from 20 to 55+ ports
  - Expanded `$Global:ServicePorts` map from 27 to 60+ service name entries
  - CSV export now includes `Hostname`, `MultipleIPs`, and `DuplicateMAC` columns
  - Browser "Export CSV" button schema now matches the PowerShell-written `.csv` (includes hidden MultipleIPs / DuplicateMAC columns)
  - Large-range warning logged when scan target exceeds 65,534 hosts
  - "Export to CSV" in the HTML report exports only currently visible (filtered) rows

### Version 2.0 (July 2025)

- 🎉 **Major Release**: Complete rewrite with enhanced architecture
- ✨ **New Features**: Interactive mode, auto-detection, multi-method discovery
- 🚀 **Performance**: Intelligent threading and memory management
- 🔒 **Security**: XSS-safe HTML report generation with `HtmlEncode` on all user-controlled content
- 📊 **Reporting**: Professional HTML reports with visual analytics
- 🛠️ **Reliability**: Robust error handling and recovery mechanisms

### Previous Versions

- v1.x: Basic network scanning functionality

## Support

For support, feature requests, or bug reports:

- 📧 Create an issue on GitHub
- 📖 Check the documentation and examples above
- 🔍 Enable verbose output for detailed troubleshooting

## Acknowledgments

- PowerShell Community for excellent networking modules
- Security researchers for network scanning and banner analysis techniques
- Contributors and testers for feedback and improvements

---

**⚠️ Disclaimer**: This tool is for authorized network testing only. Users are responsible for compliance with applicable laws and regulations. Always obtain proper authorization before scanning networks you don't own.
