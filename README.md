# Enhanced Network Scanner v2.1

A comprehensive PowerShell-based network scanning tool with intelligent resource management, hostname resolution, network anomaly detection, banner grabbing, and detailed reporting capabilities.

## Features

### 🔍 **Advanced Network Discovery**

- **ICMP Primary Discovery**: Up to 3 retries per host with early exit on hard failures (unreachable/network unreachable)
- **Automatic Fallback Chain**: Fallback behavior is controlled by the `-Discovery` parameter — `Both` (default) adds a TCP probe fallback on 10 common ports; `Aggressive` also adds a UDP DNS probe as last resort
- **ARP-Assisted Discovery**: ARP table lookup for hosts on the local subnet
- **Auto-Detection**: Automatically detects the local network range from the active adapter
- **Flexible Range Support**: Supports CIDR notation (e.g. `192.168.1.0/24`, `10.0.0.0/16`)

### 🚀 **High-Performance Scanning**

- **Intelligent Threading**: Auto-calculates optimal thread count based on CPU cores and available memory (5 system tiers: Minimal → Ultra)
- **Batched Job Submission**: Active runspace jobs capped at `min(threadCount, 1000)` — prevents OOM on large ranges like `/16`
- **Memory Monitoring**: Background timer checks process working set every 5 seconds; triggers forced GC when the configured limit is exceeded
- **3-Retry Port Scanning**: Each port retried up to 3 times with 80 ms delay between attempts before being marked closed

### 🖥️ **Hostname Resolution**

- **DNS PTR Lookup**: Reverse DNS lookup via `[System.Net.Dns]::GetHostEntry()`
- **NetBIOS Fallback**: `nbtstat -A` launched as a non-blocking subprocess with a 3-second hard timeout when DNS returns no result
- **Hostname Column**: Resolved name shown between IP Address and MAC Address in the HTML report and included in CSV export

### 🔍 **Network Anomaly Detection**

- **Multiple IPs per Device**: Detects when the same MAC address appears on multiple IP addresses (e.g. multi-homed hosts, VM migrations)
- **Multiple MACs per IP**: Detects when multiple MAC addresses are observed for the same IP across neighbor/ARP cache lookups (e.g. IP conflicts, ARP spoofing, load balancers)
- **Automatic Flagging**: Anomalous entries are tracked via `MultipleIPs` / `DuplicateMAC` fields in the CSV export and hidden columns in the HTML report

### � **Service & Banner Detection**

- **Real Banner Grabbing**: TCP connect + stream read; sends an HTTP GET probe on ports 80/8080; extracts version numbers and refines service names from banner content; skips TLS ports (443, 8443, 636, 993, 995)
- **Expanded Port Coverage**: 55+ ports across file transfer, email, web, DNS/DHCP/NTP, Windows/SMB/RPC, remote access, databases, containers, message brokers, monitoring, VPN, NFS, and proxy categories

### 📊 **Professional Reporting**

- **HTML Report**: 7-column visible table — Status, IP Address, Hostname, MAC Address, Open Ports, Services, Response Time — plus two hidden columns (Multiple IPs, Duplicate MAC) included in browser CSV export and a dedicated anomaly section for multi-IP and duplicate-IP findings
- **Live Host Filter**: "Show Live Hosts" button hides dead hosts using a `data-alive` attribute on each row
- **CSV Export**: PowerShell-written `.csv` includes Status, IPAddress, Hostname, MACAddress, OpenPorts, Services, Latency, MultipleIPs, DuplicateMAC; browser "Export CSV" button exports the same schema from visible rows
- **Real-time Logging**: Timestamped log file with INFO / WARNING / ERROR / DEBUG levels
- **Email Notifications**: Optional SMTP alerts on scan completion

### 🎛️ **User-Friendly Interface**

- **Interactive Mode**: Guided setup that auto-detects network range and prompts for port scanning and service detection options
- **Command-Line Interface**: Fully scriptable with all options exposed as parameters
- **Progress Tracking**: Real-time console output with per-host status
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
.\Enhanced_Network_Scanner.ps1 -NetworkRange "192.168.1.0/24" -MaxThreads 50 -MemoryLimitMB 128
```

## Parameters

| Parameter       | Type   | Description                                                 | Default                      |
| --------------- | ------ | ----------------------------------------------------------- | ---------------------------- |
| `NetworkRange`  | String | Network range in CIDR notation                              | Auto-detected                |
| `Ports`         | Int[]  | Array of ports to scan                                      | 55+ common ports (see below) |
| `OutputPath`    | String | Output directory for reports                                | Current directory            |
| `MaxThreads`    | Int    | Maximum concurrent threads                                  | Auto-calculated              |
| `Timeout`       | Int    | Network timeout in milliseconds                             | 2000                         |
| `Discovery`     | String | Host discovery method (`ICMP`, `TCP`, `Both`, `Aggressive`) | `Both`                       |
| `MemoryLimitMB` | Int    | MB threshold before forcing garbage collection              | 1024                         |
| `VerboseOutput` | Switch | Enable detailed DEBUG-level logging                         | False                        |
| `Interactive`   | Switch | Enable interactive guided setup                             | False                        |
| `EnableEmail`   | Switch | Send email notification on completion                       | False                        |
| `EmailTo`       | String | Recipient address for email notifications                   | —                            |
| `SMTPServer`    | String | SMTP server hostname                                        | `smtp.gmail.com`             |
| `SMTPUsername`  | String | SMTP authentication username                                | —                            |

## Default Port List (55+ ports)

| Category              | Ports                                                                                                                         |
| --------------------- | ----------------------------------------------------------------------------------------------------------------------------- |
| File Transfer         | 21 (FTP), 22 (SSH/SFTP), 69 (TFTP)                                                                                            |
| Email                 | 25 (SMTP), 110 (POP3), 143 (IMAP), 465 (SMTPS), 587 (Submission), 993 (IMAPS), 995 (POP3S)                                    |
| Web                   | 80 (HTTP), 443 (HTTPS), 8080, 8443, 8888, 9090                                                                                |
| DNS / DHCP / NTP      | 53, 67, 123                                                                                                                   |
| Windows / SMB / LDAP  | 135 (RPC), 137 (NetBIOS-NS), 139 (NetBIOS), 389 (LDAP), 445 (SMB), 636 (LDAPS)                                                |
| Remote Access         | 23 (Telnet), 3389 (RDP), 5900/5800 (VNC), 5985/5986 (WinRM)                                                                   |
| Databases             | 1433 (SQL Server), 1521 (Oracle), 3306 (MySQL), 5432 (PostgreSQL), 6379 (Redis), 27017 (MongoDB)                              |
| Monitoring / Infra    | 161/162 (SNMP), 500 (IPSec), 1723 (PPTP), 2049 (NFS), 3128 (Proxy), 6443 (K8s API), 9200/9300 (Elasticsearch), 10000 (Webmin) |
| App Servers / Brokers | 4848 (GlassFish), 7001 (WebLogic), 8161 (ActiveMQ Web), 9418 (Git), 11211 (Memcached), 15672 (RabbitMQ), 61616 (ActiveMQ)     |
| Misc                  | 3000, 4444, 5000, 5001, 6000, 8000, 8008, 8009, 8180, 9000, 9999                                                              |

## Discovery Methods

| Method             | Behavior                                                               |
| ------------------ | ---------------------------------------------------------------------- |
| `ICMP`             | Ping only — fast, but blocked by many firewalls                        |
| `TCP`              | TCP connect to 10 common probe ports with up to 3 retries each         |
| `Both` _(default)_ | ICMP first; if no response, falls back to TCP probe on 10 common ports |
| `Aggressive`       | ICMP → TCP probe → UDP DNS probe                                       |

## Output Files

| File                                      | Description                                                       |
| ----------------------------------------- | ----------------------------------------------------------------- |
| `NetworkScan_Report_YYYYMMDD_HHMMSS.html` | Full interactive HTML report with live-host filter and CSV export |
| `NetworkScan_YYYYMMDD_HHMMSS.log`         | Timestamped log file (INFO/WARNING/ERROR/DEBUG)                   |

The HTML report's built-in **Export to CSV** button exports only the currently visible rows (respects the live-host filter).

## Performance Optimization

The scanner automatically optimizes performance based on:

- **CPU Cores**: Scales thread count with available logical processors across 5 tiers (Minimal / Low / Medium / High / Ultra)
- **Available Memory**: Prevents memory exhaustion; uses ~70% of free RAM to calculate the memory-based thread ceiling
- **Target Count**: Applies a target-ratio scaling factor (30–60%) to avoid over-threading small scans
- **Batching**: At most `min(threadCount, 1000)` runspace jobs are active at a time, preventing OOM on `/16`+ ranges

### Manual Tuning

```powershell
# High-performance system — large range
.\Enhanced_Network_Scanner.ps1 -NetworkRange "10.0.0.0/8" -MaxThreads 1000 -MemoryLimitMB 1024

# Resource-constrained system
.\Enhanced_Network_Scanner.ps1 -NetworkRange "192.168.1.0/24" -MaxThreads 50 -MemoryLimitMB 128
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
