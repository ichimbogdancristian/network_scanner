<#
.SYNOPSIS
    Enhanced Network Scanner
    
.DESCRIPTION
    A comprehensive network scanning tool with service detection,
    memory monitoring, and intelligent resource management capabilities.
    
.PARAMETER NetworkRange
    The network range to scan (e.g., "192.168.1.0/24")
    
.PARAMETER NetworkName
    Name of the network, placed at the start of the report, CSV and log file names.
    The script asks for it first if it is not given; leave it empty for no prefix.

.PARAMETER Ports
    Array of ports to scan (default: common ports)
    
.PARAMETER OutputPath
    Path for output files (default: current directory)
    
.PARAMETER MaxThreads
    Maximum number of concurrent threads (auto-calculated if not specified)
    
.PARAMETER Timeout
    Timeout in milliseconds for network operations (default: 2000)
    
.PARAMETER EnableEmail
    Enable email notifications
    
.PARAMETER EmailTo
    Email address for notifications
    
.PARAMETER SMTPServer
    SMTP server for email notifications
    
.PARAMETER SMTPUsername
    SMTP username for authentication
    
.PARAMETER MemoryLimitMB
    Memory limit in MB before triggering garbage collection (default: 0 = 25% of physical RAM)
    
.PARAMETER ArpRounds
    ARP requests sent to each address in the IP conflict check, before and after the scan
    (default: 3, 0 = off). Needs Npcap and a directly connected range.
    
.PARAMETER VerboseOutput
    Enable verbose output
    
.EXAMPLE
    .\Enhanced_Network_Scanner.ps1 -NetworkRange "192.168.1.0/24" -VerboseOutput
    
.EXAMPLE
    .\Enhanced_Network_Scanner.ps1 -NetworkRange "10.0.0.0/16" -Ports @(80,443,22,21) -OutputPath "C:\Scans"
    
.NOTES
    Author: Enhanced Network Scanner
    Version: 2.3
    Created: July 2025
    
    Requirements:
    - PowerShell 5.1 or higher
    - Network connectivity to target ranges
    - Appropriate permissions for network scanning
#>

#region SCRIPT MAP - Navigation Guide
<#
================================================================================
                              SCRIPT MAP
================================================================================

1. GLOBAL CONFIGURATION & PARAMETERS
   - Script parameters and global variables
   - Configuration constants and enums

2. CORE INFRASTRUCTURE
   - Logging system
   - Error handling framework
   - Performance monitoring

3. NETWORK SCANNING ENGINE
   - Host discovery functions
   - Port scanning capabilities
   - Service detection and banner grabbing
   - ARP conflict survey (every MAC answering for an IP)

4. THREAD MANAGEMENT
   - Intelligent thread optimization
   - Resource management

5. REPORTING & OUTPUT
   - Result formatting and export
   - Email notifications

6. MAIN EXECUTION FLOW
   - Parameter validation
   - Scanning orchestration
   - Cleanup and finalization

================================================================================
#>
#endregion

#region 1. GLOBAL CONFIGURATION & PARAMETERS

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false, HelpMessage = "Network range to scan (e.g., '192.168.1.0/24')")]
    [ValidateScript({ 
            if ([string]::IsNullOrEmpty($_)) { return $true }
            if ($_ -notmatch '^(\d{1,3}\.){3}\d{1,3}\/(\d{1,2})$') { return $false }
            $octets = $_.Split('/')[0].Split('.')
            foreach ($octet in $octets) {
                if ([int]$octet -gt 255) { throw "IP octet value out of range (0-255): $octet" }
            }
            $cidr = [int]$Matches[2]
            if ($cidr -lt 8 -or $cidr -gt 30) { throw "CIDR prefix must be between /8 and /30. Got: /$cidr" }
            return $true
        })]
    [string]$NetworkRange,

    [Parameter(HelpMessage = "Network name placed at the start of the output file names")]
    [string]$NetworkName,
    
    [Parameter(HelpMessage = "Array of ports to scan")]
    [ValidateRange(1, 65535)]
    [int[]]$Ports = @(
        # NOTE: all probes are TCP connects. UDP-only services (DHCP 67, TFTP 69, NTP 123,
        # NetBIOS-NS 137, SNMP 161/162, IKE 500) are intentionally not in the default list
        # because a TCP connect to them is never answered.
        # --- File Transfer ---
        21, 22,
        # --- Email ---
        25, 110, 143, 465, 587, 993, 995,
        # --- Web ---
        80, 443, 8080, 8443, 8888, 9090,
        # --- DNS (TCP) ---
        53,
        # --- Windows / SMB / RPC ---
        135, 139, 389, 445, 636,
        # --- Remote access ---
        23, 3389, 5900, 5800, 5985, 5986,
        # --- Databases ---
        1433, 1521, 3306, 5432, 6379, 27017,
        # --- Other services ---
        1723, 2049, 3000, 3128,
        4444, 4848, 5000, 5001, 6000, 6443,
        7001, 8000, 8008, 8009, 8161, 8180,
        9000, 9100, 9101, 9200, 9300, 9418, 9999, 10000,
        11211, 15672, 37777, 61616
    ),
    
    [Parameter(HelpMessage = "Output directory path")]
    [ValidateScript({ Test-Path -Path $_ -IsValid })]
    [string]$OutputPath = (Get-Location).Path,
    
    [Parameter(HelpMessage = "Maximum number of concurrent threads")]
    [ValidateRange(1, 5000)]
    [int]$MaxThreads,
    
    [Parameter(HelpMessage = "Timeout in milliseconds for network operations")]
    [ValidateRange(500, 30000)]
    [int]$Timeout = 2000,
    
    [Parameter(HelpMessage = "Host discovery method")]
    [ValidateSet("ICMP", "TCP", "Both", "Aggressive")]
    [string]$Discovery = "Both",
    
    [Parameter(HelpMessage = "Enable email notifications")]
    [switch]$EnableEmail,
    
    [Parameter(HelpMessage = "Email address for notifications")]
    [ValidatePattern('^[^@\s]+@[^@\s]+\.[^@\s]+$')]
    [string]$EmailTo,
    
    [Parameter(HelpMessage = "SMTP server for email notifications")]
    [string]$SMTPServer = "smtp.gmail.com",
    
    [Parameter(HelpMessage = "SMTP username for authentication")]
    [string]$SMTPUsername,
    
    [Parameter(HelpMessage = "Memory limit in MB for the scanner process (0 = auto: 25% of physical RAM)")]
    [ValidateRange(0, 65536)]
    [int]$MemoryLimitMB = 0,

    [Parameter(HelpMessage = "Number of ports probed concurrently per host (1-64)")]
    [ValidateRange(1, 64)]
    [int]$PortConcurrency = 16,
    
    [Parameter(HelpMessage = "Enable verbose output")]
    [switch]$VerboseOutput,
    
    [Parameter(HelpMessage = "Enable interactive mode for prompts")]
    [switch]$Interactive,

    [Parameter(HelpMessage = "Maximum retry attempts per host/port probe (1-20)")]
    [ValidateRange(1, 20)]
    [int]$MaxRetries = 3,

    [Parameter(HelpMessage = "ARP requests per address in the IP conflict check (0 = off)")]
    [ValidateRange(0, 20)]
    [int]$ArpRounds = 3
)

# Load required assemblies for HTML encoding
Add-Type -AssemblyName System.Web

# Script-level variables for interactive mode
$script:NetworkRange = if ([string]::IsNullOrWhiteSpace($NetworkRange)) { $null } else { $NetworkRange }
$script:EnablePortScanning = $true
$script:EnableServiceDetection = $true

# Resolve automatic memory limit (25% of physical RAM, clamped to 512-16384 MB)
if ($MemoryLimitMB -le 0) {
    $MemoryLimitMB = 2048
    try {
        $totalRamKB = (Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop).TotalVisibleMemorySize
        $MemoryLimitMB = [int][math]::Min(16384, [math]::Max(512, [math]::Round($totalRamKB / 1024 * 0.25)))
    }
    catch { }
}

# Ask for the network name before anything else, unless -NetworkName was given
if (-not $PSBoundParameters.ContainsKey('NetworkName')) {
    try { $NetworkName = Read-Host "Enter the name of the network you want to scan (leave empty for none)" }
    catch { $NetworkName = '' }   # no console, e.g. a scheduled task
}
# Keep only characters that are safe in a file name ([ and ] act as wildcards in PowerShell paths)
$safeNetworkName = "$NetworkName".Trim() -replace '[\x00-\x1f<>:"/\\|?*\[\]]', '_'
if ($safeNetworkName.Length -gt 60) { $safeNetworkName = $safeNetworkName.Substring(0, 60) }
$safeNetworkName = $safeNetworkName.Trim(' ', '.')
$script:FilePrefix = if ($safeNetworkName) { "${safeNetworkName}_" } else { '' }

# Single timestamp so log/report/CSV file names always match
$script:RunStamp = Get-Date -Format 'yyyyMMdd_HHmmss'

# Global script variables
$Global:ScriptConfig = @{
    StartTime                 = Get-Date
    LogFile                   = Join-Path $OutputPath "$($script:FilePrefix)NetworkScan_$($script:RunStamp).log"
    ReportFile                = Join-Path $OutputPath "$($script:FilePrefix)NetworkScan_Report_$($script:RunStamp).html"
    TotalHosts                = 0
    ScannedHosts              = 0
    LiveHosts                 = 0
    TotalOpenPorts            = 0
    ProcessId                 = $PID
    EnablePerformanceCounters = $true
    MemoryMonitor             = $null
    MemoryTimer               = $null
    PerformanceProfiler       = $null
    ArpReason                 = $null    # why the active ARP check is missing or partial
    ConflictEvents            = @()
}

# Common service ports mapping (expanded)
$Global:ServicePorts = @{
    21    = "FTP"
    22    = "SSH"
    23    = "Telnet"
    25    = "SMTP"
    53    = "DNS"
    67    = "DHCP"
    69    = "TFTP"
    80    = "HTTP"
    110   = "POP3"
    123   = "NTP"
    135   = "RPC"
    137   = "NetBIOS-NS"
    139   = "NetBIOS"
    143   = "IMAP"
    161   = "SNMP"
    162   = "SNMP-Trap"
    389   = "LDAP"
    443   = "HTTPS"
    445   = "SMB"
    465   = "SMTPS"
    500   = "IKE/IPSec"
    587   = "SMTP-Submission"
    636   = "LDAPS"
    993   = "IMAPS"
    995   = "POP3S"
    1433  = "SQL Server"
    1521  = "Oracle DB"
    1723  = "PPTP VPN"
    2049  = "NFS"
    3000  = "HTTP-Dev"
    3128  = "Squid Proxy"
    3306  = "MySQL"
    3389  = "RDP"
    4444  = "Metasploit"
    4848  = "GlassFish Admin"
    5000  = "HTTP-Alt"
    5001  = "HTTPS-Alt"
    5432  = "PostgreSQL"
    5800  = "VNC-Web"
    5900  = "VNC"
    5985  = "WinRM HTTP"
    5986  = "WinRM HTTPS"
    6000  = "X11"
    6379  = "Redis"
    6443  = "Kubernetes API"
    7001  = "WebLogic"
    8000  = "HTTP-Alt2"
    8008  = "HTTP-Alt3"
    8009  = "AJP"
    8080  = "HTTP-Proxy"
    8161  = "ActiveMQ Web"
    8180  = "HTTP-Alt4"
    8443  = "HTTPS-Alt"
    8888  = "Jupyter/HTTP"
    9000  = "PHP-FPM/SonarQube"
    9090  = "Prometheus/Cockpit"
    9100  = "Printer/JetDirect"
    9101  = "Bacula File Daemon"
    9200  = "Elasticsearch"
    9300  = "Elasticsearch Transport"
    9418  = "Git"
    9999  = "HTTP-Alt5"
    10000 = "Webmin"
    11211 = "Memcached"
    15672 = "RabbitMQ Management"
    27017 = "MongoDB"
    37777 = "Dahua DVR/NVR"
    61616 = "ActiveMQ"
}

# Host discovery methods
enum DiscoveryMethod {
    ICMP
    TCP
    Both
    Aggressive
}

# Host status enumeration
enum HostStatus {
    Unknown
    Alive
    NotResponding
    Filtered
    Unreachable
    TimedOut
}

# Log levels
enum LogLevel {
    INFO
    WARNING
    ERROR
    DEBUG
}

function ConvertTo-NormalizedMAC {
    <#
    .SYNOPSIS
        Normalize MAC addresses to uppercase colon-separated format
    #>
    [CmdletBinding()]
    param(
        [Parameter()]
        [AllowNull()]
        [string]$MACAddress
    )

    if ([string]::IsNullOrWhiteSpace($MACAddress)) {
        return $null
    }

    $clean = ($MACAddress.Trim() -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
    if ($clean.Length -ne 12) {
        return $null
    }

    # Placeholder/broadcast addresses (incomplete or stale neighbor entries) are not real devices
    if ($clean -eq '000000000000' -or $clean -eq 'FFFFFFFFFFFF') {
        return $null
    }

    $pairs = for ($i = 0; $i -lt $clean.Length; $i += 2) {
        $clean.Substring($i, 2)
    }

    return ($pairs -join ':')
}

function Get-NetworkAnomalySummary {
    <#
    .SYNOPSIS
        Build reusable MAC/IP anomaly maps from scan results
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [array]$Results
    )

    $macToIPs = [ordered]@{}
    $ipToMACs = [ordered]@{}

    foreach ($result in $Results) {
        if (-not $result) {
            continue
        }

        $ipAddress = $result.IPAddress
        if ([string]::IsNullOrWhiteSpace($ipAddress)) {
            continue
        }

        $normalizedMacs = @()
        if ($result.ObservedMACs) {
            $normalizedMacs = @(
                $result.ObservedMACs |
                ForEach-Object { ConvertTo-NormalizedMAC -MACAddress $_ } |
                Where-Object { -not [string]::IsNullOrWhiteSpace($_) } |
                Sort-Object -Unique
            )
        }
        elseif ($result.MACAddress) {
            $normalized = ConvertTo-NormalizedMAC -MACAddress $result.MACAddress
            if ($normalized) {
                $normalizedMacs = @($normalized)
            }
        }

        if (-not $ipToMACs.Contains($ipAddress)) {
            $ipToMACs[$ipAddress] = [System.Collections.Generic.List[string]]::new()
        }

        foreach ($mac in $normalizedMacs) {
            if (-not $macToIPs.Contains($mac)) {
                $macToIPs[$mac] = [System.Collections.Generic.List[string]]::new()
            }

            if ($ipAddress -notin $macToIPs[$mac]) {
                $macToIPs[$mac].Add($ipAddress)
            }

            if ($mac -notin $ipToMACs[$ipAddress]) {
                $ipToMACs[$ipAddress].Add($mac)
            }
        }
    }

    return [PSCustomObject]@{
        MacToIPs         = $macToIPs
        IPToMACs         = $ipToMACs
        MultiIPDevices   = @($macToIPs.GetEnumerator() | Where-Object { $_.Value.Count -gt 1 } | Sort-Object Key)
        DuplicateIPHosts = @($ipToMACs.GetEnumerator() | Where-Object { $_.Value.Count -gt 1 } | Sort-Object Key)
    }
}

#endregion


#region 2. CORE INFRASTRUCTURE
<#
================================================================================
                          REGION 2: CORE INFRASTRUCTURE MAP
================================================================================

This region provides the foundational building blocks for the script, including:

1. Logging System
   - Write-Log
   - Initialize-LoggingSystem

2. Performance Monitoring
   - Start-PerformanceMonitoring
   - Stop-PerformanceMonitoring

3. Error Handling
   - Invoke-ErrorHandler

4. System Diagnostics
   - Test-SystemInformation

Each function is designed to be reusable and robust, supporting the main scanning engine and all other script regions.

Quick Reference:
    Write-Log                # Centralized logging with color and file output
    Initialize-LoggingSystem # Prepares log files and headers
    Start-PerformanceMonitoring / Stop-PerformanceMonitoring # Memory and resource monitoring
    Invoke-ErrorHandler      # Consistent error handling and logging
    Test-SystemInformation   # Diagnostic and system info gathering

================================================================================
#>

function Write-Log {
    <#
    .SYNOPSIS
        Centralized logging function with multiple output options
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Message,
        
        [Parameter()]
        [LogLevel]$Level = [LogLevel]::INFO,
        
        [Parameter()]
        [switch]$NoConsole,
        
        [Parameter()]
        [switch]$NoFile
    )
    
    try {
        $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
        $logEntry = "[$timestamp] [$Level] $Message"
        
        # Console output with color coding
        if (-not $NoConsole) {
            switch ($Level) {
                ([LogLevel]::ERROR) { Write-Host $logEntry -ForegroundColor Red }
                ([LogLevel]::WARNING) { Write-Host $logEntry -ForegroundColor Yellow }
                ([LogLevel]::DEBUG) { 
                    if ($VerboseOutput) { Write-Host $logEntry -ForegroundColor Cyan }
                }
                default { Write-Host $logEntry -ForegroundColor White }
            }
        }
        
        # File output
        if (-not $NoFile -and $Global:ScriptConfig.LogFile) {
            Add-Content -Path $Global:ScriptConfig.LogFile -Value $logEntry -ErrorAction SilentlyContinue
        }
    }
    catch {
        Write-Warning "Logging failed: $($_.Exception.Message)"
    }
}

function Initialize-LoggingSystem {
    <#
    .SYNOPSIS
        Initialize the logging system and create log files
    #>
    [CmdletBinding()]
    param()
    
    try {
        # Ensure output directory exists
        if (-not (Test-Path $OutputPath)) {
            New-Item -Path $OutputPath -ItemType Directory -Force | Out-Null
        }
        
        # Initialize log file
        $logHeader = @"
================================================================================
Network Scanner Log File
Started: $(Get-Date)
User: $env:USERNAME
Computer: $env:COMPUTERNAME
PowerShell Version: $($PSVersionTable.PSVersion)
================================================================================

"@
        # Preserve anything logged before initialization (e.g. interactive setup) below the header
        $earlyEntries = $null
        if (Test-Path -Path $Global:ScriptConfig.LogFile) {
            $earlyEntries = Get-Content -Path $Global:ScriptConfig.LogFile -Raw -ErrorAction SilentlyContinue
        }
        Set-Content -Path $Global:ScriptConfig.LogFile -Value $logHeader
        if ($earlyEntries) {
            Add-Content -Path $Global:ScriptConfig.LogFile -Value $earlyEntries.TrimEnd()
        }
        Write-Log "Logging system initialized. Log file: $($Global:ScriptConfig.LogFile)"
    }
    catch {
        Write-Warning "Failed to initialize logging system: $($_.Exception.Message)"
    }
}

function Start-PerformanceMonitoring {
    <#
    .SYNOPSIS
        Start memory and performance monitoring
    #>
    [CmdletBinding()]
    param(
        [Parameter()]
        [int]$MemoryLimitMB = 4096
    )
    
    try {
        if (-not $Global:ScriptConfig.EnablePerformanceCounters) { 
            Write-Log "Performance monitoring disabled" -Level ([LogLevel]::DEBUG)
            return 
        }
        
        # Create and configure the timer
        $timer = New-Object System.Timers.Timer
        $timer.Interval = 5000  # 5 seconds
        $timer.AutoReset = $true
        
        # Capture PID into a local variable before registering the event
        # ($using: is NOT valid in Register-ObjectEvent action blocks)
        $capturedPID = $Global:ScriptConfig.ProcessId

        # Register the event handler
        # Shared (by reference) with the event action so the peak can be read back afterwards
        $Global:ScriptConfig.MemoryStats = [hashtable]::Synchronized(@{ PID = $capturedPID; Limit = $MemoryLimitMB; PeakMB = 0 })
        $Global:ScriptConfig.MemoryMonitor = Register-ObjectEvent -InputObject $timer -EventName Elapsed -MessageData $Global:ScriptConfig.MemoryStats -Action {
            try {
                $data = $Event.MessageData
                $process = Get-Process -Id $data.PID -ErrorAction SilentlyContinue
                if ($process) {
                    $memoryUsageMB = [math]::Round($process.WorkingSet64 / 1MB, 2)
                    if ($memoryUsageMB -gt $data.PeakMB) { $data.PeakMB = $memoryUsageMB }
                    $memoryLimit = $data.Limit

                    if ($memoryUsageMB -gt $memoryLimit) {
                        Write-Warning "Memory usage (${memoryUsageMB}MB) exceeds limit (${memoryLimit}MB)"

                        # Trigger garbage collection
                        [System.GC]::Collect()
                        [System.GC]::WaitForPendingFinalizers()
                        [System.GC]::Collect()

                        Write-Host "[$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')] [WARNING] Forced garbage collection due to high memory usage: ${memoryUsageMB}MB"
                    }
                }
            }
            catch {
                Write-Host "[$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')] [ERROR] Memory monitoring error: $($_.Exception.Message)"
            }
        }
        
        # Store the timer reference
        $Global:ScriptConfig.MemoryTimer = $timer
        
        # Start the timer
        $timer.Enabled = $true
        $timer.Start()
        
        Write-Log "Performance monitoring started with memory limit: $MemoryLimitMB MB" -Level ([LogLevel]::INFO)
    }
    catch {
        Write-Log "Failed to start performance monitoring: $($_.Exception.Message)" -Level ([LogLevel]::ERROR)
    }
}

function Stop-PerformanceMonitoring {
    <#
    .SYNOPSIS
        Stop performance monitoring and clean up resources
    #>
    [CmdletBinding()]
    param()
    
    try {
        if ($Global:ScriptConfig.MemoryMonitor) {
            # Stop and dispose of the timer
            if ($Global:ScriptConfig.MemoryTimer) {
                $Global:ScriptConfig.MemoryTimer.Stop()
                $Global:ScriptConfig.MemoryTimer.Dispose()
                $Global:ScriptConfig.MemoryTimer = $null
            }
            
            # Unregister the event
            Unregister-Event -SourceIdentifier $Global:ScriptConfig.MemoryMonitor.Name -ErrorAction SilentlyContinue
            $Global:ScriptConfig.MemoryMonitor = $null
            
            if ($Global:ScriptConfig.MemoryStats) {
                Write-Log "Peak scanner memory (working set): $($Global:ScriptConfig.MemoryStats.PeakMB) MB of $($Global:ScriptConfig.MemoryStats.Limit) MB limit" -Level ([LogLevel]::INFO)
            }
            Write-Log "Performance monitoring stopped" -Level ([LogLevel]::INFO)
        }
    }
    catch {
        Write-Log "Error stopping performance monitoring: $($_.Exception.Message)" -Level ([LogLevel]::WARNING)
    }
}

function Invoke-ErrorHandler {
    <#
    .SYNOPSIS
        Centralized error handling function
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Operation,
        
        [Parameter(Mandatory = $true)]
        [System.Management.Automation.ErrorRecord]$ErrorRecord,
        
        [Parameter()]
        [switch]$Fatal
    )
    
    $errorMessage = "Operation '$Operation' failed: $($ErrorRecord.Exception.Message)"
    
    if ($ErrorRecord.Exception.InnerException) {
        $errorMessage += " Inner Exception: $($ErrorRecord.Exception.InnerException.Message)"
    }
    
    Write-Log $errorMessage -Level ([LogLevel]::ERROR)
    
    if ($VerboseOutput) {
        Write-Log "Stack Trace: $($ErrorRecord.ScriptStackTrace)" -Level ([LogLevel]::DEBUG)
    }
    
    if ($Fatal) {
        Write-Log "Fatal error encountered. Stopping execution." -Level ([LogLevel]::ERROR)
        Stop-PerformanceMonitoring
        exit 1
    }
}

function Test-SystemInformation {
    <#
    .SYNOPSIS
        Diagnostic function to test various methods of gathering system information
    #>
    [CmdletBinding()]
    param()
    
    Write-Log "=== System Information Diagnostic ===" -Level ([LogLevel]::INFO)
    
    # Test Method 1: CIM
    try {
        $cpu = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
        $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
        
        Write-Log "CIM Method: SUCCESS" -Level ([LogLevel]::INFO)
        Write-Log "  - CPU Cores: $($cpu.NumberOfLogicalProcessors)" -Level ([LogLevel]::INFO)
        Write-Log "  - Free Memory: $([math]::Round($os.FreePhysicalMemory / 1024))MB" -Level ([LogLevel]::INFO)
        Write-Log "  - Total Memory: $([math]::Round($os.TotalVisibleMemorySize / 1024))MB" -Level ([LogLevel]::INFO)
    }
    catch {
        Write-Log "CIM Method: FAILED - $($_.Exception.Message)" -Level ([LogLevel]::WARNING)
    }

    # Test Method 2: WMI (Windows PowerShell 5.1 only - Get-WmiObject was removed in PowerShell 6+)
    if (Get-Command -Name Get-WmiObject -ErrorAction SilentlyContinue) {
        try {
            $cpu = Get-WmiObject -Class Win32_ComputerSystem -ErrorAction Stop
            $os = Get-WmiObject -Class Win32_OperatingSystem -ErrorAction Stop

            Write-Log "WMI Method: SUCCESS" -Level ([LogLevel]::INFO)
            Write-Log "  - CPU Cores: $($cpu.NumberOfLogicalProcessors)" -Level ([LogLevel]::INFO)
            Write-Log "  - Free Memory: $([math]::Round($os.FreePhysicalMemory / 1024))MB" -Level ([LogLevel]::INFO)
            Write-Log "  - Total Memory: $([math]::Round($os.TotalVisibleMemorySize / 1024))MB" -Level ([LogLevel]::INFO)
        }
        catch {
            Write-Log "WMI Method: FAILED - $($_.Exception.Message)" -Level ([LogLevel]::WARNING)
        }
    }
    else {
        Write-Log "WMI Method: SKIPPED (Get-WmiObject not available in this PowerShell version)" -Level ([LogLevel]::DEBUG)
    }
    
    # Test Method 3: Environment Variables
    try {
        $cores = [int]$env:NUMBER_OF_PROCESSORS
        $memoryBytes = [System.GC]::GetTotalMemory($false)
        
        Write-Log "Environment Method: SUCCESS" -Level ([LogLevel]::INFO)
        Write-Log "  - CPU Cores: $cores" -Level ([LogLevel]::INFO)
        Write-Log "  - Current Process Memory: $([math]::Round($memoryBytes / 1MB))MB" -Level ([LogLevel]::INFO)
        
        # Try to get total system memory
        try {
            $computerInfo = Get-ComputerInfo -Property TotalPhysicalMemory -ErrorAction Stop
            Write-Log "  - Total System Memory: $([math]::Round($computerInfo.TotalPhysicalMemory / 1MB))MB" -Level ([LogLevel]::INFO)
        }
        catch {
            Write-Log "  - Could not determine total system memory" -Level ([LogLevel]::DEBUG)
        }
    }
    catch {
        Write-Log "Environment Method: FAILED - $($_.Exception.Message)" -Level ([LogLevel]::WARNING)
    }
    
    # Test enhanced thread calculation for different scenarios
    Write-Log "=== Thread Calculation Tests ===" -Level ([LogLevel]::INFO)
    
    $testScenarios = @(
        @{ Targets = 100; Description = "Small scan (100 hosts)" },
        @{ Targets = 500; Description = "Medium scan (500 hosts)" },
        @{ Targets = 1022; Description = "Current scan size (1022 hosts)" },
        @{ Targets = 2000; Description = "Large scan (2000 hosts)" },
        @{ Targets = 5000; Description = "Massive scan (5000 hosts)" }
    )
    
    foreach ($scenario in $testScenarios) {
        $threads = Get-OptimalThreadCount -TotalTargets $scenario.Targets -Quiet
        Write-Log "  - $($scenario.Description): $threads threads" -Level ([LogLevel]::INFO)
    }
    
    Write-Log "=== End System Information Diagnostic ===" -Level ([LogLevel]::INFO)
}

#endregion

#region 2.5. INTERACTIVE FUNCTIONS

function Get-LocalNetworkRange {
    <#
    .SYNOPSIS
        Auto-detect the local network range from the active network adapter
    #>
    [CmdletBinding()]
    param()
    
    try {
        Write-Log "Auto-detecting local network range from active network adapter..." -Level ([LogLevel]::INFO)
        
        # Get active network adapters with IP addresses
        $activeAdapters = Get-NetAdapter | Where-Object { $_.Status -eq "Up" -and $_.Virtual -eq $false }

        # Prefer the adapter that carries the default route
        $routeOrder = @(Get-NetRoute -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue |
            Sort-Object { $_.RouteMetric + $_.InterfaceMetric } | ForEach-Object { $_.InterfaceIndex })
        $activeAdapters = @($activeAdapters | Sort-Object {
                $position = [array]::IndexOf($routeOrder, $_.InterfaceIndex)
                if ($position -lt 0) { [int]::MaxValue } else { $position }
            })
        
        foreach ($adapter in $activeAdapters) {
            try {
                # Get IP configuration for this adapter
                $ipConfig = Get-NetIPAddress -InterfaceIndex $adapter.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | 
                Where-Object { $_.IPAddress -notlike "127.*" -and $_.IPAddress -notlike "169.254.*" -and $_.PrefixLength -ge 8 -and $_.PrefixLength -le 30 }
                
                if ($ipConfig) {
                    foreach ($config in $ipConfig) {
                        $ipAddress = $config.IPAddress
                        $prefixLength = $config.PrefixLength
                        
                        # Calculate network address
                        $ipBytes = [System.Net.IPAddress]::Parse($ipAddress).GetAddressBytes()
                        [Array]::Reverse($ipBytes)
                        $ipInt = [System.BitConverter]::ToUInt32($ipBytes, 0)
                        
                        # Create subnet mask
                        $maskInt = [UInt32]([Math]::Pow(2, 32) - [Math]::Pow(2, 32 - $prefixLength))
                        $networkInt = $ipInt -band $maskInt
                        
                        # Convert back to IP
                        $networkBytes = [System.BitConverter]::GetBytes($networkInt)
                        [Array]::Reverse($networkBytes)
                        $networkIP = [System.Net.IPAddress]::new($networkBytes)
                        
                        $networkRange = "$($networkIP.ToString())/$prefixLength"
                        
                        Write-Log "Detected network range: $networkRange (Adapter: $($adapter.Name))" -Level ([LogLevel]::INFO)
                        return $networkRange
                    }
                }
            }
            catch {
                Write-Log "Failed to get IP configuration for adapter $($adapter.Name): $($_.Exception.Message)" -Level ([LogLevel]::WARNING)
                continue
            }
        }
        
        # Fallback: try to detect from default gateway
        try {
            $defaultRoute = Get-NetRoute -DestinationPrefix "0.0.0.0/0" -ErrorAction Stop | Sort-Object RouteMetric | Select-Object -First 1
            if ($defaultRoute) {
                $gatewayIP = $defaultRoute.NextHop
                
                # Assume /24 network for common home/office networks
                $gatewayBytes = [System.Net.IPAddress]::Parse($gatewayIP).GetAddressBytes()
                $gatewayBytes[3] = 0  # Set host portion to 0
                $networkIP = [System.Net.IPAddress]::new($gatewayBytes)
                $networkRange = "$($networkIP.ToString())/24"
                
                Write-Log "Fallback detection using default gateway: $networkRange" -Level ([LogLevel]::INFO)
                return $networkRange
            }
        }
        catch {
            Write-Log "Failed to detect network range from default gateway: $($_.Exception.Message)" -Level ([LogLevel]::WARNING)
        }
        
        # Final fallback
        Write-Log "Unable to auto-detect network range, using fallback: 192.168.1.0/24" -Level ([LogLevel]::WARNING)
        return "192.168.1.0/24"
    }
    catch {
        Write-Log "Error in network range auto-detection: $($_.Exception.Message)" -Level ([LogLevel]::ERROR)
        return "192.168.1.0/24"
    }
}

function Get-UserInput {
    <#
    .SYNOPSIS
        Get user input with a prompt and default value
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Prompt,
        
        [Parameter()]
        [string]$DefaultValue = "",
        
        [Parameter()]
        [switch]$IsYesNo = $false,
        
        [Parameter()]
        [string]$DefaultYesNo = "Y"
    )
    
    try {
        if ($IsYesNo) {
            $fullPrompt = "$Prompt [Y/N] (default: $DefaultYesNo): "
            Write-Host $fullPrompt -ForegroundColor Yellow -NoNewline
            $userInput = Read-Host
            
            if ([string]::IsNullOrWhiteSpace($userInput)) {
                $userInput = $DefaultYesNo
            }
            
            return $userInput.ToUpper().StartsWith("Y")
        }
        else {
            if ($DefaultValue) {
                $fullPrompt = "$Prompt (default: $DefaultValue): "
            }
            else {
                $fullPrompt = "${Prompt}: "
            }
            
            Write-Host $fullPrompt -ForegroundColor Yellow -NoNewline
            $userInput = Read-Host
            
            if ([string]::IsNullOrWhiteSpace($userInput) -and $DefaultValue) {
                return $DefaultValue
            }
            
            return $userInput
        }
    }
    catch {
        Write-Log "Error getting user input: $($_.Exception.Message)" -Level ([LogLevel]::ERROR)
        if ($IsYesNo) {
            return $DefaultYesNo.ToUpper().StartsWith("Y")
        }
        else {
            return $DefaultValue
        }
    }
}

function Initialize-InteractiveSession {
    <#
    .SYNOPSIS
        Handle interactive prompts and parameter setup
    #>
    [CmdletBinding()]
    param()
    
    try {
        Write-Host "`n" -NoNewline
        Write-Host "================================================================================================" -ForegroundColor Cyan
        Write-Host "                          Enhanced Network Scanner v2.3 - Interactive Setup" -ForegroundColor White
        Write-Host "================================================================================================" -ForegroundColor Cyan
        Write-Host ""
        
        # 1. Network Range Input
        if ([string]::IsNullOrWhiteSpace($script:NetworkRange)) {
            $autoDetectedRange = Get-LocalNetworkRange
            $networkInput = Get-UserInput -Prompt "Enter network range to scan (CIDR notation)" -DefaultValue $autoDetectedRange
            
            # Validate network range format (must be valid CIDR /8-/30 with octets 0-255)
            $validRange = $false
            if ($networkInput -match '^(\d{1,3}\.){3}\d{1,3}\/(\d{1,2})$') {
                $cidr = [int]$Matches[2]
                $octets = $networkInput.Split('/')[0].Split('.')
                $validOctets = ($octets | Where-Object { [int]$_ -gt 255 }).Count -eq 0
                $validRange = ($cidr -ge 8 -and $cidr -le 30 -and $validOctets)
            }
            if ($validRange) {
                $script:NetworkRange = $networkInput
                Write-Host "✓ Network range set to: $script:NetworkRange" -ForegroundColor Green
            }
            else {
                Write-Host "✗ Invalid network range (must be valid CIDR /8-/30 with octets 0-255). Using auto-detected: $autoDetectedRange" -ForegroundColor Red
                $script:NetworkRange = $autoDetectedRange
            }
        }
        else {
            Write-Host "✓ Network range provided: $script:NetworkRange" -ForegroundColor Green
        }
        
        # Generate and display host list preview
        Write-Host "`nGenerating host list..." -ForegroundColor Cyan
        $hostList = Get-NetworkHosts -NetworkRange $script:NetworkRange
        Write-Host "✓ Generated ordered host list: $($hostList.Count) hosts" -ForegroundColor Green
        
        # Show first few and last few hosts for confirmation
        if ($hostList.Count -le 10) {
            Write-Host "  Hosts to scan: $($hostList -join ', ')" -ForegroundColor Gray
        }
        else {
            $preview = $hostList[0..4] + @("...") + $hostList[-5..-1]
            Write-Host "  Hosts to scan: $($preview -join ', ')" -ForegroundColor Gray
        }
        
        # 2. Port Scanning Option
        Write-Host ""
        $enablePortScan = Get-UserInput -Prompt "Perform port scanning on responding hosts?" -IsYesNo -DefaultYesNo "Y"
        if ($enablePortScan) {
            Write-Host "✓ Port scanning enabled for responding hosts" -ForegroundColor Green
            $script:EnablePortScanning = $true
        }
        else {
            Write-Host "✗ Port scanning disabled" -ForegroundColor Yellow
            $script:EnablePortScanning = $false
        }
        
        # 3. Service Detection and Banner Grabbing Option
        if ($script:EnablePortScanning) {
            $enableServiceDetection = Get-UserInput -Prompt "Perform service detection and banner grabbing?" -IsYesNo -DefaultYesNo "Y"
            if ($enableServiceDetection) {
                Write-Host "✓ Service detection and banner grabbing enabled" -ForegroundColor Green
                $script:EnableServiceDetection = $true
            }
            else {
                Write-Host "✗ Service detection and banner grabbing disabled" -ForegroundColor Yellow
                $script:EnableServiceDetection = $false
            }
        }
        else {
            $script:EnableServiceDetection = $false
            Write-Host "✗ Service detection disabled (requires port scanning)" -ForegroundColor Gray
        }
        
        # Summary
        Write-Host "`n" -NoNewline
        Write-Host "================================================================================================" -ForegroundColor Cyan
        Write-Host "                                    SCAN CONFIGURATION SUMMARY" -ForegroundColor White
        Write-Host "================================================================================================" -ForegroundColor Cyan
        Write-Host "Network Range:           $script:NetworkRange" -ForegroundColor White
        Write-Host "Total Hosts:             $($hostList.Count)" -ForegroundColor White
        Write-Host "Port Scanning:           $(if ($script:EnablePortScanning) { 'Enabled' } else { 'Disabled' })" -ForegroundColor $(if ($script:EnablePortScanning) { 'Green' } else { 'Yellow' })
        Write-Host "Service Detection:       $(if ($script:EnableServiceDetection) { 'Enabled' } else { 'Disabled' })" -ForegroundColor $(if ($script:EnableServiceDetection) { 'Green' } else { 'Yellow' })
        Write-Host "Ports to Scan:           $($Ports -join ', ')" -ForegroundColor White
        Write-Host "Discovery Method:        $Discovery" -ForegroundColor White
        Write-Host "Output Directory:        $OutputPath" -ForegroundColor White
        Write-Host "================================================================================================" -ForegroundColor Cyan
        
        # Final confirmation
        Write-Host ""
        $confirmStart = Get-UserInput -Prompt "Start network scan with above configuration?" -IsYesNo -DefaultYesNo "Y"
        if (-not $confirmStart) {
            Write-Host "✗ Scan cancelled by user" -ForegroundColor Red
            exit 0
        }
        
        Write-Host "✓ Starting network scan..." -ForegroundColor Green
        Write-Host ""
        
        return $hostList
    }
    catch {
        Write-Log "Error in interactive session: $($_.Exception.Message)" -Level ([LogLevel]::ERROR)
        throw
    }
}

#endregion

#region 3. NETWORK SCANNING ENGINE

function Get-NetworkHosts {
    <#
    .SYNOPSIS
        Generate list of IP addresses from network range
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$NetworkRange
    )
    
    try {
        Write-Log "Generating host list for network range: $NetworkRange" -Level ([LogLevel]::INFO)
        
        $parts = $NetworkRange.Split('/')
        $network = $parts[0]
        $cidr = [int]$parts[1]
        
        $networkBytes = [System.Net.IPAddress]::Parse($network).GetAddressBytes()
        [Array]::Reverse($networkBytes)
        $networkInt = [System.BitConverter]::ToUInt32($networkBytes, 0)

        # Align to the real network address (e.g. 192.168.1.50/24 -> 192.168.1.0/24)
        $maskInt = [uint32](([uint64]4294967295 -shl (32 - $cidr)) -band [uint64]4294967295)
        $alignedInt = [uint32]($networkInt -band $maskInt)
        if ($alignedInt -ne $networkInt) {
            $alignedBytes = [System.BitConverter]::GetBytes($alignedInt)
            [Array]::Reverse($alignedBytes)
            $alignedIP = [System.Net.IPAddress]::new($alignedBytes).ToString()
            Write-Log "Network address $network is not aligned to /$cidr - using $alignedIP/$cidr" -Level ([LogLevel]::WARNING)
            $networkInt = $alignedInt
        }

        $hostBits = 32 - $cidr
        $hostCount = [Math]::Pow(2, $hostBits) - 2  # Exclude network and broadcast

        if ($hostCount -gt 65534) {
            Write-Log "Large scan range: $hostCount hosts ($NetworkRange). This may take a very long time and use significant memory. Consider using a more specific CIDR range." -Level ([LogLevel]::WARNING)
        }

        $hosts = [System.Collections.Generic.List[string]]::new()
        for ($i = 1; $i -le $hostCount; $i++) {
            $hostInt = $networkInt + $i
            $hostBytes = [System.BitConverter]::GetBytes($hostInt)
            [Array]::Reverse($hostBytes)
            $hostIP = [System.Net.IPAddress]::new($hostBytes)
            $hosts.Add($hostIP.ToString())
        }
        
        $Global:ScriptConfig.TotalHosts = $hosts.Count
        Write-Log "Generated $($hosts.Count) host addresses for scanning" -Level ([LogLevel]::INFO)
        
        return $hosts.ToArray()
    }
    catch {
        Invoke-ErrorHandler -Operation "Generate Network Hosts" -ErrorRecord $_ -Fatal
    }
}

#endregion

#region 3.5. ARP CONFLICT SURVEY
<#
The Windows neighbor cache keeps a single MAC per IP and adapter, so it cannot show two devices
answering for the same address. This region sends ARP requests through Npcap and records EVERY
reply. It only reads what devices announce; it never sends replies on behalf of another host.
#>

function Initialize-ArpEngine {
    <#
    .SYNOPSIS
        Load Npcap and compile the ARP helper. Returns $null on success, otherwise the reason it is unavailable
    #>
    [CmdletBinding()]
    param()

    try {
        if (-not ('NetScanArp.Engine' -as [type])) {
            Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace NetScanArp
{
    public static class Engine
    {
        [DllImport("kernel32", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern IntPtr LoadLibraryEx(string path, IntPtr reserved, uint flags);

        const string Lib = "wpcap.dll";
        [DllImport(Lib, CallingConvention = CallingConvention.Cdecl, CharSet = CharSet.Ansi)]
        static extern IntPtr pcap_open_live(string device, int snaplen, int promisc, int timeoutMs, StringBuilder err);
        [DllImport(Lib, CallingConvention = CallingConvention.Cdecl)]
        static extern void pcap_close(IntPtr p);
        [DllImport(Lib, CallingConvention = CallingConvention.Cdecl)]
        static extern int pcap_sendpacket(IntPtr p, byte[] buf, int size);
        [DllImport(Lib, CallingConvention = CallingConvention.Cdecl)]
        static extern int pcap_next_ex(IntPtr p, out IntPtr header, out IntPtr data);
        [DllImport(Lib, CallingConvention = CallingConvention.Cdecl, CharSet = CharSet.Ansi)]
        static extern int pcap_compile(IntPtr p, ref BpfProgram prog, string filter, int optimize, uint mask);
        [DllImport(Lib, CallingConvention = CallingConvention.Cdecl)]
        static extern int pcap_setfilter(IntPtr p, ref BpfProgram prog);
        [DllImport(Lib, CallingConvention = CallingConvention.Cdecl)]
        static extern void pcap_freecode(ref BpfProgram prog);

        [StructLayout(LayoutKind.Sequential)]
        struct BpfProgram { public uint Length; public IntPtr Instructions; }

        public static void Load()
        {
            string path = Path.Combine(Environment.SystemDirectory, "Npcap\\wpcap.dll");
            if (!File.Exists(path)) throw new FileNotFoundException("Npcap is not installed (https://npcap.com)");
            // 8 = LOAD_WITH_ALTERED_SEARCH_PATH, so Packet.dll is found next to wpcap.dll
            if (LoadLibraryEx(path, IntPtr.Zero, 8) == IntPtr.Zero)
                throw new InvalidOperationException("Npcap could not be loaded (error " + Marshal.GetLastWin32Error() + ")");
        }

        // Record the sender IP/MAC announced by an ARP frame. Returns false if the frame is not relevant.
        public static bool Record(byte[] f, HashSet<string> wanted, Dictionary<string, List<string>> seen)
        {
            if (f.Length < 42 || f[12] != 0x08 || f[13] != 0x06) return false;
            if (f[14] != 0 || f[15] != 1 || f[16] != 0x08 || f[17] != 0 || f[18] != 6 || f[19] != 4) return false;
            string ip = f[28] + "." + f[29] + "." + f[30] + "." + f[31];
            if (!wanted.Contains(ip)) return false;
            string mac = BitConverter.ToString(f, 22, 6).Replace('-', ':');
            if (mac == "00:00:00:00:00:00" || mac == "FF:FF:FF:FF:FF:FF") return false;
            List<string> macs;
            if (!seen.TryGetValue(ip, out macs)) { macs = new List<string>(); seen[ip] = macs; }
            if (!macs.Contains(mac)) macs.Add(mac);
            return true;
        }

        public static byte[] BuildRequest(byte[] srcMac, string srcIp, string target)
        {
            byte[] f = new byte[60];
            for (int i = 0; i < 6; i++) f[i] = 0xFF;
            Buffer.BlockCopy(srcMac, 0, f, 6, 6);
            f[12] = 0x08; f[13] = 0x06; f[15] = 1; f[16] = 0x08; f[18] = 6; f[19] = 4; f[21] = 1;
            Buffer.BlockCopy(srcMac, 0, f, 22, 6);
            Buffer.BlockCopy(IPAddress.Parse(srcIp).GetAddressBytes(), 0, f, 28, 4);
            Buffer.BlockCopy(IPAddress.Parse(target).GetAddressBytes(), 0, f, 38, 4);
            return f;
        }

        static IntPtr Open(string device)
        {
            StringBuilder err = new StringBuilder(512);
            IntPtr h = pcap_open_live(device, 128, 0, 20, err);
            if (h == IntPtr.Zero) throw new InvalidOperationException("Cannot open adapter: " + err);
            return h;
        }

        // "sent" receives every target that at least one request was really sent to
        public static Dictionary<string, List<string>> Sweep(string device, byte[] srcMac, string srcIp,
            string[] ownIps, string[] targets, int rounds, int lingerMs, HashSet<string> sent)
        {
            HashSet<string> wanted = new HashSet<string>(targets);
            HashSet<string> own = new HashSet<string>(ownIps);
            Dictionary<string, List<string>> seen = new Dictionary<string, List<string>>();
            IntPtr rx = Open(device);
            IntPtr tx = IntPtr.Zero;
            Thread reader = null;
            bool[] stop = new bool[1];
            string[] readError = new string[1];
            try
            {
                tx = Open(device);
                BpfProgram prog = new BpfProgram();
                if (pcap_compile(rx, ref prog, "arp", 1, 0) != 0) throw new InvalidOperationException("Cannot compile the ARP filter");
                int set = pcap_setfilter(rx, ref prog);
                pcap_freecode(ref prog);
                if (set != 0) throw new InvalidOperationException("Cannot apply the ARP filter");

                reader = new Thread(delegate()
                {
                    try
                    {
                        while (!Volatile.Read(ref stop[0]))
                        {
                            IntPtr h, d;
                            int r = pcap_next_ex(rx, out h, out d);
                            if (r < 0) { readError[0] = "capture stopped (" + r + ")"; break; }
                            if (r == 0) continue;
                            byte[] frame = new byte[Marshal.ReadInt32(h, 8)];
                            Marshal.Copy(d, frame, 0, frame.Length);
                            Record(frame, wanted, seen);
                        }
                    }
                    catch (Exception ex) { readError[0] = ex.Message; }
                });
                reader.IsBackground = true;
                reader.Start();

                for (int round = 0; round < rounds; round++)
                {
                    for (int i = 0; i < targets.Length; i++)
                    {
                        // Own addresses use an ARP probe (sender 0.0.0.0) so another owner will answer
                        byte[] req = BuildRequest(srcMac, own.Contains(targets[i]) ? "0.0.0.0" : srcIp, targets[i]);
                        if (pcap_sendpacket(tx, req, req.Length) == 0) sent.Add(targets[i]);
                        // About 200 requests per second, to stay gentle on switches
                        if (i % 3 == 2) Thread.Sleep(15);
                    }
                    Thread.Sleep(lingerMs);
                }
            }
            finally
            {
                Volatile.Write(ref stop[0], true);
                bool finished = reader == null || reader.Join(5000);
                if (tx != IntPtr.Zero) pcap_close(tx);
                if (finished) pcap_close(rx);
                else readError[0] = "capture did not stop";
            }
            if (readError[0] != null) throw new InvalidOperationException("ARP " + readError[0]);
            return seen;
        }
    }
}
'@
        }
        [NetScanArp.Engine]::Load()
        return $null
    }
    catch {
        $ex = $_.Exception
        while ($ex.InnerException) { $ex = $ex.InnerException }
        return $ex.Message
    }
}

function ConvertTo-IPNumber {
    param([string]$IP)
    $p = $IP.Split('.')
    return [int64]$p[0] * 16777216 + [int64]$p[1] * 65536 + [int64]$p[2] * 256 + [int64]$p[3]
}

function New-ArpSurvey {
    <#
    .SYNOPSIS
        Work out which local adapter reaches each target directly and prepare the ARP survey state
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$HostList,

        [Parameter()]
        [int]$Rounds = 3
    )

    $survey = @{
        Active         = $false
        Reason         = $null
        Rounds         = $Rounds
        Plans          = @()
        InterfaceIndex = @{}    # IP -> adapter index, on-link targets only
        MACs           = @{}    # IP -> list of every MAC that announced it
        Checked        = @{}    # IPs covered by a successful sweep
    }

    try {
        $candidates = @(
            Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop |
            Where-Object { "$($_.AddressState)" -eq 'Preferred' -and $_.PrefixLength -ge 8 -and $_.PrefixLength -le 30 -and $_.IPAddress -notlike '127.*' } |
            ForEach-Object {
                $adapter = Get-NetAdapter -InterfaceIndex $_.InterfaceIndex -ErrorAction SilentlyContinue
                $mac = if ($adapter -and $adapter.Status -eq 'Up') { ConvertTo-NormalizedMAC -MACAddress $adapter.MacAddress }
                if ($mac) {
                    $size = [int64][math]::Pow(2, 32 - $_.PrefixLength)
                    $number = ConvertTo-IPNumber $_.IPAddress
                    $metric = (Get-NetIPInterface -InterfaceIndex $_.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).InterfaceMetric
                    [PSCustomObject]@{
                        IP = $_.IPAddress; Prefix = $_.PrefixLength; Index = $_.InterfaceIndex; Metric = $metric
                        Name = $adapter.Name; Guid = $adapter.InterfaceGuid; MAC = $mac
                        First = $number - ($number % $size); Last = $number - ($number % $size) + $size - 1
                        Targets = [System.Collections.Generic.List[string]]::new()
                    }
                }
            } | Sort-Object @{ Expression = 'Prefix'; Descending = $true }, Metric
        )

        # Each target is checked through one adapter only, so two separate networks that use
        # the same range (e.g. Wi-Fi and Ethernet) are never mixed
        if ($candidates.Count -gt 0) {
            foreach ($ip in $HostList) {
                $number = ConvertTo-IPNumber $ip
                foreach ($c in $candidates) {
                    if ($number -ge $c.First -and $number -le $c.Last) {
                        $c.Targets.Add($ip)
                        $survey.InterfaceIndex[$ip] = $c.Index
                        break
                    }
                }
            }
        }
        $survey.Plans = @($candidates | Where-Object { $_.Targets.Count -gt 0 })

        # This PC never appears in its own neighbor table
        foreach ($c in $candidates) {
            if ($survey.InterfaceIndex[$c.IP] -eq $c.Index) { Add-SurveyMAC -Survey $survey -IP $c.IP -MAC $c.MAC }
        }
    }
    catch {
        $survey.Reason = "local adapters could not be read: $($_.Exception.Message)"
        return $survey
    }

    if ($Rounds -le 0) { $survey.Reason = 'disabled with -ArpRounds 0' }
    elseif ($survey.Plans.Count -eq 0) { $survey.Reason = 'the range is not directly connected to this PC (ARP does not cross routers)' }
    else {
        $survey.Reason = Initialize-ArpEngine
        $survey.Active = -not $survey.Reason
    }
    return $survey
}

function Add-SurveyMAC {
    param($Survey, [string]$IP, [string]$MAC)
    if (-not $Survey.MACs.ContainsKey($IP)) { $Survey.MACs[$IP] = [System.Collections.Generic.List[string]]::new() }
    if (-not $Survey.MACs[$IP].Contains($MAC)) { $Survey.MACs[$IP].Add($MAC) }
}

function Invoke-ArpSweep {
    <#
    .SYNOPSIS
        Send ARP requests to every directly connected target and merge all replies into the survey
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        $Survey,

        [Parameter()]
        [string]$Label = 'ARP check'
    )

    if (-not $Survey.Active) { return }
    foreach ($plan in $Survey.Plans) {
        try {
            $seconds = [math]::Ceiling($plan.Targets.Count / 200 * $Survey.Rounds + $Survey.Rounds)
            Write-Log "${Label}: $($plan.Targets.Count) addresses via $($plan.Name), $($Survey.Rounds) rounds (about $seconds s)" -Level ([LogLevel]::INFO)
            $mac = [byte[]]@($plan.MAC.Split(':') | ForEach-Object { [Convert]::ToByte($_, 16) })
            $ownIPs = [string[]]@($Survey.Plans | Where-Object { $_.Index -eq $plan.Index } | ForEach-Object { $_.IP })
            $sent = [System.Collections.Generic.HashSet[string]]::new()
            $seen = [NetScanArp.Engine]::Sweep("\Device\NPF_$($plan.Guid)", $mac, $plan.IP, $ownIPs, $plan.Targets.ToArray(), $Survey.Rounds, 1000, $sent)
            foreach ($ip in $seen.Keys) {
                foreach ($m in $seen[$ip]) { Add-SurveyMAC -Survey $Survey -IP $ip -MAC $m }
            }
            # Only addresses that were really probed count as checked
            foreach ($ip in $sent) { $Survey.Checked[$ip] = $true }
            $unsent = $plan.Targets.Count - $sent.Count
            if ($unsent -gt 0) {
                $Survey.Reason = "$($plan.Name): ARP requests to $unsent of $($plan.Targets.Count) addresses could not be sent"
                Write-Log "$Label incomplete on $($Survey.Reason)" -Level ([LogLevel]::WARNING)
            }
            Write-Log "${Label}: $($seen.Count) addresses answered" -Level ([LogLevel]::INFO)
        }
        catch {
            $ex = $_.Exception
            while ($ex.InnerException) { $ex = $ex.InnerException }
            $Survey.Reason = "$($plan.Name): $($ex.Message)"
            Write-Log "$Label failed on $($Survey.Reason)" -Level ([LogLevel]::WARNING)
        }
    }
}

function Get-WindowsIPConflictEvent {
    <#
    .SYNOPSIS
        IP conflicts that Windows itself logged for this PC (Tcpip events 4198/4199) inside the scanned range
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$HostList,

        [Parameter()]
        [int]$Days = 7
    )

    try {
        $inRange = [System.Collections.Generic.HashSet[string]]::new($HostList)
        $filter = @{ LogName = 'System'; ProviderName = 'Tcpip'; Id = 4198, 4199; StartTime = (Get-Date).AddDays(-$Days) }
        foreach ($e in @(Get-WinEvent -FilterHashtable $filter -ErrorAction SilentlyContinue)) {
            $values = @($e.Properties | ForEach-Object { "$($_.Value)" })
            $ip = $values | Where-Object { $_ -match '^(\d{1,3}\.){3}\d{1,3}$' } | Select-Object -First 1
            $mac = $values | Where-Object { $_ -match '^([0-9A-Fa-f]{2}-){5}[0-9A-Fa-f]{2}$' } | Select-Object -First 1
            if ($ip -and $inRange.Contains($ip)) {
                [PSCustomObject]@{ Time = $e.TimeCreated; IPAddress = $ip; MACAddress = ConvertTo-NormalizedMAC -MACAddress $mac }
            }
        }
    }
    catch {
        Write-Log "Could not read Windows conflict events: $($_.Exception.Message)" -Level ([LogLevel]::DEBUG)
    }
}

function Get-ConflictCoverage {
    <#
    .SYNOPSIS
        Say how many live hosts were really checked for IP conflicts
    #>
    param([array]$Results)

    $live = @($Results | Where-Object { $_.IsAlive })
    $unchecked = @($live | Where-Object { -not $_.ConflictChecked } | ForEach-Object { $_.IPAddress })
    $text = "$($live.Count - $unchecked.Count) of $($live.Count) live hosts checked for IP conflicts"
    if ($Global:ScriptConfig.ArpReason) { $text += " - active ARP check problem: $($Global:ScriptConfig.ArpReason)" }
    return [PSCustomObject]@{ Live = $live.Count; Unchecked = $unchecked; Complete = ($unchecked.Count -eq 0 -and $live.Count -gt 0); Text = $text }
}

#endregion

#region 4. THREAD MANAGEMENT

function Get-SystemResourceSnapshot {
    <#
    .SYNOPSIS
        Return CPU count, total/free physical memory (MB) and current CPU load (%)
    #>
    [CmdletBinding()]
    param(
        [Parameter()]
        [switch]$IncludeCpuLoad
    )

    $snapshot = [ordered]@{
        LogicalProcessors = [int]$env:NUMBER_OF_PROCESSORS
        TotalMemoryMB     = 0
        FreeMemoryMB      = 0
        CpuLoadPercent    = $null
        Source            = 'Environment'
    }

    try {
        $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
        $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
        $snapshot.LogicalProcessors = [int]$cs.NumberOfLogicalProcessors
        $snapshot.TotalMemoryMB = [math]::Round($os.TotalVisibleMemorySize / 1024)   # KB -> MB
        $snapshot.FreeMemoryMB = [math]::Round($os.FreePhysicalMemory / 1024)        # KB -> MB
        $snapshot.Source = 'CIM'
    }
    catch {
        try {
            $info = Get-ComputerInfo -Property TotalPhysicalMemory -ErrorAction Stop
            $snapshot.TotalMemoryMB = [math]::Round($info.TotalPhysicalMemory / 1MB)
            $snapshot.FreeMemoryMB = [math]::Round($snapshot.TotalMemoryMB * 0.5)     # estimate
        }
        catch { }
    }

    if ($IncludeCpuLoad) {
        try {
            $cpu = Get-CimInstance -ClassName Win32_PerfFormattedData_PerfOS_Processor -Filter "Name='_Total'" -ErrorAction Stop
            $snapshot.CpuLoadPercent = [double]$cpu.PercentProcessorTime
        }
        catch { }
    }

    if ($snapshot.LogicalProcessors -le 0) { $snapshot.LogicalProcessors = 4 }
    if ($snapshot.TotalMemoryMB -le 0) { $snapshot.TotalMemoryMB = 8192 }
    if ($snapshot.FreeMemoryMB -le 0) { $snapshot.FreeMemoryMB = 4096 }

    return [PSCustomObject]$snapshot
}

function Get-ThreadCeiling {
    <#
    .SYNOPSIS
        Upper bound for concurrent host workers on this machine
    .DESCRIPTION
        Host scanning is network-I/O bound: workers spend almost all their time waiting on
        socket timeouts, so the limits are memory and socket count, not CPU.
        Measured cost is ~1.3 MB per idle runspace; 3 MB is used as a safety margin.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [int]$LogicalProcessors,

        [Parameter(Mandatory = $true)]
        [double]$FreeMemoryMB,

        [Parameter(Mandatory = $true)]
        [int]$MemoryLimitMB
    )

    $memoryPerThreadMB = 3
    $memoryBudgetMB = [math]::Min($FreeMemoryMB * 0.5, $MemoryLimitMB * 0.8)
    $memoryCeiling = [math]::Floor($memoryBudgetMB / $memoryPerThreadMB)
    $cpuCeiling = $LogicalProcessors * 128
    return [int][math]::Max(16, [math]::Min(2000, [math]::Min($memoryCeiling, $cpuCeiling)))
}

function Get-OptimalThreadCount {
    <#
    .SYNOPSIS
        Calculate the starting number of concurrent host workers based on system resources
    #>
    [CmdletBinding()]
    param(
        [Parameter()]
        [int]$TotalTargets = 1000,

        [Parameter()]
        [switch]$Quiet
    )

    try {
        $sys = Get-SystemResourceSnapshot
        $ceiling = Get-ThreadCeiling -LogicalProcessors $sys.LogicalProcessors -FreeMemoryMB $sys.FreeMemoryMB -MemoryLimitMB $MemoryLimitMB

        # Start low enough not to saturate the CPU (the adaptive loop can grow up to the ceiling),
        # never more workers than targets, and at least 16.
        $cpuStart = $sys.LogicalProcessors * 16
        $optimalThreads = [int][math]::Min([math]::Min($cpuStart, $ceiling), $TotalTargets)
        $optimalThreads = [int][math]::Max([math]::Min(16, $TotalTargets), $optimalThreads)

        if (-not $Quiet) {
            Write-Log "Thread calculation:" -Level ([LogLevel]::DEBUG)
            Write-Log "  - Resources ($($sys.Source)): $($sys.LogicalProcessors) logical CPUs, $($sys.FreeMemoryMB)/$($sys.TotalMemoryMB) MB free, memory limit $MemoryLimitMB MB" -Level ([LogLevel]::DEBUG)
            Write-Log "  - CPU-based start: $cpuStart (16 per logical CPU)" -Level ([LogLevel]::DEBUG)
            Write-Log "  - Adaptive ceiling: $ceiling" -Level ([LogLevel]::DEBUG)
            Write-Log "  - Starting threads: $optimalThreads for $TotalTargets targets" -Level ([LogLevel]::DEBUG)
        }

        return $optimalThreads
    }
    catch {
        Write-Log "Thread optimization failed: $($_.Exception.Message). Using 128 threads." -Level ([LogLevel]::WARNING)
        return [int][math]::Min(128, [math]::Max(1, $TotalTargets))
    }
}

function Update-AdaptiveThreadCount {
    <#
    .SYNOPSIS
        Re-evaluate system load and return an adjusted worker count.
    .DESCRIPTION
        Called synchronously from the scan loop (event-timer actions cannot see script-scope
        state, which is why the previous timer-based monitor never ran).
        - Decrease 15% when CPU > 90%, free RAM < 10%, or scanner memory > 90% of the limit
        - Increase 10% when CPU < 70%, free RAM > 20% and scanner memory < 70% of the limit
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [int]$CurrentThreads,

        [Parameter(Mandatory = $true)]
        [int]$MinThreads,

        [Parameter(Mandatory = $true)]
        [int]$MaxThreads
    )

    try {
        $sys = Get-SystemResourceSnapshot -IncludeCpuLoad
        $freePct = [math]::Round(($sys.FreeMemoryMB / $sys.TotalMemoryMB) * 100, 1)
        $cpu = if ($null -ne $sys.CpuLoadPercent) { $sys.CpuLoadPercent } else { 50 }
        $proc = Get-Process -Id $PID
        $procMB = [math]::Round($proc.WorkingSet64 / 1MB)
        $procPct = [math]::Round(($procMB / $MemoryLimitMB) * 100, 1)

        $newThreads = $CurrentThreads
        $reason = $null
        if ($cpu -gt 90 -or $freePct -lt 10 -or $procPct -gt 90) {
            $newThreads = [int][math]::Max($MinThreads, [math]::Floor($CurrentThreads * 0.85))
            $reason = "high load"
        }
        elseif ($cpu -lt 70 -and $freePct -gt 20 -and $procPct -lt 70) {
            $newThreads = [int][math]::Min($MaxThreads, [math]::Ceiling($CurrentThreads * 1.1))
            $reason = "headroom available"
        }

        $metrics = "CPU ${cpu}%, free RAM ${freePct}%, scanner ${procMB}MB (${procPct}% of limit)"
        if ($newThreads -ne $CurrentThreads) {
            Write-Log "Adaptive threads: $CurrentThreads -> $newThreads ($reason; $metrics)" -Level ([LogLevel]::INFO)
        }
        else {
            Write-Log "Adaptive threads: holding at $CurrentThreads ($metrics)" -Level ([LogLevel]::DEBUG)
        }
        return $newThreads
    }
    catch {
        Write-Log "Adaptive thread check failed: $($_.Exception.Message)" -Level ([LogLevel]::WARNING)
        return $CurrentThreads
    }
}

function Start-AdaptiveNetworkScan {
    <#
    .SYNOPSIS
        Adaptive network scanning with real-time resource monitoring and thread adjustment
        Re-checks system load every 20 seconds (see Update-AdaptiveThreadCount)
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$HostList,
        
        [Parameter(Mandatory = $true)]
        [int[]]$PortList,
        
        [Parameter(Mandatory = $true)]
        [int]$InitialThreadCount,
        
        [Parameter()]
        [int]$TimeoutMs = 2000,
        
        [Parameter()]
        [DiscoveryMethod]$DiscoveryMethod = [DiscoveryMethod]::Both,
        
        [Parameter()]
        [bool]$EnablePortScanning = $true,
        
        [Parameter()]
        [bool]$EnableServiceDetection = $true,

        [Parameter()]
        [int]$MaxRetries = 3,

        [Parameter()]
        [int]$PortConcurrency = 16,

        [Parameter()]
        [int]$MaxThreadCeiling = 0,   # 0 = derive from system resources

        [Parameter(Mandatory = $true)]
        $ArpSurvey
    )

    $allResults = [System.Collections.Generic.List[object]]::new()
    $currentThreads = [math]::Max(1, $InitialThreadCount)   # Use the caller-supplied optimized thread count
    $scanStartTime = Get-Date
    $retryQueue = [System.Collections.Generic.List[string]]::new()  # IPs that errored — get one retry
    $runspacePool = $null

    try {
        # Adaptive bounds: grow up to the ceiling, never drop below a sane floor
        if ($MaxThreadCeiling -le 0) {
            $sys = Get-SystemResourceSnapshot
            $MaxThreadCeiling = Get-ThreadCeiling -LogicalProcessors $sys.LogicalProcessors -FreeMemoryMB $sys.FreeMemoryMB -MemoryLimitMB $MemoryLimitMB
        }
        $MaxThreadCeiling = [int][math]::Max($MaxThreadCeiling, $currentThreads)
        $minThreads = [int][math]::Min($currentThreads, 16)

        Write-Log "Starting adaptive network scan: $currentThreads threads (adaptive range $minThreads-$MaxThreadCeiling)" -Level ([LogLevel]::INFO)
        Write-Log "Scan parameters: $($HostList.Count) hosts, $($PortList.Count) ports ($PortConcurrency probed in parallel per host), discovery method: $DiscoveryMethod, retries: $MaxRetries" -Level ([LogLevel]::INFO)

        # Pool is sized to the ceiling so adaptive increases take effect without a rebuild
        $runspacePool = [runspacefactory]::CreateRunspacePool(1, $MaxThreadCeiling)
        $runspacePool.Open()

        # Resource checks run from this loop (30s warm-up, then every 20s)
        $nextResourceCheck = (Get-Date).AddSeconds(30)

        # -------------------------------------------------------------------------
        # Per-host scan scriptblock (self-contained — no external function deps)
        # Implements:
        #   - ICMP primary discovery with up to MaxRetries attempts
        #   - TCP fallback: common ports with up to MaxRetries attempts on timeouts, then the
        #     configured ports once if no ARP check covered the host; stops at the first answer
        #   - UDP DNS probe (Aggressive mode only)
        #   - Hostname resolution (DNS + NetBIOS)
        #   - MAC addresses from the ARP check, neighbor cache as fallback
        #   - Parallel port scanning; only timed-out ports are retried
        #   - Banner grabbing for common services
        # -------------------------------------------------------------------------
        $scriptBlock = {
            param(
                $IPAddress,
                $PortList,
                $TimeoutMs,
                $DiscoveryMethod,
                $ServicePorts,
                $EnablePortScanning,
                $EnableServiceDetection,
                $MaxRetries,
                $PortConcurrency,
                [string[]]$ArpMACs,      # every MAC that answered the ARP check for this IP
                [bool]$ArpChecked,       # the ARP check covered this IP
                [int]$InterfaceIndex     # adapter that reaches this IP directly (0 = routed)
            )

            # --- ICMP ping with retry ---
            function Test-ICMPWithRetry {
                param($IP, $Timeout, $Retries)
                for ($attempt = 1; $attempt -le $Retries; $attempt++) {
                    $ping = $null
                    try {
                        $ping = New-Object System.Net.NetworkInformation.Ping
                        $reply = $ping.Send($IP, $Timeout)
                        if ($reply.Status -eq "Success") {
                            return @{ IsAlive = $true; ResponseTime = $reply.RoundtripTime; Method = "ICMP" }
                        }
                        # Stop retrying on hard unreachable replies
                        if ($reply.Status -in @("DestinationNetworkUnreachable", "DestinationHostUnreachable")) { break }
                    }
                    catch { }
                    finally { if ($ping) { $ping.Dispose() } }
                    if ($attempt -lt $Retries) { Start-Sleep -Milliseconds 150 }
                }
                return @{ IsAlive = $false; ResponseTime = $null; Method = "ICMP" }
            }

            # --- Outcome of one connect attempt: Open, Refused, Error or Timeout (no answer yet) ---
            function Get-ConnectState {
                param($Attempt)
                $t = $Attempt.Task
                if (-not $t -or -not $t.IsCompleted -or $t.IsCanceled) { return 'Timeout' }
                if ($t.IsFaulted) {
                    $se = $t.Exception.InnerException
                    if ($se -is [System.Net.Sockets.SocketException] -and $se.SocketErrorCode -eq [System.Net.Sockets.SocketError]::ConnectionRefused) { return 'Refused' }
                    return 'Error'
                }
                if ($Attempt.Client.Connected) { return 'Open' }
                return 'Timeout'
            }

            # --- Parallel TCP connect to a set of ports ---
            # Returns @{ Port = 'Open' | 'Refused' | 'Timeout'; ... } plus connect times for answered ports.
            # Only timed-out ports are retried: a refusal (RST) is a definitive answer.
            # -StopOnAnswer (discovery) returns at the first open/refused port; the others may be untested.
            function Test-TcpPorts {
                param($IP, [int[]]$Ports, $Timeout, $Retries, $Concurrency, [switch]$StopOnAnswer)
                $state = @{}
                $rtt = @{}
                $pending = @($Ports)
                for ($attempt = 1; $attempt -le $Retries -and $pending.Count -gt 0; $attempt++) {
                    $timedOut = [System.Collections.Generic.List[int]]::new()
                    for ($offset = 0; $offset -lt $pending.Count; $offset += $Concurrency) {
                        $last = [math]::Min($offset + $Concurrency, $pending.Count) - 1
                        $batch = @($pending[$offset..$last])
                        $sw = [System.Diagnostics.Stopwatch]::StartNew()
                        $attempts = foreach ($port in $batch) {
                            $client = New-Object System.Net.Sockets.TcpClient
                            $task = $null
                            try { $task = $client.ConnectAsync($IP, [int]$port) } catch { }
                            @{ Port = [int]$port; Client = $client; Task = $task; DoneMs = $null }
                        }
                        # Wait for each connect individually so every port gets its own completion time
                        $waiting = [System.Collections.Generic.List[hashtable]]::new()
                        foreach ($a in $attempts) {
                            if ($a.Task -and $a.Task.IsCompleted) { $a.DoneMs = $sw.ElapsedMilliseconds }
                            elseif ($a.Task) { $waiting.Add($a) }
                        }
                        $answered = $StopOnAnswer -and @($attempts | Where-Object { (Get-ConnectState $_) -in @('Open', 'Refused') }).Count -gt 0
                        while ($waiting.Count -gt 0 -and -not $answered) {
                            $left = [int]($Timeout - $sw.ElapsedMilliseconds)
                            if ($left -le 0) { break }
                            $idx = -1
                            try { $idx = [System.Threading.Tasks.Task]::WaitAny([System.Threading.Tasks.Task[]]@($waiting | ForEach-Object { $_.Task }), $left) } catch { }
                            if ($idx -lt 0) { break }
                            $now = $sw.ElapsedMilliseconds
                            for ($w = $waiting.Count - 1; $w -ge 0; $w--) {
                                if ($waiting[$w].Task.IsCompleted) {
                                    $waiting[$w].DoneMs = $now
                                    if ($StopOnAnswer -and (Get-ConnectState $waiting[$w]) -in @('Open', 'Refused')) { $answered = $true }
                                    $waiting.RemoveAt($w)
                                }
                            }
                        }
                        foreach ($a in $attempts) {
                            # 'Error' (unreachable etc.) is not retried
                            $state[$a.Port] = Get-ConnectState $a
                            if ($state[$a.Port] -in @('Open', 'Refused')) { $rtt[$a.Port] = $a.DoneMs }
                            elseif ($state[$a.Port] -eq 'Timeout') { $timedOut.Add($a.Port) }
                            try { $a.Client.Dispose() } catch { }
                        }
                        if ($answered) { return @{ State = $state; RTT = $rtt } }
                    }
                    $pending = $timedOut.ToArray()
                    if ($pending.Count -gt 0 -and $attempt -lt $Retries) { Start-Sleep -Milliseconds 100 }
                }
                return @{ State = $state; RTT = $rtt }
            }

            # --- TCP discovery: any open OR refused port proves the host is up ---
            function Test-TCPProbe {
                param($IP, $Timeout, $Retries, [int[]]$ProbePorts, $Concurrency)
                $probe = Test-TcpPorts -IP $IP -Ports $ProbePorts -Timeout $Timeout -Retries $Retries -Concurrency $Concurrency -StopOnAnswer
                foreach ($port in $ProbePorts) {
                    if ($probe.State[$port] -in @('Open', 'Refused')) {
                        return @{ IsAlive = $true; ResponseTime = $probe.RTT[$port]; Method = "TCP:$port ($($probe.State[$port]))"; Probe = $probe }
                    }
                }
                return @{ IsAlive = $false; ResponseTime = $null; Method = "TCP"; Probe = $probe }
            }

            # --- UDP probe (DNS query to port 53) ---
            function Test-UDPProbe {
                param($IP, $Timeout)
                try {
                    $udp = New-Object System.Net.Sockets.UdpClient
                    $udp.Client.ReceiveTimeout = $Timeout
                    # Minimal DNS query for 'example.com'
                    $dnsQuery = [byte[]]@(0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d,
                        0x00, 0x00, 0x01, 0x00, 0x01)
                    $udp.Send($dnsQuery, $dnsQuery.Length, $IP, 53) | Out-Null
                    $ep = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
                    $resp = $udp.Receive([ref]$ep)
                    if ($resp -and $resp.Length -gt 0) { return @{ IsAlive = $true; ResponseTime = $null; Method = "UDP:53" } }
                }
                catch { }
                finally { if ($udp) { try { $udp.Close(); $udp.Dispose() } catch {} } }
                return @{ IsAlive = $false; ResponseTime = $null; Method = "UDP" }
            }

            function ConvertTo-NormalizedMAC {
                param($MACAddress)
                if ([string]::IsNullOrWhiteSpace($MACAddress)) { return $null }
                $clean = ($MACAddress.Trim() -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
                if ($clean.Length -ne 12) { return $null }
                if ($clean -eq '000000000000' -or $clean -eq 'FFFFFFFFFFFF') { return $null }
                $pairs = for ($i = 0; $i -lt $clean.Length; $i += 2) { $clean.Substring($i, 2) }
                return ($pairs -join ':')
            }

            # --- Neighbor cache lookup: fallback only, the cache holds a single MAC per IP ---
            function Get-CachedMAC {
                param($IP, $IfIndex)
                try {
                    Get-NetNeighbor -AddressFamily IPv4 -IPAddress $IP -InterfaceIndex $IfIndex -ErrorAction SilentlyContinue |
                    Where-Object { $_.LinkLayerAddress -and "$($_.State)" -in @('Reachable', 'Stale', 'Delay', 'Probe', 'Permanent') } |
                    ForEach-Object { ConvertTo-NormalizedMAC -MACAddress $_.LinkLayerAddress } |
                    Select-Object -First 1
                }
                catch { }
            }

            # --- Hostname resolution: DNS first, then NetBIOS fallback ---
            function Resolve-HostName {
                param($IP, $TimeoutMs = 2000)
                # 1. Async DNS PTR lookup with explicit timeout (avoids OS default ~5s block)
                try {
                    $task = [System.Net.Dns]::GetHostEntryAsync($IP)
                    if ($task.Wait($TimeoutMs)) {
                        $entry = $task.Result
                        if ($entry -and $entry.HostName -and $entry.HostName -ne $IP) {
                            return $entry.HostName
                        }
                    }
                }
                catch { }
                # 2. NetBIOS name lookup via nbtstat with 3-second timeout
                try {
                    $proc = New-Object System.Diagnostics.Process
                    $proc.StartInfo = New-Object System.Diagnostics.ProcessStartInfo
                    $proc.StartInfo.FileName = 'nbtstat'
                    $proc.StartInfo.Arguments = "-A $IP"
                    $proc.StartInfo.UseShellExecute = $false
                    $proc.StartInfo.RedirectStandardOutput = $true
                    $proc.StartInfo.CreateNoWindow = $true
                    [void]$proc.Start()
                    if ($proc.WaitForExit(3000)) {
                        $nbtOut = $proc.StandardOutput.ReadToEnd()
                        if ($nbtOut) {
                            $nameLine = ($nbtOut -split "`n") | Select-String -Pattern '<00>\s+UNIQUE' | Select-Object -First 1
                            if ($nameLine) {
                                $parts = ($nameLine -split '\s+') | Where-Object { $_ -ne '' }
                                if ($parts.Count -gt 0) {
                                    try { $proc.Dispose() } catch {}
                                    return $parts[0].Trim()
                                }
                            }
                        }
                    }
                    else { try { $proc.Kill() } catch {} }
                    try { $proc.Dispose() } catch {}
                }
                catch { }
                return $null
            }

            # --- Banner grab for a known-open port ---
            function Get-Banner {
                param($IP, $Port, $Timeout)
                $tcp = $null
                try {
                    $tcp = New-Object System.Net.Sockets.TcpClient
                    $conn = $tcp.BeginConnect($IP, $Port, $null, $null)
                    $wait = $conn.AsyncWaitHandle.WaitOne($Timeout, $false)
                    if (-not $wait) { return $null }
                    $tcp.EndConnect($conn)
                    $stream = $tcp.GetStream()
                    $stream.ReadTimeout = [math]::Min($Timeout, 1500)

                    # Send appropriate probe
                    switch ($Port) {
                        80 { $probe = "GET / HTTP/1.0`r`nHost: $IP`r`n`r`n"; $bytes = [System.Text.Encoding]::ASCII.GetBytes($probe); $stream.Write($bytes, 0, $bytes.Length); $stream.Flush() }
                        8080 { $probe = "GET / HTTP/1.0`r`nHost: $IP`r`n`r`n"; $bytes = [System.Text.Encoding]::ASCII.GetBytes($probe); $stream.Write($bytes, 0, $bytes.Length); $stream.Flush() }
                        8443 { }  # Just read
                        443 { }  # TLS — skip banner read
                        default { }  # Just read what the server sends
                    }

                    $buf = New-Object byte[] 2048
                    $read = $stream.Read($buf, 0, 2048)
                    if ($read -gt 0) {
                        $raw = [System.Text.Encoding]::ASCII.GetString($buf, 0, $read)
                        # For HTTP responses extract the Server header — more reliable than truncating body
                        if ($raw -match '^HTTP/') {
                            $serverLine = ($raw -split "`r`n") | Where-Object { $_ -match '^Server:\s*' } | Select-Object -First 1
                            if ($serverLine) { return ($serverLine -replace '^Server:\s*', '').Trim() }
                            # Fall back to the HTTP status line
                            return ($raw -split "`r`n")[0].Trim()
                        }
                        return $raw.Substring(0, [math]::Min(200, $raw.Length)).Trim()
                    }
                }
                catch { }
                finally { if ($tcp) { try { $tcp.Close(); $tcp.Dispose() } catch {} } }
                return $null
            }

            # ==================================================================
            # MAIN HOST SCAN LOGIC
            # ==================================================================
            try {
                $result = @{
                    IPAddress       = $IPAddress
                    Hostname        = $null
                    MACAddress      = $null
                    IsAlive         = $false
                    ResponseTime    = $null    # ms; $null = unknown, 0 = under 1 ms
                    OpenPorts       = @()
                    Services        = @()
                    ObservedMACs    = @()
                    ScanTime        = 0
                    Errors          = @()
                    Status          = "Not Responding"
                    DiscoveryMethod = "None"
                    ConflictChecked = $false   # true if the active ARP check got an answer for this IP
                    DuplicateIP     = $false   # true if this IP was answered by more than one MAC (IP conflict / ARP anomaly)
                    MultipleIPs     = $false   # true if this MAC was seen on another IP
                }

                $stopwatch = [System.Diagnostics.Stopwatch]::StartNew()

                # ---- Discovery phase: method-controlled (ICMP / TCP / Both / Aggressive) ----
                $discoveryResult = @{ IsAlive = $false; ResponseTime = $null; Method = "None" }
                $dm = "$DiscoveryMethod"  # Stringify enum for cross-runspace safety

                # A directly connected host that ignored every ARP request is almost certainly absent: try once.
                # One that answered counts as up regardless of these probes.
                $arpAnswered = @($ArpMACs | Where-Object { $_ }).Count -gt 0
                $discoveryRetries = if ($ArpChecked) { 1 } else { $MaxRetries }
                $portRetries = $MaxRetries

                # ICMP: run unless TCP-only mode
                if ($dm -ne 'TCP') {
                    $discoveryResult = Test-ICMPWithRetry -IP $IPAddress -Timeout $TimeoutMs -Retries $discoveryRetries
                }

                # TCP probe: run if ICMP failed AND method allows TCP
                if (-not $discoveryResult.IsAlive -and $dm -in @('TCP', 'Both', 'Aggressive')) {
                    $tcpProbePorts = @(80, 443, 22, 445, 135, 139, 3389, 8080, 53, 25)
                    # Probes run in parallel, so the full timeout is affordable (Windows needs ~1s to report a refusal)
                    $discoveryResult = Test-TCPProbe -IP $IPAddress -Timeout $TimeoutMs -Retries $discoveryRetries -ProbePorts $tcpProbePorts -Concurrency $tcpProbePorts.Count

                    # Then the configured ports, so a host that only accepts e.g. 9000 is found too. Not needed after an
                    # ARP check, which already settled whether the host is up. One attempt keeps absent hosts affordable.
                    $extraPorts = @($PortList | Where-Object { $_ -notin $tcpProbePorts } | Select-Object -Unique)
                    if (-not $discoveryResult.IsAlive -and -not $ArpChecked -and -not $arpAnswered -and $extraPorts.Count -gt 0) {
                        $discoveryResult = Test-TCPProbe -IP $IPAddress -Timeout $TimeoutMs -Retries 1 -ProbePorts $extraPorts -Concurrency $PortConcurrency
                    }
                }

                # UDP probe: Aggressive mode only
                if (-not $discoveryResult.IsAlive -and $dm -eq 'Aggressive') {
                    $discoveryResult = Test-UDPProbe -IP $IPAddress -Timeout ([math]::Min($TimeoutMs, 1000))
                }

                # An ARP reply proves the host is up even if a firewall drops everything else
                if (-not $discoveryResult.IsAlive -and $arpAnswered) {
                    $discoveryResult = @{ IsAlive = $true; ResponseTime = $null; Method = "ARP" }
                    $portRetries = 1
                }

                $result.IsAlive = $discoveryResult.IsAlive
                $result.ResponseTime = $discoveryResult.ResponseTime
                $result.DiscoveryMethod = $discoveryResult.Method

                if ($result.IsAlive) {
                    $result.Status = "Alive"

                    # ---- Hostname resolution ----
                    $result.Hostname = Resolve-HostName -IP $IPAddress -TimeoutMs $TimeoutMs

                    # ---- MAC addresses ----
                    if ($arpAnswered) {
                        $result.ObservedMACs = @($ArpMACs)
                    }
                    elseif ($InterfaceIndex -gt 0) {
                        $cached = Get-CachedMAC -IP $IPAddress -IfIndex $InterfaceIndex
                        if ($cached) { $result.ObservedMACs = @($cached) }
                    }
                    if ($result.ObservedMACs.Count -gt 0) { $result.MACAddress = $result.ObservedMACs[0] }

                    # ---- Port scanning ----
                    if ($EnablePortScanning) {
                        # Reuse definitive answers from the TCP discovery probe instead of re-testing them
                        $portState = @{}
                        if ($discoveryResult.Probe) {
                            foreach ($k in $discoveryResult.Probe.State.Keys) {
                                if ($discoveryResult.Probe.State[$k] -in @('Open', 'Refused')) { $portState[[int]$k] = $discoveryResult.Probe.State[$k] }
                            }
                        }
                        $toTest = @($PortList | Where-Object { -not $portState.ContainsKey([int]$_) })
                        if ($toTest.Count -gt 0) {
                            $scan = Test-TcpPorts -IP $IPAddress -Ports $toTest -Timeout $TimeoutMs -Retries $portRetries -Concurrency $PortConcurrency
                            foreach ($k in $scan.State.Keys) { $portState[[int]$k] = $scan.State[$k] }
                        }

                        foreach ($port in $PortList) {
                            if ($portState[[int]$port] -eq 'Open') {
                                $result.OpenPorts += $port

                                $serviceInfo = @{
                                    Port    = $port
                                    Service = if ($ServicePorts.ContainsKey($port)) { $ServicePorts[$port] } else { "Unknown" }
                                    IsOpen  = $true
                                    Banner  = "N/A"
                                }

                                if ($EnableServiceDetection) {
                                    # Skip banner on TLS ports (443/8443/636/993/995) as raw read returns garbage
                                    if ($port -notin @(443, 8443, 636, 993, 995)) {
                                        $banner = Get-Banner -IP $IPAddress -Port $port -Timeout $TimeoutMs
                                        if ($banner) {
                                            $serviceInfo.Banner = $banner
                                            # Refine service name from banner (first match wins: specific before generic)
                                            switch -Regex ($banner) {
                                                'nginx' { $serviceInfo.Service = "nginx"; break }
                                                'Apache' { $serviceInfo.Service = "Apache HTTP"; break }
                                                'Microsoft-IIS' { $serviceInfo.Service = "IIS"; break }
                                                'OpenSSH' { $serviceInfo.Service = "OpenSSH"; break }
                                                'vsftpd' { $serviceInfo.Service = "vsftpd"; break }
                                                'ProFTPD' { $serviceInfo.Service = "ProFTPD"; break }
                                                'Postfix' { $serviceInfo.Service = "Postfix SMTP"; break }
                                                'Exim' { $serviceInfo.Service = "Exim SMTP"; break }
                                                '220.*FTP' { $serviceInfo.Service = "FTP"; break }
                                                'SSH-' { $serviceInfo.Service = "SSH"; break }
                                                'RFB ' { $serviceInfo.Service = "VNC"; break }
                                                'Redis' { $serviceInfo.Service = "Redis"; break }
                                            }
                                            # Extract product version (not the protocol version of an HTTP status line)
                                            if ($banner -notmatch '^HTTP/\d' -and $banner -match '(\d+\.\d+[\.\d]*)') { $serviceInfo.Version = $matches[1] }
                                        }
                                    }
                                    else {
                                        $serviceInfo.Banner = "TLS/SSL (banner skipped)"
                                    }
                                }

                                $result.Services += $serviceInfo
                            }
                        }
                    }
                }

                $stopwatch.Stop()
                $result.ScanTime = $stopwatch.ElapsedMilliseconds
                return $result
            }
            catch {
                throw   # surfaces in EndInvoke, which queues the host for the retry pass
            }
        }  # end $scriptBlock

        # -----------------------------------------------------------------------
        # Start the scan of one host in the given pool
        # -----------------------------------------------------------------------
        $startHostJob = {
            param($HostIP, $Pool)
            $ps = [powershell]::Create()
            $ps.RunspacePool = $Pool
            [void]$ps.AddScript($scriptBlock)
            [void]$ps.AddParameters(@{
                    IPAddress              = $HostIP
                    PortList               = $PortList
                    TimeoutMs              = $TimeoutMs
                    DiscoveryMethod        = $DiscoveryMethod
                    ServicePorts           = $Global:ServicePorts
                    EnablePortScanning     = $EnablePortScanning
                    EnableServiceDetection = $EnableServiceDetection
                    MaxRetries             = $MaxRetries
                    PortConcurrency        = $PortConcurrency
                    ArpMACs                = [string[]]@($ArpSurvey.MACs[$HostIP] | Where-Object { $_ })
                    ArpChecked             = [bool]$ArpSurvey.Checked[$HostIP]
                    InterfaceIndex         = [int]$ArpSurvey.InterfaceIndex[$HostIP]
                })
            return @{ PS = $ps; Handle = $ps.BeginInvoke(); HostIP = $HostIP }
        }

        # -----------------------------------------------------------------------
        # Scan a (usually short) list of hosts, never more at once than the current
        # worker count. Emits one result per host; failures become "JobError".
        # -----------------------------------------------------------------------
        $scanHostGroup = {
            param([string[]]$Hosts)
            $workers = [math]::Max(1, [math]::Min($Hosts.Count, $currentThreads))
            $pool = [runspacefactory]::CreateRunspacePool(1, $workers)
            try {
                $pool.Open()
                $jobs = [System.Collections.Generic.List[hashtable]]::new()
                $next = 0
                while ($next -lt $Hosts.Count -or $jobs.Count -gt 0) {
                    while ($next -lt $Hosts.Count -and $jobs.Count -lt $workers) {
                        $jobs.Add((& $startHostJob $Hosts[$next++] $pool))
                    }
                    Start-Sleep -Milliseconds 80
                    for ($i = $jobs.Count - 1; $i -ge 0; $i--) {
                        $job = $jobs[$i]
                        if (-not $job.Handle.IsCompleted) { continue }
                        try { $job.PS.EndInvoke($job.Handle) }
                        catch {
                            Write-Log "Scan failed again for $($job.HostIP): $($_.Exception.Message)" -Level ([LogLevel]::WARNING)
                            @{
                                IPAddress = $job.HostIP; Hostname = $null; MACAddress = $null
                                IsAlive = $false; Status = "JobError"; Errors = @($_.Exception.Message)
                                OpenPorts = @(); Services = @(); ScanTime = 0
                            }
                        }
                        finally {
                            try { $job.PS.Dispose() } catch {}
                            $jobs.RemoveAt($i)
                        }
                    }
                }
            }
            finally { $pool.Dispose() }
        }

        # -----------------------------------------------------------------------
        # Submit jobs in batches to avoid creating tens-of-thousands of runspace
        # objects at once (critical for /16 or larger ranges)
        # -----------------------------------------------------------------------
        $allJobs = [System.Collections.Generic.List[hashtable]]::new()
        $completedJobs = 0
        $lastProgressReport = Get-Date
        $hostIndex = 0

        while ($hostIndex -lt $HostList.Count -or $allJobs.Count -gt 0) {

            # Periodic resource check adjusts concurrency for the next fill
            if ((Get-Date) -ge $nextResourceCheck) {
                $currentThreads = Update-AdaptiveThreadCount -CurrentThreads $currentThreads -MinThreads $minThreads -MaxThreads $MaxThreadCeiling
                $nextResourceCheck = (Get-Date).AddSeconds(20)
            }

            # Fill up to the current concurrency limit
            $activeConcurrencyLimit = $currentThreads
            while ($hostIndex -lt $HostList.Count -and $allJobs.Count -lt $activeConcurrencyLimit) {
                $hostIP = $HostList[$hostIndex++]
                $allJobs.Add((& $startHostJob $hostIP $runspacePool))
            }

            Start-Sleep -Milliseconds 80

            # Harvest completed jobs
            for ($i = $allJobs.Count - 1; $i -ge 0; $i--) {
                $job = $allJobs[$i]
                if ($job.Handle.IsCompleted) {
                    try {
                        $res = $job.PS.EndInvoke($job.Handle)
                        if ($res) { $allResults.AddRange([object[]]$res) }
                    }
                    catch {
                        Write-Log "Job error for $($job.HostIP): $($_.Exception.Message) — queued for retry" -Level ([LogLevel]::WARNING)
                        $retryQueue.Add($job.HostIP)  # Retry once; don't record as failed yet
                    }
                    finally {
                        try { $job.PS.Dispose() } catch {}
                        $allJobs.RemoveAt($i)
                        $completedJobs++
                    }
                }
            }

            # Progress every 30 seconds with ETA
            $now = Get-Date
            if (($now - $lastProgressReport).TotalSeconds -ge 30) {
                $pct = [math]::Round(($completedJobs / $HostList.Count) * 100, 1)
                $elapsedSec = ($now - $scanStartTime).TotalSeconds
                $etaStr = if ($completedJobs -gt 0) {
                    $remainingHosts = $HostList.Count - $completedJobs
                    $rate = $completedJobs / $elapsedSec   # hosts/sec
                    "$([math]::Round($remainingHosts / $rate / 60, 1))min"
                }
                else { '?' }
                Write-Log "Progress: $completedJobs/$($HostList.Count) hosts ($pct%) | Active jobs: $($allJobs.Count) | Threads: $currentThreads | ETA: $etaStr" -Level ([LogLevel]::INFO)
                $lastProgressReport = $now
            }
        }

        # Cleanup runspace pool
        $runspacePool.Close()
        $runspacePool.Dispose()
        $runspacePool = $null

        # -----------------------------------------------------------------------
        # Retry pass — re-scan hosts that threw a job error in the main loop
        # -----------------------------------------------------------------------
        if ($retryQueue.Count -gt 0) {
            Write-Log "Retrying $($retryQueue.Count) host(s) that errored during initial scan..." -Level ([LogLevel]::INFO)
            foreach ($res in @(& $scanHostGroup $retryQueue.ToArray())) { $allResults.Add($res) }
            Write-Log "Retry pass complete." -Level ([LogLevel]::INFO)
        }

        # -----------------------------------------------------------------------
        # Second ARP check: catches devices that joined or answered during the scan
        # -----------------------------------------------------------------------
        Invoke-ArpSweep -Survey $ArpSurvey -Label 'ARP check 2/2'

        # Hosts that only showed up now have not been port-scanned yet: scan them before reporting
        $lateHosts = @($allResults | Where-Object { -not $_.IsAlive -and $_.Status -ne 'JobError' -and $ArpSurvey.MACs[$_.IPAddress] } | ForEach-Object { $_.IPAddress })
        if ($lateHosts.Count -gt 0) {
            Write-Log "Scanning $($lateHosts.Count) host(s) first seen in the second ARP check..." -Level ([LogLevel]::INFO)
            [void]$allResults.RemoveAll([Predicate[object]] { param($x) $lateHosts -contains $x.IPAddress })
            foreach ($res in @(& $scanHostGroup $lateHosts)) { $allResults.Add($res) }
        }

        foreach ($r in $allResults) {
            $macs = $ArpSurvey.MACs[$r.IPAddress]
            if ($macs) {
                $r.ObservedMACs = $macs.ToArray()
                $r.MACAddress = $macs[0]
                $r.ConflictChecked = [bool]$ArpSurvey.Checked[$r.IPAddress]
                if (-not $r.IsAlive) {
                    # Only failed scans get here: the host is up, but Status stays "JobError" because its ports are unknown
                    $r.IsAlive = $true
                    $r.DiscoveryMethod = "ARP"
                }
            }
        }

        # -----------------------------------------------------------------------
        # Post-scan: detect devices with multiple IPs and same-IP multiple MACs
        # -----------------------------------------------------------------------
        $anomalySummary = Get-NetworkAnomalySummary -Results $allResults

        foreach ($r in $allResults) {
            if ($r.IsAlive) {
                $observedMacs = @()
                if ($r.ObservedMACs) {
                    $observedMacs = @(
                        $r.ObservedMACs |
                        ForEach-Object { ConvertTo-NormalizedMAC -MACAddress $_ } |
                        Where-Object { -not [string]::IsNullOrWhiteSpace($_) } |
                        Sort-Object -Unique
                    )
                }
                elseif ($r.MACAddress) {
                    $normalized = ConvertTo-NormalizedMAC -MACAddress $r.MACAddress
                    if ($normalized) {
                        $observedMacs = @($normalized)
                    }
                }

                if (-not $r.MACAddress -and $observedMacs.Count -gt 0) {
                    $r.MACAddress = $observedMacs[0]
                }

                $r.MultipleIPs = $false
                foreach ($mac in $observedMacs) {
                    if ($anomalySummary.MacToIPs.Contains($mac) -and $anomalySummary.MacToIPs[$mac].Count -gt 1) {
                        $r.MultipleIPs = $true
                        break
                    }
                }

                $r.DuplicateIP = (
                    -not [string]::IsNullOrWhiteSpace($r.IPAddress) -and
                    $anomalySummary.IPToMACs.Contains($r.IPAddress) -and
                    $anomalySummary.IPToMACs[$r.IPAddress].Count -gt 1
                )
            }
        }

        # Final statistics
        $totalElapsed = (Get-Date) - $scanStartTime
        $liveHosts = @($allResults | Where-Object { $_.IsAlive }).Count
        $totalOpenPorts = ($allResults | Where-Object { $_.OpenPorts } | ForEach-Object { $_.OpenPorts.Count } | Measure-Object -Sum).Sum
        if (-not $totalOpenPorts) { $totalOpenPorts = 0 }

        $Global:ScriptConfig.ScannedHosts = $HostList.Count
        $Global:ScriptConfig.LiveHosts = $liveHosts
        $Global:ScriptConfig.TotalOpenPorts = $totalOpenPorts

        Write-Log "Adaptive scan completed successfully!" -Level ([LogLevel]::INFO)
        Write-Log "  - Total time: $([math]::Round($totalElapsed.TotalMinutes, 1)) minutes" -Level ([LogLevel]::INFO)
        Write-Log "  - Hosts scanned: $($HostList.Count)" -Level ([LogLevel]::INFO)
        Write-Log "  - Live hosts found: $liveHosts" -Level ([LogLevel]::INFO)
        Write-Log "  - Total open ports: $totalOpenPorts" -Level ([LogLevel]::INFO)
        Write-Log "  - Final thread count: $currentThreads" -Level ([LogLevel]::INFO)
        
        return $allResults.ToArray()
    }
    catch {
        Write-Log "Adaptive network scan failed: $($_.Exception.Message)" -Level ([LogLevel]::ERROR)
        throw
    }
    finally {
        # Make sure the pool is released even if the scan failed midway
        if ($runspacePool) {
            try { $runspacePool.Close(); $runspacePool.Dispose() } catch { }
        }
    }
}

#endregion

#region 5. REPORTING & OUTPUT

function Format-Latency {
    <#
    .SYNOPSIS
        Render a result's response time: "N ms", "<1 ms" for sub-millisecond replies, "N/A" if unknown
    #>
    param($Result)
    if (-not $Result.IsAlive -or $null -eq $Result.ResponseTime) { return 'N/A' }
    if ([double]$Result.ResponseTime -lt 1) { return '<1 ms' }
    return "$($Result.ResponseTime) ms"
}

function Export-ScanResults {
    <#
    .SYNOPSIS
        Export scan results to HTML and CSV formats
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [array]$Results
    )
    
    try {
        # Sort results by IP address in ascending order
        Write-Log "Sorting $($Results.Count) scan results by IP address..." -Level ([LogLevel]::INFO)
        $sortedResults = $Results | Sort-Object { 
            # Convert IP address to sortable format
            $parts = $_.IPAddress.Split('.')
            [int]$parts[0] * 16777216 + [int]$parts[1] * 65536 + [int]$parts[2] * 256 + [int]$parts[3]
        }
        
        # HTML report
        $htmlFile = $Global:ScriptConfig.ReportFile
        $csvFile = [System.IO.Path]::ChangeExtension($htmlFile, ".csv")
        
        Write-Log "Generating HTML report: $htmlFile" -Level ([LogLevel]::INFO)
        
        # Prepare dynamic values for HTML template
        $totalHosts = if ($Global:ScriptConfig.TotalHosts) { $Global:ScriptConfig.TotalHosts } else { $Results.Count }
        $liveHosts = if ($Global:ScriptConfig.LiveHosts) { $Global:ScriptConfig.LiveHosts } else { @($Results | Where-Object { $_.IsAlive }).Count }
        $totalOpenPorts = if ($Global:ScriptConfig.TotalOpenPorts) { $Global:ScriptConfig.TotalOpenPorts } else { ($Results | Where-Object { $_.OpenPorts } | ForEach-Object { $_.OpenPorts.Count } | Measure-Object -Sum).Sum }
        
        # Generate HTML report using proper PowerShell string building techniques
        $scanRange = if ($script:NetworkRange) { $script:NetworkRange } else { "Interactive Scan" }
        $currentDate = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
        
        # Build the multi-IP / duplicate-IP anomaly section
        $anomalySummary = Get-NetworkAnomalySummary -Results $sortedResults
        
        $multiIPRows = New-Object System.Text.StringBuilder
        foreach ($entry in $anomalySummary.MultiIPDevices) {
            $safeMac = [System.Web.HttpUtility]::HtmlEncode($entry.Key)
            $safeIPs = [System.Web.HttpUtility]::HtmlEncode(($entry.Value -join ', '))
            [void]$multiIPRows.AppendLine("<tr><td>$safeMac</td><td>$safeIPs</td><td>Device with multiple IPs</td></tr>")
        }
        
        $dupMACRows = New-Object System.Text.StringBuilder
        foreach ($entry in $anomalySummary.DuplicateIPHosts) {
            $safeIP = [System.Web.HttpUtility]::HtmlEncode($entry.Key)
            $safeMACs = [System.Web.HttpUtility]::HtmlEncode(($entry.Value -join ', '))
            [void]$dupMACRows.AppendLine("<tr><td>$safeIP</td><td>$safeMACs</td><td>Possible IP conflict</td></tr>")
        }
        
        $eventRows = New-Object System.Text.StringBuilder
        foreach ($entry in $Global:ScriptConfig.ConflictEvents) {
            $safeEventMAC = [System.Web.HttpUtility]::HtmlEncode("$($entry.MACAddress)")
            [void]$eventRows.AppendLine("<tr><td>$($entry.Time.ToString('yyyy-MM-dd HH:mm:ss'))</td><td>$($entry.IPAddress)</td><td>$safeEventMAC</td></tr>")
        }

        $hasAnomalies = ($multiIPRows.Length -gt 0) -or ($dupMACRows.Length -gt 0) -or ($eventRows.Length -gt 0)
        
        $coverage = Get-ConflictCoverage -Results $sortedResults
        $safeCoverage = [System.Web.HttpUtility]::HtmlEncode($coverage.Text)
        $anomalyContent = "        <p style=`"margin:8px 0;font-size:0.9em;`"><strong>IP conflict check:</strong> $safeCoverage</p>`n"
        if ($coverage.Unchecked.Count -gt 0) {
            $safeUnchecked = [System.Web.HttpUtility]::HtmlEncode($coverage.Unchecked -join ', ')
            $anomalyContent += "        <details style=`"font-size:0.85em;`"><summary>Live hosts not checked ($($coverage.Unchecked.Count))</summary>$safeUnchecked</details>`n"
        }
        if ($hasAnomalies) {
            $anomalyContent += @"
        <div class="anomaly-section">
            <div class="anomaly-header">Network Anomalies &mdash; Multi-IP Devices &amp; Multiple MACs per IP</div>
            <div class="anomaly-body">
"@
            if ($multiIPRows.Length -gt 0) {
                $anomalyContent += @"

                <h4 style="margin:6px 0 4px 0;font-size:0.9em;">Devices with Multiple IPs (same MAC)</h4>
                <table>
                    <thead><tr><th>MAC Address</th><th>IP Addresses</th><th>Note</th></tr></thead>
                    <tbody>$($multiIPRows.ToString())</tbody>
                </table>
"@
            }
            if ($dupMACRows.Length -gt 0) {
                $anomalyContent += @"

                <h4 style="margin:10px 0 4px 0;font-size:0.9em;">IP Conflicts: IPs answered by more than one MAC</h4>
                <table>
                    <thead><tr><th>IP Address</th><th>MAC Addresses</th><th>Note</th></tr></thead>
                    <tbody>$($dupMACRows.ToString())</tbody>
                </table>
"@
            }
            if ($eventRows.Length -gt 0) {
                $anomalyContent += @"

                <h4 style="margin:10px 0 4px 0;font-size:0.9em;">Conflicts Windows logged for this PC (last 7 days, possibly on another network)</h4>
                <table>
                    <thead><tr><th>Time</th><th>IP Address</th><th>Other MAC</th></tr></thead>
                    <tbody>$($eventRows.ToString())</tbody>
                </table>
"@
            }
            $anomalyContent += @"

            </div>
        </div>
"@
        }
        
        # Build HTML content using proper PowerShell here-string syntax
        $htmlTemplate = @"
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Enhanced Network Scan Report</title>
    <style>
        * { box-sizing: border-box; }
        body {
            font-family: Arial, sans-serif;
            margin: 0;
            padding: 4px;
            background: #f5f5f5;
        }
        .container {
            width: 100%;
            max-width: 100%;
            margin: 0;
            background: white;
            padding: 8px;
            border-radius: 6px;
            box-shadow: 0 1px 6px rgba(0,0,0,0.1);
        }
        .header {
            text-align: center;
            background: #2c3e50;
            color: white;
            padding: 12px 8px;
            margin: -8px -8px 8px -8px;
            border-radius: 6px 6px 0 0;
        }
        .header h1 { margin: 0 0 4px 0; font-size: 1.4em; }
        .header p { margin: 0; font-size: 0.85em; opacity: 0.9; }
        .stats {
            display: flex;
            justify-content: center;
            gap: 8px;
            margin: 8px 0;
            flex-wrap: wrap;
        }
        .stat-card {
            text-align: center;
            padding: 8px 12px;
            background: #ecf0f1;
            border-radius: 5px;
            flex: 1 1 auto;
            min-width: 100px;
        }
        .stat-number {
            font-size: 1.3em;
            font-weight: bold;
            color: #2c3e50;
        }
        .stat-label {
            color: #666;
            margin-top: 2px;
            font-size: 0.75em;
        }
        .controls {
            margin: 8px 0;
            text-align: center;
        }
        .control-btn {
            background: #3498db;
            color: white;
            border: none;
            padding: 8px 12px;
            margin: 3px;
            border-radius: 4px;
            cursor: pointer;
            font-size: 13px;
        }
        .control-btn:hover { background: #2980b9; }
        .table-wrapper {
            margin-top: 8px;
            border: 1px solid #ddd;
            border-radius: 6px;
            overflow: hidden;
            max-height: 74vh;
            overflow-y: auto;
        }
        table {
            width: 100%;
            border-collapse: collapse;
            table-layout: auto;
        }
        th, td {
            padding: 6px 8px;
            text-align: left;
            border: none;
            white-space: nowrap;
        }
        td { border-bottom: 1px solid #eee; }
        td:nth-child(5), td:nth-child(6) { white-space: normal; word-break: break-word; }
        th {
            background: #34495e;
            color: white;
            font-weight: bold;
            font-size: 0.85em;
            position: sticky;
            top: 0;
            z-index: 2;
        }
        tr.filter-row th {
            top: 30px;
            z-index: 2;
            padding: 3px 4px;
            background: #3d566e;
        }
        tr.filter-row input {
            width: 100%;
            padding: 3px 5px;
            border: 1px solid #7f8c8d;
            border-radius: 3px;
            font-size: 11px;
            background: #ecf0f1;
            color: #2c3e50;
            outline: none;
        }
        tr.filter-row input:focus {
            border-color: #3498db;
            background: #fff;
        }
        tr.filter-row input::placeholder {
            color: #95a5a6;
            font-style: italic;
        }
        tbody tr:hover { background: #f0f7ff; }
        tbody tr:nth-child(even) { background: #fafafa; }
        tbody tr:nth-child(even):hover { background: #e8f0fe; }
        .status-alive {
            background: #d4edda; color: #155724;
            padding: 2px 6px; border-radius: 3px;
            font-size: 11px; font-weight: bold;
        }
        .status-notresponding {
            background: #f8d7da; color: #721c24;
            padding: 2px 6px; border-radius: 3px;
            font-size: 11px; font-weight: bold;
        }
        .status-unknown {
            background: #fff3cd; color: #856404;
            padding: 2px 6px; border-radius: 3px;
            font-size: 11px; font-weight: bold;
        }
        .anomaly-section {
            margin: 12px 0 8px 0;
            border: 2px solid #e67e22;
            border-radius: 6px;
            overflow: hidden;
        }
        .anomaly-header {
            background: #e67e22;
            color: white;
            padding: 8px 12px;
            font-weight: bold;
            font-size: 0.95em;
        }
        .anomaly-body {
            padding: 8px 12px;
            background: #fef9f3;
        }
        .anomaly-body table { margin: 0; }
        .anomaly-body th {
            background: #d35400;
            font-size: 0.8em;
            padding: 5px 8px;
        }
        .anomaly-body td {
            padding: 5px 8px;
            font-size: 0.85em;
            border-bottom: 1px solid #f0e0d0;
        }
        .footer {
            text-align: center;
            margin-top: 8px;
            padding: 10px;
            background: #34495e;
            color: white;
            border-radius: 5px;
            font-size: 0.8em;
        }
        .footer p { margin: 2px 0; }
        @media (max-width: 768px) {
            .stats { flex-direction: column; gap: 4px; }
            th, td { padding: 4px 3px; font-size: 11px; }
            .table-wrapper { max-height: 55vh; }
        }
        @media print {
            body, .container { background: white !important; box-shadow: none !important; margin: 0 !important; padding: 0 !important; }
            .table-wrapper { max-height: none !important; overflow: visible !important; box-shadow: none !important; border: none !important; }
            .controls, .footer, .filter-row { display: none !important; }
            .container { width: 100% !important; max-width: 100% !important; }
            table { page-break-inside: auto; }
            tr { page-break-inside: avoid; }
            thead { display: table-header-group; }
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>Enhanced Network Scan Report</h1>
            <p>Network analysis &mdash; $scanRange</p>
        </div>

        <div class="stats">
            <div class="stat-card">
                <div class="stat-number">$scanRange</div>
                <div class="stat-label">Scan Range</div>
            </div>
            <div class="stat-card">
                <div class="stat-number">$totalHosts</div>
                <div class="stat-label">Total Hosts</div>
            </div>
            <div class="stat-card">
                <div class="stat-number">$liveHosts</div>
                <div class="stat-label">Live Hosts</div>
            </div>
            <div class="stat-card">
                <div class="stat-number">$totalOpenPorts</div>
                <div class="stat-label">Open Ports</div>
            </div>
        </div>

        <div class="controls">
            <button class="control-btn" onclick="exportToCSV()">Export CSV</button>
            <button class="control-btn" onclick="filterLiveHosts()">Show Live Hosts</button>
            <button class="control-btn" onclick="showAllHosts()">Show All Hosts</button>
            <button class="control-btn" onclick="clearFilters()">Clear Filters</button>
            <button class="control-btn" onclick="window.print()">Print Report</button>
        </div>

$anomalyContent
        <div class="table-wrapper">
            <table id="resultsTable">
                <thead>
                    <tr>
                        <th>Status</th>
                        <th>IP Address</th>
                        <th>Hostname</th>
                        <th>MAC Address</th>
                        <th>Open Ports</th>
                        <th>Services</th>
                        <th>Response Time</th>
                        <th>Multiple IPs</th>
                        <th>Duplicate IP</th>
                        <th>Conflict Checked</th>
                    </tr>
                    <tr class="filter-row">
                        <th><input type="text" data-col="0" placeholder="Filter..." oninput="applyColumnFilters()"></th>
                        <th><input type="text" data-col="1" placeholder="Filter..." oninput="applyColumnFilters()"></th>
                        <th><input type="text" data-col="2" placeholder="Filter..." oninput="applyColumnFilters()"></th>
                        <th><input type="text" data-col="3" placeholder="Filter..." oninput="applyColumnFilters()"></th>
                        <th><input type="text" data-col="4" placeholder="Filter..." oninput="applyColumnFilters()"></th>
                        <th><input type="text" data-col="5" placeholder="Filter..." oninput="applyColumnFilters()"></th>
                        <th><input type="text" data-col="6" placeholder="Filter..." oninput="applyColumnFilters()"></th>
                        <th><input type="text" data-col="7" placeholder="Filter..." oninput="applyColumnFilters()"></th>
                        <th><input type="text" data-col="8" placeholder="Filter..." oninput="applyColumnFilters()"></th>
                        <th><input type="text" data-col="9" placeholder="Filter..." oninput="applyColumnFilters()"></th>
                    </tr>
                </thead>
                <tbody>
"@

        # Initialize StringBuilder for building the HTML content
        $html = New-Object System.Text.StringBuilder
        [void]$html.AppendLine($htmlTemplate)
        
        # Generate table rows from results
        foreach ($result in $sortedResults) {
            $openPortsList = if ($result.OpenPorts) { ($result.OpenPorts -join ', ') } else { '' }
            $servicesList = if ($result.Services) {
                $serviceArray = @()
                foreach ($service in $result.Services) {
                    $serviceArray += "$($service.Port):$($service.Service)"
                }
                $serviceArray -join ', '
            }
            else {
                ''
            }
            $statusClass = switch ($result.Status) {
                'Alive' { 'status-alive' }
                'Not Responding' { 'status-notresponding' }
                default { 'status-unknown' }
            }
            $latency = Format-Latency -Result $result
            if ($latency -eq 'N/A') { $latency = '' }
            # Only add rows with a valid IP and at least one other non-empty field
            $hasData = $result.IPAddress -and (
                $openPortsList -or $servicesList -or $latency -or $result.Status -or $result.MACAddress
            )
            if ($hasData) {
                # Safely encode HTML entities to prevent XSS in the report
                $safeStatus = [System.Web.HttpUtility]::HtmlEncode($(if ($result.Status) { $result.Status } else { 'Unknown' }))
                $safeIPAddress = [System.Web.HttpUtility]::HtmlEncode($result.IPAddress)
                $safeHostname = [System.Web.HttpUtility]::HtmlEncode($(if ($result.Hostname) { $result.Hostname } else { 'N/A' }))
                $safeMAC = [System.Web.HttpUtility]::HtmlEncode($(if ($result.ObservedMACs) { $result.ObservedMACs -join ', ' } elseif ($result.MACAddress) { $result.MACAddress } else { 'N/A' }))
                $safeOpenPorts = [System.Web.HttpUtility]::HtmlEncode($(if ($openPortsList) { $openPortsList } else { 'None' }))
                $safeServices = [System.Web.HttpUtility]::HtmlEncode($(if ($servicesList) { $servicesList } else { 'None' }))
                $safeLatency = [System.Web.HttpUtility]::HtmlEncode($(if ($latency) { $latency } else { 'N/A' }))
                # data-alive attribute used by filterLiveHosts JS
                $isAliveAttr = if ($result.IsAlive) { 'true' } else { 'false' }
                $safeMultipleIPs = [System.Web.HttpUtility]::HtmlEncode($(if ($result.MultipleIPs) { 'Yes' } else { 'No' }))
                $safeDuplicateIP = [System.Web.HttpUtility]::HtmlEncode($(if ($result.DuplicateIP) { 'Yes' } else { 'No' }))
                # Build table row
                $tableRow = @"
                        <tr data-alive="$isAliveAttr">
                            <td><span class="$statusClass">$safeStatus</span></td>
                            <td>$safeIPAddress</td>
                            <td>$safeHostname</td>
                            <td>$safeMAC</td>
                            <td>$safeOpenPorts</td>
                            <td>$safeServices</td>
                            <td>$safeLatency</td>
                            <td>$safeMultipleIPs</td>
                            <td>$safeDuplicateIP</td>
                            <td>$(if ($result.ConflictChecked) { 'Yes' } else { 'No' })</td>
                        </tr>
"@
                [void]$html.AppendLine($tableRow)
            }
        }
        
        $htmlClosing = @"
                </tbody>
            </table>
        </div>

        <div class="footer">
            <p>Report generated on: $currentDate</p>
            <p>Enhanced Network Scanner v2.3</p>
        </div>
    </div>

    <script>
        // Row visibility = live-only filter AND case-insensitive per-column filters
        var liveOnly = false;
        function applyColumnFilters() {
            var inputs = document.querySelectorAll('.filter-row input');
            var filters = [];
            inputs.forEach(function(input) {
                filters.push(input.value.toLowerCase());
            });
            var rows = document.querySelectorAll('#resultsTable tbody tr');
            rows.forEach(function(row) {
                var cells = row.querySelectorAll('td');
                var visible = !liveOnly || row.getAttribute('data-alive') === 'true';
                for (var i = 0; visible && i < filters.length; i++) {
                    if (filters[i] && cells[i]) {
                        var text = (cells[i].textContent || '').toLowerCase();
                        if (text.indexOf(filters[i]) === -1) {
                            visible = false;
                            break;
                        }
                    }
                }
                row.style.display = visible ? '' : 'none';
            });
        }
        function clearFilters() {
            document.querySelectorAll('.filter-row input').forEach(function(input) { input.value = ''; });
            liveOnly = false;
            applyColumnFilters();
        }
        function exportToCSV() {
            var ths = document.querySelectorAll('#resultsTable thead tr:first-child th');
            var rows = document.querySelectorAll('#resultsTable tbody tr');
            var csvContent = '';
            var headerData = Array.from(ths).map(function(cell) { return '"' + (cell.textContent || '').replace(/"/g, '""') + '"'; }).join(',');
            csvContent += headerData + '\n';
            rows.forEach(function(row) {
                if (row.style.display === 'none') return;
                var cells = row.querySelectorAll('td');
                var rowData = Array.from(cells).map(function(cell) { return '"' + (cell.textContent || '').replace(/"/g, '""') + '"'; }).join(',');
                csvContent += rowData + '\n';
            });
            var blob = new Blob([csvContent], { type: 'text/csv' });
            var url = window.URL.createObjectURL(blob);
            var a = document.createElement('a');
            a.href = url;
            a.download = 'network_scan_' + new Date().toISOString().slice(0, 10) + '.csv';
            document.body.appendChild(a);
            a.click();
            document.body.removeChild(a);
            window.URL.revokeObjectURL(url);
        }
        function filterLiveHosts() {
            liveOnly = true;
            applyColumnFilters();
        }
        function showAllHosts() {
            clearFilters();
        }
    </script>
</body>
</html>
"@
        
        # Append closing HTML and convert StringBuilder to string
        [void]$html.AppendLine($htmlClosing)
        $finalHtml = $html.ToString()
        # Write HTML file
        Set-Content -Path $htmlFile -Value $finalHtml -Encoding UTF8
        
        Write-Log "HTML report generated: $htmlFile" -Level ([LogLevel]::INFO)
        
        # CSV export
        Write-Log "Exporting results to CSV: $csvFile" -Level ([LogLevel]::INFO)
        
        $csvData = [System.Collections.Generic.List[PSObject]]::new()
        foreach ($result in $sortedResults) {
            $openPortsList = if ($result.OpenPorts) { $result.OpenPorts -join ', ' } else { 'None' }
            $servicesList = if ($result.Services) { 
                ($result.Services | ForEach-Object { "$($_.Port):$($_.Service)" }) -join ', ' 
            }
            else { 
                'None' 
            }
            
            $csvData.Add([PSCustomObject]@{
                    Status          = if ($result.Status) { $result.Status } else { 'Unknown' }
                    IPAddress       = $result.IPAddress
                    Hostname        = if ($result.Hostname) { $result.Hostname } else { 'N/A' }
                    MACAddress      = if ($result.MACAddress) { $result.MACAddress } else { 'N/A' }
                    AllMACs         = if ($result.ObservedMACs) { $result.ObservedMACs -join ', ' } else { 'N/A' }
                    OpenPorts       = $openPortsList
                    Services        = $servicesList
                    Latency         = Format-Latency -Result $result
                    MultipleIPs     = if ($result.MultipleIPs) { 'Yes' } else { 'No' }
                    DuplicateIP     = if ($result.DuplicateIP) { 'Yes' } else { 'No' }
                    ConflictChecked = if ($result.ConflictChecked) { 'Yes' } else { 'No' }
                })
        }
        
        # Export to CSV
        if ($PSVersionTable.PSVersion.Major -ge 6) {
            $csvData | Export-Csv -Path $csvFile -Encoding UTF8   # type info is off by default in PS 6+
        }
        else {
            $csvData | Export-Csv -Path $csvFile -NoTypeInformation -Encoding UTF8
        }
        
        Write-Log "CSV export completed: $csvFile" -Level ([LogLevel]::INFO)
        $Global:ScriptConfig.CsvFile = $csvFile
    }
    catch {
        Write-Log "Failed to export scan results: $($_.Exception.Message)" -Level ([LogLevel]::ERROR)
    }
}

function Send-EmailNotification {
    <#
    .SYNOPSIS
        Send email notifications with scan results
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$ToEmail,
        
        [Parameter(Mandatory = $true)]
        [string]$Subject,
        
        [Parameter(Mandatory = $true)]
        [string]$Body,
        
        [Parameter(Mandatory = $true)]
        [string]$Username,
        
        [Parameter(Mandatory = $true)]
        [securestring]$SecurePassword,
        
        [Parameter()]
        [string]$SMTPServer = "smtp.gmail.com",

        [Parameter()]
        [string[]]$Attachments = @()
    )
    
    $emailMessage = $null
    $smtpClient = $null
    try {
        # Create the email message
        $emailMessage = New-Object System.Net.Mail.MailMessage
        $emailMessage.From = $Username
        $emailMessage.To.Add($ToEmail)
        $emailMessage.Subject = $Subject
        $emailMessage.Body = $Body
        $emailMessage.IsBodyHtml = $true
        foreach ($file in $Attachments) {
            if ($file -and (Test-Path -Path $file)) {
                $emailMessage.Attachments.Add((New-Object System.Net.Mail.Attachment($file)))
            }
        }
        
        # SMTP client configuration
        $smtpClient = New-Object Net.Mail.SmtpClient($SMTPServer, 587)
        $smtpClient.EnableSsl = $true
        $smtpClient.Credentials = New-Object Net.NetworkCredential($Username, $SecurePassword)
        
        # Send the email
        $smtpClient.Send($emailMessage)
        
        Write-Log "Email notification sent to $ToEmail" -Level ([LogLevel]::INFO)
    }
    catch {
        Write-Log "Failed to send email notification: $($_.Exception.Message)" -Level ([LogLevel]::ERROR)
    }
    finally {
        if ($emailMessage) { $emailMessage.Dispose() }
        if ($smtpClient) { $smtpClient.Dispose() }
    }
}

#endregion

#region 6. MAIN EXECUTION FLOW

function Initialize-ScanEnvironment {
    <#
    .SYNOPSIS
        Initialize the scanning environment and validate parameters
    #>
    [CmdletBinding()]
    param()
    
    try {
        Write-Host "`n" -NoNewline
        Write-Host "================================================================================================" -ForegroundColor Cyan
        Write-Host "                            Enhanced Network Scanner v2.3" -ForegroundColor White
        Write-Host "================================================================================================" -ForegroundColor Cyan
        Write-Host ""
        
        # Initialize logging
        Initialize-LoggingSystem
        
        # Start performance monitoring with user-specified memory limit
        Start-PerformanceMonitoring -MemoryLimitMB $MemoryLimitMB
        
        # Run system diagnostic if verbose output is enabled
        if ($VerboseOutput) {
            Test-SystemInformation
        }
        
        # Validate email parameters if email is enabled
        if ($EnableEmail) {
            if ([string]::IsNullOrEmpty($EmailTo) -or [string]::IsNullOrEmpty($SMTPUsername)) {
                Write-Log "Email notifications enabled but missing required parameters" -Level ([LogLevel]::ERROR)
                throw "Email notifications require -EmailTo and -SMTPUsername parameters"
            }
            # Ask for the password now so an unattended scan doesn't stall at the end
            $script:SmtpPassword = Read-Host "Enter SMTP password for $SMTPUsername" -AsSecureString
        }
        
        # Log scan parameters
        Write-Log "=== Scan Configuration ===" -Level ([LogLevel]::INFO)
        Write-Log "Network Name: $(if ("$NetworkName".Trim()) { $NetworkName } else { '(none)' })" -Level ([LogLevel]::INFO)
        Write-Log "Network Range: $script:NetworkRange" -Level ([LogLevel]::INFO)
        Write-Log "Ports to scan: $($Ports -join ', ')" -Level ([LogLevel]::INFO)
        Write-Log "Timeout: $Timeout ms" -Level ([LogLevel]::INFO)
        Write-Log "Output Path: $OutputPath" -Level ([LogLevel]::INFO)
        Write-Log "Port Scanning: $script:EnablePortScanning" -Level ([LogLevel]::INFO)
        Write-Log "Service Detection: $script:EnableServiceDetection" -Level ([LogLevel]::INFO)
        Write-Log "Discovery Method: $Discovery" -Level ([LogLevel]::INFO)
        Write-Log "Email Notifications: $EnableEmail" -Level ([LogLevel]::INFO)
        Write-Log "Memory Limit: $MemoryLimitMB MB" -Level ([LogLevel]::INFO)
        Write-Log "Retries: $MaxRetries | Ports in parallel per host: $PortConcurrency | ARP rounds: $ArpRounds" -Level ([LogLevel]::INFO)
        
    }
    catch {
        Invoke-ErrorHandler -Operation "Initialize Scan Environment" -ErrorRecord $_ -Fatal
    }
}

function Start-NetworkScan {
    <#
    .SYNOPSIS
        Main scanning orchestration function
    #>
    [CmdletBinding()]
    param()
    
    try {
        Write-Log "Starting network scan for range: $script:NetworkRange" -Level ([LogLevel]::INFO)
        
        # Use pre-generated host list if available, otherwise generate new one
        if ($script:GeneratedHostList) {
            $hostList = $script:GeneratedHostList
            Write-Log "Using pre-generated host list: $($hostList.Count) hosts" -Level ([LogLevel]::INFO)
        }
        else {
            $hostList = Get-NetworkHosts -NetworkRange $script:NetworkRange
        }
        
        # ARP conflict check, first pass
        $arpSurvey = New-ArpSurvey -HostList $hostList -Rounds $ArpRounds
        if (-not $arpSurvey.Active) {
            Write-Log "Active ARP check not available: $($arpSurvey.Reason). IP conflicts cannot be detected reliably." -Level ([LogLevel]::WARNING)
        }
        Invoke-ArpSweep -Survey $arpSurvey -Label 'ARP check 1/2'
        $Global:ScriptConfig.ConflictEvents = @(Get-WindowsIPConflictEvent -HostList $hostList)

        # Determine thread count: auto-calculated (adaptive up to the system ceiling)
        # or user-specified (used as a hard ceiling; adaptive logic may only lower it)
        $threadCeiling = 0
        if (-not $MaxThreads) {
            Write-Log "Auto-calculating optimal thread count based on system resources..." -Level ([LogLevel]::INFO)
            $MaxThreads = Get-OptimalThreadCount -TotalTargets $hostList.Count
        }
        else {
            Write-Log "Using user-specified thread count: $MaxThreads (adaptive logic will not exceed it)" -Level ([LogLevel]::INFO)
            $threadCeiling = $MaxThreads
        }
        
        Write-Log "Using $MaxThreads threads for scanning $($hostList.Count) hosts" -Level ([LogLevel]::INFO)
        
        # Use adaptive scanning for better performance and resource utilization
        $discoveryMethod = [DiscoveryMethod]::$Discovery
        $allResults = Start-AdaptiveNetworkScan -HostList $hostList -PortList $Ports -InitialThreadCount $MaxThreads -TimeoutMs $Timeout -DiscoveryMethod $discoveryMethod -EnablePortScanning $script:EnablePortScanning -EnableServiceDetection $script:EnableServiceDetection -MaxRetries $MaxRetries -PortConcurrency $PortConcurrency -MaxThreadCeiling $threadCeiling -ArpSurvey $arpSurvey
        $Global:ScriptConfig.ArpReason = $arpSurvey.Reason
        
        Write-Log "Network scan completed. Processing results..." -Level ([LogLevel]::INFO)
        
        return $allResults
    }
    catch {
        Invoke-ErrorHandler -Operation "Network Scan" -ErrorRecord $_ -Fatal
    }
}

function Complete-ScanProcess {
    <#
    .SYNOPSIS
        Finalize the scanning process and generate reports
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [array]$ScanResults
    )
    
    try {
        # Generate and export reports
        Export-ScanResults -Results $ScanResults
        
        # Detect network anomalies from scan results
        $anomalySummary = Get-NetworkAnomalySummary -Results $ScanResults
        $multiIPDevices = $anomalySummary.MultiIPDevices
        $duplicateIPHosts = $anomalySummary.DuplicateIPHosts
        $conflictEvents = @($Global:ScriptConfig.ConflictEvents)
        $coverage = Get-ConflictCoverage -Results $ScanResults

        # Send email notification if enabled
        if ($EnableEmail -and $EmailTo -and $SMTPUsername) {
            $safeScanRange = [System.Web.HttpUtility]::HtmlEncode($script:NetworkRange)
            $safeReportFile = [System.Web.HttpUtility]::HtmlEncode($Global:ScriptConfig.ReportFile)
            $emailConflicts = -join @($duplicateIPHosts | ForEach-Object { "<br>$($_.Key): $($_.Value -join ', ')" })
            $emailMultiIP = -join @($multiIPDevices | ForEach-Object { "<br>$($_.Key): $($_.Value -join ', ')" })
            $emailSubject = "Network Scan Report - $script:NetworkRange"
            $emailBody = @"
<html>
<body>
<h2>Network Scan Completed</h2>
<p><strong>Scan Range:</strong> $safeScanRange</p>
<p><strong>Total Hosts:</strong> $($Global:ScriptConfig.TotalHosts)</p>
<p><strong>Live Hosts:</strong> $($Global:ScriptConfig.LiveHosts)</p>
<p><strong>Open Ports Found:</strong> $($Global:ScriptConfig.TotalOpenPorts)</p>
<p><strong>IP Conflicts:</strong> $($duplicateIPHosts.Count)$emailConflicts</p>
<p><strong>Devices with Multiple IPs:</strong> $($multiIPDevices.Count)$emailMultiIP</p>
<p><strong>Conflict Check:</strong> $([System.Web.HttpUtility]::HtmlEncode($coverage.Text))</p>
<p><strong>Report File:</strong> $safeReportFile</p>
<p>The HTML report and CSV export are attached.</p>
</body>
</html>
"@
            
            Send-EmailNotification -ToEmail $EmailTo -Subject $emailSubject -Body $emailBody -Username $SMTPUsername -SecurePassword $script:SmtpPassword -SMTPServer $SMTPServer -Attachments @($Global:ScriptConfig.ReportFile, $Global:ScriptConfig.CsvFile)
        }
        
        # Final summary
        $endTime = Get-Date
        $totalDuration = $endTime - $Global:ScriptConfig.StartTime
        
        Write-Host "`n" -NoNewline
        Write-Host "================================================================================================" -ForegroundColor Green
        Write-Host "                                    SCAN COMPLETED" -ForegroundColor White
        Write-Host "================================================================================================" -ForegroundColor Green
        Write-Host "Total Duration: $($totalDuration.ToString('hh\:mm\:ss'))" -ForegroundColor Yellow
        Write-Host "Hosts Scanned: $($Global:ScriptConfig.ScannedHosts) / $($Global:ScriptConfig.TotalHosts)" -ForegroundColor Yellow
        Write-Host "Live Hosts: $($Global:ScriptConfig.LiveHosts)" -ForegroundColor Yellow
        Write-Host "Open Ports: $($Global:ScriptConfig.TotalOpenPorts)" -ForegroundColor Yellow

        # Report network anomalies to the console
        Write-Host "Conflict Check: $($coverage.Text)" -ForegroundColor $(if ($coverage.Complete) { 'Yellow' } else { 'Red' })
        if ($multiIPDevices.Count -gt 0 -or $duplicateIPHosts.Count -gt 0 -or $conflictEvents.Count -gt 0) {
            Write-Host ""
            Write-Host "================================================================================================" -ForegroundColor Red
            Write-Host "                                  NETWORK ANOMALIES DETECTED" -ForegroundColor White
            Write-Host "================================================================================================" -ForegroundColor Red

            if ($multiIPDevices.Count -gt 0) {
                Write-Host ""
                Write-Host "  Devices with Multiple IP Addresses ($($multiIPDevices.Count) found):" -ForegroundColor Yellow
                Write-Host "  (Same MAC address seen responding from more than one IP)" -ForegroundColor Gray
                foreach ($entry in $multiIPDevices) {
                    Write-Host "    MAC $($entry.Key)  ->  $($entry.Value -join ', ')" -ForegroundColor White
                    Write-Log "ANOMALY [Multi-IP] MAC $($entry.Key) => $($entry.Value -join ', ')" -Level ([LogLevel]::WARNING)
                }
            }

            if ($duplicateIPHosts.Count -gt 0) {
                Write-Host ""
                Write-Host "  IP Addresses with Multiple MAC Addresses ($($duplicateIPHosts.Count) found):" -ForegroundColor Yellow
                Write-Host "  (Possible IP conflict, ARP spoofing, or NIC teaming)" -ForegroundColor Gray
                foreach ($entry in $duplicateIPHosts) {
                    Write-Host "    IP $($entry.Key)  ->  $($entry.Value -join ', ')" -ForegroundColor White
                    Write-Log "ANOMALY [Duplicate-IP] IP $($entry.Key) => $($entry.Value -join ', ')" -Level ([LogLevel]::WARNING)
                }
            }

            if ($conflictEvents.Count -gt 0) {
                Write-Host ""
                Write-Host "  Conflicts Windows logged for this PC in the last 7 days ($($conflictEvents.Count) found):" -ForegroundColor Yellow
                Write-Host "  (May have happened on another network that uses the same range)" -ForegroundColor Gray
                foreach ($entry in $conflictEvents) {
                    $eventText = "$($entry.Time.ToString('yyyy-MM-dd HH:mm:ss')) IP $($entry.IPAddress) also used by $($entry.MACAddress)"
                    Write-Host "    $eventText" -ForegroundColor White
                    Write-Log "ANOMALY [Windows event] $eventText" -Level ([LogLevel]::WARNING)
                }
            }

            Write-Host ""
            Write-Host "  See the HTML report's 'Network Anomalies' section for full details." -ForegroundColor Cyan
            Write-Host "================================================================================================" -ForegroundColor Red
        }
        elseif ($coverage.Complete) {
            Write-Host "Network Anomalies: None detected" -ForegroundColor Green
            Write-Log "No network anomalies (duplicate IPs or multi-IP devices) detected." -Level ([LogLevel]::INFO)
        }
        else {
            Write-Host "Network Anomalies: None detected, but NOT every live host could be checked" -ForegroundColor Red
            Write-Log "No network anomalies detected, but the check was incomplete." -Level ([LogLevel]::WARNING)
        }

        Write-Host ""
        Write-Host "Report File:" -ForegroundColor Cyan
        Write-Host "  HTML: $($Global:ScriptConfig.ReportFile)" -ForegroundColor White
        Write-Host "  CSV:  $($Global:ScriptConfig.CsvFile)" -ForegroundColor White
        Write-Host "  Log:  $($Global:ScriptConfig.LogFile)" -ForegroundColor White
        Write-Host "================================================================================================" -ForegroundColor Green
        
        Write-Log "=== Scan Summary ===" -Level ([LogLevel]::INFO)
        Write-Log "Total Duration: $($totalDuration.ToString('hh\:mm\:ss'))" -Level ([LogLevel]::INFO)
        Write-Log "Hosts Scanned: $($Global:ScriptConfig.ScannedHosts)" -Level ([LogLevel]::INFO)
        Write-Log "Live Hosts: $($Global:ScriptConfig.LiveHosts)" -Level ([LogLevel]::INFO)
        Write-Log "Open Ports: $($Global:ScriptConfig.TotalOpenPorts)" -Level ([LogLevel]::INFO)
        Write-Log "Conflict Check: $($coverage.Text)" -Level ([LogLevel]::INFO)
        if ($coverage.Unchecked.Count -gt 0) {
            Write-Log "Not checked: $($coverage.Unchecked -join ', ')" -Level ([LogLevel]::WARNING)
        }
        Write-Log "Multi-IP Devices: $($multiIPDevices.Count)" -Level ([LogLevel]::INFO)
        Write-Log "Duplicate IP Hosts: $($duplicateIPHosts.Count)" -Level ([LogLevel]::INFO)
        
    }
    catch {
        Invoke-ErrorHandler -Operation "Complete Scan Process" -ErrorRecord $_
    }
    finally {
        # Cleanup
        Stop-PerformanceMonitoring
        
        # Final garbage collection
        [System.GC]::Collect()
        [System.GC]::WaitForPendingFinalizers()
        [System.GC]::Collect()
    }
}

# Main execution block
try {
    # Handle interactive session if network range is not provided or interactive mode is explicitly enabled
    if ([string]::IsNullOrWhiteSpace($NetworkRange) -or $Interactive.IsPresent) {
        $hostList = Initialize-InteractiveSession
        # Store the generated host list for later use
        $script:GeneratedHostList = $hostList
    }
    
    # Initialize environment
    Initialize-ScanEnvironment
    
    # Execute scan
    $scanResults = Start-NetworkScan
    
    # Complete and finalize
    Complete-ScanProcess -ScanResults $scanResults
}
catch {
    Invoke-ErrorHandler -Operation "Main Execution" -ErrorRecord $_ -Fatal
}
