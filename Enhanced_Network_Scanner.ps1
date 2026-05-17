<#
.SYNOPSIS
    Enhanced Network Scanner
    
.DESCRIPTION
    A comprehensive network scanning tool with service detection,
    memory monitoring, and intelligent resource management capabilities.
    
.PARAMETER NetworkRange
    The network range to scan (e.g., "192.168.1.0/24")
    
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
    Memory limit in MB before triggering garbage collection (default: 1024)
    
.PARAMETER VerboseOutput
    Enable verbose output
    
.EXAMPLE
    .\Enhanced_Network_Scanner.ps1 -NetworkRange "192.168.1.0/24" -VerboseOutput
    
.EXAMPLE
    .\Enhanced_Network_Scanner.ps1 -NetworkRange "10.0.0.0/16" -Ports @(80,443,22,21) -OutputPath "C:\Scans"
    
.NOTES
    Author: Enhanced Network Scanner
    Version: 2.0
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
    
    [Parameter(HelpMessage = "Array of ports to scan")]
    [ValidateRange(1, 65535)]
    [int[]]$Ports = @(
        # --- File Transfer ---
        21, 22, 69,
        # --- Email ---
        25, 110, 143, 465, 587, 993, 995,
        # --- Web ---
        80, 443, 8080, 8443, 8888, 9090,
        # --- DNS / DHCP / NTP ---
        53, 67, 123,
        # --- Windows / SMB / RPC ---
        135, 137, 139, 389, 445, 636,
        # --- Remote access ---
        23, 3389, 5900, 5800, 5985, 5986,
        # --- Databases ---
        1433, 1521, 3306, 5432, 6379, 27017,
        # --- Other services ---
        161, 162, 500, 1723, 2049, 3000, 3128,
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
    
    [Parameter(HelpMessage = "Memory limit in MB before triggering garbage collection")]
    [ValidateRange(50, 4096)]
    [int]$MemoryLimitMB = 1024,
    
    [Parameter(HelpMessage = "Enable verbose output")]
    [switch]$VerboseOutput,
    
    [Parameter(HelpMessage = "Enable interactive mode for prompts")]
    [switch]$Interactive,

    [Parameter(HelpMessage = "Maximum retry attempts per host/port probe (1-20)")]
    [ValidateRange(1, 20)]
    [int]$MaxRetries = 3
)

# Load required assemblies for HTML encoding
Add-Type -AssemblyName System.Web

# Script-level variables for interactive mode
$script:NetworkRange = if ([string]::IsNullOrWhiteSpace($NetworkRange)) { $null } else { $NetworkRange }
$script:EnablePortScanning = $true
$script:EnableServiceDetection = $true

# Global script variables
$Global:ScriptConfig = @{
    StartTime                 = Get-Date
    LogFile                   = Join-Path $OutputPath "NetworkScan_$(Get-Date -Format 'yyyyMMdd_HHmmss').log"
    ReportFile                = Join-Path $OutputPath "NetworkScan_Report_$(Get-Date -Format 'yyyyMMdd_HHmmss').html"
    TotalHosts                = 0
    ScannedHosts              = 0
    LiveHosts                 = 0
    TotalOpenPorts            = 0
    ProcessId                 = $PID
    EnablePerformanceCounters = $true
    MemoryMonitor             = $null
    MemoryTimer               = $null
    PerformanceProfiler       = $null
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

function Normalize-MACAddress {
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
                    ForEach-Object { Normalize-MACAddress -MACAddress $_ } |
                    Where-Object { -not [string]::IsNullOrWhiteSpace($_) } |
                    Sort-Object -Unique
            )
        }
        elseif ($result.MACAddress) {
            $normalized = Normalize-MACAddress -MACAddress $result.MACAddress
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
        Set-Content -Path $Global:ScriptConfig.LogFile -Value $logHeader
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
        [int]$MemoryLimitMB = 4096  # Default to 4GB, can be overridden by user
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
        $Global:ScriptConfig.MemoryMonitor = Register-ObjectEvent -InputObject $timer -EventName Elapsed -MessageData @{ PID = $capturedPID; Limit = $MemoryLimitMB } -Action {
            try {
                $data = $Event.MessageData
                $process = Get-Process -Id $data.PID -ErrorAction SilentlyContinue
                if ($process) {
                    $memoryUsageMB = [math]::Round($process.WorkingSet64 / 1MB, 2)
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
        Write-Log "  - Total Memory: $([math]::Round($os.TotalPhysicalMemory / 1024 / 1024))MB" -Level ([LogLevel]::INFO)
    }
    catch {
        Write-Log "CIM Method: FAILED - $($_.Exception.Message)" -Level ([LogLevel]::WARNING)
    }
    
    # Test Method 2: WMI
    try {
        $cpu = Get-WmiObject -Class Win32_ComputerSystem -ErrorAction Stop
        $os = Get-WmiObject -Class Win32_OperatingSystem -ErrorAction Stop
        
        Write-Log "WMI Method: SUCCESS" -Level ([LogLevel]::INFO)
        Write-Log "  - CPU Cores: $($cpu.NumberOfLogicalProcessors)" -Level ([LogLevel]::INFO)
        Write-Log "  - Free Memory: $([math]::Round($os.FreePhysicalMemory / 1024))MB" -Level ([LogLevel]::INFO)
        Write-Log "  - Total Memory: $([math]::Round($os.TotalPhysicalMemory / 1024 / 1024))MB" -Level ([LogLevel]::INFO)
    }
    catch {
        Write-Log "WMI Method: FAILED - $($_.Exception.Message)" -Level ([LogLevel]::WARNING)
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
        $threads = Get-OptimalThreadCount -DefaultThreads 500 -TotalTargets $scenario.Targets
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
        
        foreach ($adapter in $activeAdapters) {
            try {
                # Get IP configuration for this adapter
                $ipConfig = Get-NetIPAddress -InterfaceIndex $adapter.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | 
                Where-Object { $_.IPAddress -notlike "127.*" -and $_.IPAddress -notlike "169.254.*" }
                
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
        Write-Host "                          Enhanced Network Scanner v2.0 - Interactive Setup" -ForegroundColor White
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

#region 4. THREAD MANAGEMENT

function Get-OptimalThreadCount {
    <#
    .SYNOPSIS
        Calculate optimal thread count based on system resources
    #>
    [CmdletBinding()]
    param(
        [Parameter()]
        [int]$DefaultThreads = 500,  # Conservative baseline for all systems
        
        [Parameter()]
        [int]$TotalTargets = 1000
    )
    
    try {
        Write-Log "Analyzing system resources for thread optimization..." -Level ([LogLevel]::DEBUG)
        
        # Initialize fallback values
        $logicalProcessors = 4  # Fallback value
        $freeMemoryMB = 4096   # Fallback value
        
        # Try multiple methods to get system information
        try {
            # Method 1: Try CIM first
            $cpu = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
            $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
            
            $logicalProcessors = $cpu.NumberOfLogicalProcessors
            $freeMemoryMB = [math]::Round($os.FreePhysicalMemory / 1024)
            
            Write-Log "CIM method successful - CPU cores: $logicalProcessors, Free memory: ${freeMemoryMB}MB" -Level ([LogLevel]::DEBUG)
        }
        catch {
            Write-Log "CIM method failed, trying WMI..." -Level ([LogLevel]::DEBUG)
            
            try {
                # Method 2: Try WMI as fallback
                $cpu = Get-WmiObject -Class Win32_ComputerSystem -ErrorAction Stop
                $os = Get-WmiObject -Class Win32_OperatingSystem -ErrorAction Stop
                
                $logicalProcessors = $cpu.NumberOfLogicalProcessors
                $freeMemoryMB = [math]::Round($os.FreePhysicalMemory / 1024)
                
                Write-Log "WMI method successful - CPU cores: $logicalProcessors, Free memory: ${freeMemoryMB}MB" -Level ([LogLevel]::DEBUG)
            }
            catch {
                Write-Log "WMI method failed, trying environment variables..." -Level ([LogLevel]::DEBUG)
                
                try {
                    # Method 3: Try environment variables and .NET memory estimation
                    $logicalProcessors = [int]$env:NUMBER_OF_PROCESSORS
                    
                    # Get total physical memory from system info if available
                    try {
                        $computerInfo = Get-ComputerInfo -Property TotalPhysicalMemory -ErrorAction Stop
                        $totalMemoryMB = [math]::Round($computerInfo.TotalPhysicalMemory / 1MB)
                        $freeMemoryMB = [math]::Round($totalMemoryMB * 0.6)  # Estimate 60% available
                    }
                    catch {
                        # Fallback to GC memory estimation
                        $currentMemoryMB = [math]::Round([System.GC]::GetTotalMemory($false) / 1MB)
                        $freeMemoryMB = [math]::Max(2048, $currentMemoryMB * 2)  # Conservative estimate
                    }
                    
                    Write-Log "Environment method successful - CPU cores: $logicalProcessors, Estimated free memory: ${freeMemoryMB}MB" -Level ([LogLevel]::DEBUG)
                }
                catch {
                    Write-Log "All methods failed, using fallback values - CPU cores: $logicalProcessors, Free memory: ${freeMemoryMB}MB" -Level ([LogLevel]::WARNING)
                }
            }
        }
        
        # Validate values
        if ($logicalProcessors -le 0) { $logicalProcessors = 4 }
        if ($freeMemoryMB -le 0) { $freeMemoryMB = 4096 }
        
        # Calculate optimal thread counts based on different factors - FULLY DYNAMIC APPROACH
        
        # 1. CPU-based calculation - Dynamic scaling based on actual core count
        # Network I/O bound operations can handle more threads than CPU bound tasks
        # Use logarithmic scaling to prevent excessive thread creation on very high-core systems
        $coreMultiplier = if ($logicalProcessors -le 2) { 4 }      # 2-core: conservative
        elseif ($logicalProcessors -le 4) { 6 }   # 4-core: moderate
        elseif ($logicalProcessors -le 8) { 8 }   # 8-core: aggressive
        elseif ($logicalProcessors -le 16) { 10 } # 16-core: very aggressive
        elseif ($logicalProcessors -le 32) { 12 } # 32-core: maximum aggressive
        else { 15 }                               # 32+ core: ultra aggressive
        
        $cpuBasedThreads = $logicalProcessors * $coreMultiplier
        
        # 2. Memory-based calculation - Dynamic based on available memory
        # Estimate 2MB per thread for network scanning (conservative estimate including overhead)
        $memoryPerThreadMB = 2
        $memoryBasedThreads = [math]::Floor($freeMemoryMB * 0.7 / $memoryPerThreadMB)  # Use 70% of free memory
        
        # 3. Target-based calculation - Adaptive scaling based on scan size
        # Ensure we don't create more threads than targets, but scale appropriately
        $targetRatio = if ($TotalTargets -le 50) { 0.5 }      # Small scans: 50% thread-to-target ratio
        elseif ($TotalTargets -le 200) { 0.6 }  # Medium scans: 60% ratio
        elseif ($TotalTargets -le 1000) { 0.4 } # Large scans: 40% ratio (more efficient batching)
        else { 0.3 }                            # Massive scans: 30% ratio (maximum efficiency)
        
        $targetBasedThreads = [math]::Min($TotalTargets, [math]::Floor($TotalTargets * $targetRatio))
        
        # 4. Dynamic system capacity limit - Based on actual system resources
        # Calculate maximum threads based on system tier (determined by CPU+Memory combination)
        $systemTier = Get-SystemPerformanceTier -LogicalProcessors $logicalProcessors -FreeMemoryMB $freeMemoryMB
        
        switch ($systemTier) {
            "Ultra" { $maxThreadLimit = [math]::Min(2000, $logicalProcessors * 20) }  # No hardcoded limits
            "High" { $maxThreadLimit = [math]::Min(1500, $logicalProcessors * 15) }  # Scale with actual cores
            "Medium" { $maxThreadLimit = [math]::Min(1000, $logicalProcessors * 12) }  # Proportional scaling
            "Low" { $maxThreadLimit = [math]::Min(500, $logicalProcessors * 8) }    # Conservative scaling
            "Minimal" { $maxThreadLimit = [math]::Min(200, $logicalProcessors * 4) }    # Very conservative
            default { $maxThreadLimit = [math]::Min(300, $logicalProcessors * 6) }    # Safe fallback
        }
        
        # INTELLIGENT ADAPTIVE CALCULATION - No hardcoded system assumptions
        # Use weighted approach based on system capability tier
        
        # Calculate base threads using the most restrictive of the three factors
        $baseThreads = [math]::Min([math]::Min($cpuBasedThreads, $memoryBasedThreads), $targetBasedThreads)
        
        # Apply system tier optimization
        $tierMultiplier = switch ($systemTier) {
            "Ultra" { 1.5 }  # Boost maximum performance systems
            "High" { 1.3 }  # Moderate boost
            "Medium" { 1.1 }  # Slight boost
            "Low" { 0.9 }  # Slight reduction for stability
            "Minimal" { 0.7 }  # Conservative reduction
            default { 1.0 }  # No change
        }
        
        $optimalThreads = [math]::Floor($baseThreads * $tierMultiplier)
        
        # Apply system capacity limit
        $optimalThreads = [math]::Min($optimalThreads, $maxThreadLimit)
        
        # Apply intelligent minimum based on scan size and system capability
        $intelligentMinimum = [math]::Min(
            [math]::Max(25, [math]::Min($logicalProcessors * 2, $TotalTargets)), 
            200
        )
        $optimalThreads = [math]::Max($optimalThreads, $intelligentMinimum)
        
        Write-Log "Dynamic thread calculation:" -Level ([LogLevel]::DEBUG)
        Write-Log "  - System Tier: $systemTier (CPU: $logicalProcessors cores, Memory: ${freeMemoryMB}MB)" -Level ([LogLevel]::DEBUG)
        Write-Log "  - CPU-based threads: $cpuBasedThreads (multiplier: $coreMultiplier)" -Level ([LogLevel]::DEBUG)
        Write-Log "  - Memory-based threads: $memoryBasedThreads" -Level ([LogLevel]::DEBUG)
        Write-Log "  - Target-based threads: $targetBasedThreads (ratio: $targetRatio for $TotalTargets targets)" -Level ([LogLevel]::DEBUG)
        Write-Log "  - System capacity limit: $maxThreadLimit" -Level ([LogLevel]::DEBUG)
        Write-Log "  - Tier multiplier: $tierMultiplier" -Level ([LogLevel]::DEBUG)
        Write-Log "  - Final optimized threads: $optimalThreads" -Level ([LogLevel]::DEBUG)
        
        # Performance prediction
        $estimatedTimePerHost = if ($optimalThreads -gt 100) { 2 } elseif ($optimalThreads -gt 50) { 3 } else { 5 }
        $estimatedTotalMinutes = [math]::Round(($TotalTargets * $estimatedTimePerHost) / ($optimalThreads * 60), 1)
        Write-Log "  - Estimated scan time: $estimatedTotalMinutes minutes" -Level ([LogLevel]::DEBUG)
        
        return $optimalThreads
    }
    catch {
        $errorMsg = "Thread optimization failed completely: $($_.Exception.Message)"
        Write-Log $errorMsg -Level ([LogLevel]::WARNING)
        Write-Log "Using default thread count: $DefaultThreads" -Level ([LogLevel]::WARNING)
        return $DefaultThreads
    }
}

function Start-ResourceMonitor {
    <#
    .SYNOPSIS
        Start continuous resource monitoring with 20-second intervals after initial 30-second wait
        Adjusts threads by 10% when any free resource is less than 30%
    #>
    [CmdletBinding()]
    param(
        [Parameter()]
        [int]$IntervalSeconds = 20,
        
        [Parameter()]
        [int]$InitialWaitSeconds = 30,
        
        [Parameter()]
        [double]$FreeResourceThreshold = 30.0,  # 30% free resource threshold
        
        [Parameter()]
        [scriptblock]$OnThreadAdjustment = $null
    )
    
    Write-Log "Starting resource monitor: ${InitialWaitSeconds}s initial wait, then ${IntervalSeconds}s intervals, ${FreeResourceThreshold}% free resource threshold" -Level ([LogLevel]::INFO)
    
    # Store initial thread count (Start-AdaptiveNetworkScan always sets this before calling Start-ResourceMonitor)
    if (-not $script:currentScanThreads) {
        $script:currentScanThreads = 100  # Safe fallback default
    }
    
    # Store the callback at script scope so event actions can access it
    $script:resourceMonitorCallback = $OnThreadAdjustment
    # Store threshold at script scope so event actions can access it
    $script:resourceThreshold = $FreeResourceThreshold
    
    # Initial wait flag
    $script:initialWaitCompleted = $false
    
    # Main monitoring action — references $script: variables instead of parent-scope locals
    $monitoringAction = {
        try {
            if (-not $script:resourceMonitoringActive -or -not $script:initialWaitCompleted) { return }
            
            $threshold = $script:resourceThreshold
            
            # Get current resource metrics
            $cpuUtilization = 0
            $memoryUtilization = 0
            $freeCPU = 0
            $freeMemory = 0
            
            try {
                # CPU utilization (average over 2 samples for accuracy)
                $cpuCounter = Get-Counter "\Processor(_Total)\% Processor Time" -MaxSamples 2 -ErrorAction Stop
                $cpuUtilization = [math]::Round(($cpuCounter.CounterSamples | Measure-Object CookedValue -Average).Average, 1)
                $freeCPU = [math]::Round(100 - $cpuUtilization, 1)
                
                # Memory utilization
                $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
                $totalMemoryMB = [math]::Round($os.TotalPhysicalMemory / 1MB)
                $freeMemoryMB = [math]::Round($os.FreePhysicalMemory / 1024)
                $memoryUtilization = [math]::Round((($totalMemoryMB - $freeMemoryMB) / $totalMemoryMB) * 100, 1)
                $freeMemory = [math]::Round(100 - $memoryUtilization, 1)
            }
            catch {
                Write-Log "Resource monitor: Failed to get metrics - $($_.Exception.Message)" -Level ([LogLevel]::WARNING)
                return
            }
            
            # Get current thread count
            $oldThreads = $script:currentScanThreads
            $newThreads = $oldThreads
            $adjustmentReason = ""
            
            # Check if ANY free resource is less than threshold
            $needDecrease = ($freeCPU -lt $threshold) -or ($freeMemory -lt $threshold)
            $canIncrease = ($freeCPU -gt $threshold) -and ($freeMemory -gt $threshold)
            
            if ($needDecrease) {
                # Decrease threads by 10%
                $reduction = [math]::Max(1, [math]::Round($oldThreads * 0.1))
                $newThreads = [math]::Max($oldThreads - $reduction, 10)  # Minimum 10 threads
                $adjustmentReason = "Free resources below threshold (CPU: ${freeCPU}%, Memory: ${freeMemory}%) - reducing by 10%"
            }
            elseif ($canIncrease) {
                # Increase threads by 10%
                $increment = [math]::Max(1, [math]::Round($oldThreads * 0.1))
                $maxThreads = [math]::Min(5000, [int]$env:NUMBER_OF_PROCESSORS * 50)  # Reasonable maximum
                $newThreads = [math]::Min($oldThreads + $increment, $maxThreads)
                $adjustmentReason = "Free resources above threshold (CPU: ${freeCPU}%, Memory: ${freeMemory}%) - increasing by 10%"
            }
            
            # Apply adjustment if needed
            if ($newThreads -ne $oldThreads) {
                $script:currentScanThreads = $newThreads
                $direction = if ($newThreads -gt $oldThreads) { "INCREASED" } else { "DECREASED" }
                $change = [math]::Abs($newThreads - $oldThreads)
                
                $message = "Resource monitor: Thread count $direction by $change (from $oldThreads -> $newThreads) - $adjustmentReason"
                Write-Log $message -Level ([LogLevel]::INFO)
                
                # Call adjustment callback if provided
                if ($script:resourceMonitorCallback) {
                    try {
                        & $script:resourceMonitorCallback $newThreads $oldThreads $adjustmentReason
                    }
                    catch {
                        Write-Log "Thread adjustment callback error: $($_.Exception.Message)" -Level ([LogLevel]::WARNING)
                    }
                }
            }
            else {
                # Log current status every few checks (to avoid spam)
                if ((Get-Random -Minimum 1 -Maximum 10) -eq 1) {
                    Write-Log "Resource monitor: Stable at $oldThreads threads (CPU: ${freeCPU}% free, Memory: ${freeMemory}% free)" -Level ([LogLevel]::DEBUG)
                }
            }
        }
        catch {
            Write-Log "Resource monitoring error: $($_.Exception.Message)" -Level ([LogLevel]::ERROR)
        }
    }
    
    # Store monitoring action at script scope for the initial wait action to reference
    $script:monitoringActionBlock = $monitoringAction
    # Store interval at script scope for the initial wait action
    $script:monitorIntervalSeconds = $IntervalSeconds
    
    # Create initial wait timer
    $script:initialWaitTimer = New-Object System.Timers.Timer
    $script:initialWaitTimer.Interval = $InitialWaitSeconds * 1000
    $script:initialWaitTimer.AutoReset = $false
    
    # Initial wait completion action — references $script: variables
    $initialWaitAction = {
        if (-not $script:resourceMonitoringActive) { return }  # Scan ended before initial wait completed
        Write-Log "Resource monitor: Initial wait completed, starting periodic monitoring" -Level ([LogLevel]::INFO)
        $script:initialWaitCompleted = $true
        
        # Start the main monitoring timer
        $script:resourceTimer = New-Object System.Timers.Timer
        $script:resourceTimer.Interval = $script:monitorIntervalSeconds * 1000
        $script:resourceTimer.AutoReset = $true
        
        # Register the main monitoring action and store the subscriber reference
        $script:resourceTimerSubscriber = Register-ObjectEvent -InputObject $script:resourceTimer -EventName Elapsed -Action $script:monitoringActionBlock
        $script:resourceTimer.Start()
    }
    
    # Register and start the initial wait timer, storing the subscriber reference
    $script:initialWaitSubscriber = Register-ObjectEvent -InputObject $script:initialWaitTimer -EventName Elapsed -Action $initialWaitAction
    $script:initialWaitTimer.Start()
    
    Write-Log "Resource monitor started successfully - monitoring every ${IntervalSeconds} seconds after ${InitialWaitSeconds}s initial wait" -Level ([LogLevel]::INFO)
}

function Stop-ResourceMonitor {
    <#
    .SYNOPSIS
        Stop the resource monitoring system
    #>
    [CmdletBinding()]
    param()
    
    try {
        $script:resourceMonitoringActive = $false
        $script:initialWaitCompleted = $false
        
        # Stop and cleanup main resource timer
        if ($script:resourceTimer) {
            $script:resourceTimer.Stop()
            $script:resourceTimer.Dispose()
            $script:resourceTimer = $null
        }
        
        # Stop and cleanup initial wait timer
        if ($script:initialWaitTimer) {
            $script:initialWaitTimer.Stop()
            $script:initialWaitTimer.Dispose()
            $script:initialWaitTimer = $null
        }
        
        # Unregister only the event subscribers created by this monitor
        if ($script:resourceTimerSubscriber) {
            Unregister-Event -SourceIdentifier $script:resourceTimerSubscriber.Name -ErrorAction SilentlyContinue
            $script:resourceTimerSubscriber = $null
        }
        if ($script:initialWaitSubscriber) {
            Unregister-Event -SourceIdentifier $script:initialWaitSubscriber.Name -ErrorAction SilentlyContinue
            $script:initialWaitSubscriber = $null
        }
        
        Write-Log "Resource monitor stopped" -Level ([LogLevel]::INFO)
    }
    catch {
        Write-Log "Error stopping resource monitor: $($_.Exception.Message)" -Level ([LogLevel]::WARNING)
    }
}

function Start-AdaptiveNetworkScan {
    <#
    .SYNOPSIS
        Adaptive network scanning with real-time resource monitoring and thread adjustment
        Features 20-second interval monitoring with 30% resource threshold management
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
        [int]$MaxRetries = 3
    )
    
    $allResults = [System.Collections.Generic.List[object]]::new()
    $currentThreads = [math]::Max(1, $InitialThreadCount)   # Use the caller-supplied optimized thread count
    $scanStartTime = Get-Date
    $initialWaitCompleted = $false
    $retryQueue = [System.Collections.Generic.List[string]]::new()  # IPs that errored — get one retry

    try {
        Write-Log "Starting adaptive network scan with initial thread count: $currentThreads" -Level ([LogLevel]::INFO)
        Write-Log "Scan parameters: $($HostList.Count) hosts, $($PortList.Count) ports, discovery method: $DiscoveryMethod" -Level ([LogLevel]::INFO)

        # Initialize script-level variables for resource monitoring
        $script:resourceMonitoringActive = $true
        $script:currentScanThreads = $currentThreads
        $script:initialWaitCompleted = $false

        # Start resource monitoring with new logic
        Start-ResourceMonitor -IntervalSeconds 20 -InitialWaitSeconds 30 -OnThreadAdjustment {
            param($NewThreadCount, $OldThreadCount, $Reason)
            Write-Log "Resource monitor adjusted thread count: $OldThreadCount -> $NewThreadCount ($Reason)" -Level ([LogLevel]::INFO)
            $script:currentScanThreads = $NewThreadCount
        }

        # Process hosts in batches to avoid creating tens-of-thousands of runspace objects simultaneously
        # (Submitting all jobs at once for a /16 would exhaust memory before a single result returns)
        # $batchSize is the initial ceiling; the fill loop reads $script:currentScanThreads each iteration
        # so resource-monitor adjustments take effect on the next batch fill without rebuilding the pool.
        $batchSize = [math]::Min($currentThreads, 1000)
        Write-Log "Processing $($HostList.Count) hosts in batches of up to $batchSize (adapts with resource monitor)" -Level ([LogLevel]::INFO)

        # Create the pool with 2x the initial thread count as the ceiling so the resource monitor
        # can increase concurrency without needing a pool rebuild, while still capping runaway growth.
        $poolMaxThreads = [math]::Min($currentThreads * 2, 5000)
        $runspacePool = [runspacefactory]::CreateRunspacePool(1, $poolMaxThreads)
        $runspacePool.Open()

        # -------------------------------------------------------------------------
        # Per-host scan scriptblock (self-contained — no external function deps)
        # Implements:
        #   - ICMP primary discovery with up to 12 retries
        #   - TCP fallback (common ports) with up to 12 retries
        #   - UDP fallback (DNS/SNMP/NTP)
        #   - Hostname resolution (DNS + NetBIOS)
        #   - MAC address retrieval
        #   - Port scanning with up to 12 retries per port
        #   - Banner grabbing for common services
        #   - Detection of multiple MACs on the same IP (ARP anomaly)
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
                $MaxRetries           # 12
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
                return @{ IsAlive = $false; ResponseTime = 0; Method = "ICMP" }
            }

            # --- TCP probe to a list of ports (returns first open) ---
            function Test-TCPProbe {
                param($IP, $Timeout, $Retries, [int[]]$ProbePorts)
                foreach ($port in $ProbePorts) {
                    for ($attempt = 1; $attempt -le $Retries; $attempt++) {
                        $tcp = $null
                        try {
                            $tcp = New-Object System.Net.Sockets.TcpClient
                            $conn = $tcp.BeginConnect($IP, $port, $null, $null)
                            $wait = $conn.AsyncWaitHandle.WaitOne($Timeout, $false)
                            if ($wait) {
                                $tcp.EndConnect($conn)
                                return @{ IsAlive = $true; ResponseTime = 0; Method = "TCP:$port" }
                            }
                        }
                        catch { }
                        finally { if ($tcp) { try { $tcp.Close(); $tcp.Dispose() } catch {} } }
                        if ($attempt -lt $Retries) { Start-Sleep -Milliseconds 100 }
                    }
                }
                return @{ IsAlive = $false; ResponseTime = 0; Method = "TCP" }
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
                    if ($resp -and $resp.Length -gt 0) { return @{ IsAlive = $true; ResponseTime = 0; Method = "UDP:53" } }
                }
                catch { }
                finally { if ($udp) { try { $udp.Close(); $udp.Dispose() } catch {} } }
                return @{ IsAlive = $false; ResponseTime = 0; Method = "UDP" }
            }

            function Normalize-MACAddress {
                param($MACAddress)
                if ([string]::IsNullOrWhiteSpace($MACAddress)) { return $null }
                $clean = ($MACAddress.Trim() -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
                if ($clean.Length -ne 12) { return $null }
                $pairs = for ($i = 0; $i -lt $clean.Length; $i += 2) { $clean.Substring($i, 2) }
                return ($pairs -join ':')
            }

            # --- ARP / neighbor cache lookup (can return multiple observed MACs for one IP) ---
            function Get-MACObservations {
                param($IP)

                $observedMacs = [System.Collections.Generic.List[string]]::new()

                function Add-ObservedMac {
                    param($CandidateMAC)
                    $normalized = Normalize-MACAddress -MACAddress $CandidateMAC
                    if ($normalized -and $normalized -notin $observedMacs) {
                        $observedMacs.Add($normalized)
                    }
                }

                try {
                    if (Get-Command -Name Get-NetNeighbor -ErrorAction SilentlyContinue) {
                        $neighbors = Get-NetNeighbor -AddressFamily IPv4 -IPAddress $IP -ErrorAction SilentlyContinue |
                            Where-Object { $_.LinkLayerAddress -and $_.State -notin @('Unreachable', 'Incomplete') }
                        foreach ($neighbor in $neighbors) {
                            Add-ObservedMac -CandidateMAC $neighbor.LinkLayerAddress
                        }
                    }
                }
                catch { }

                try {
                    $arpLines = arp -a 2>$null | Select-String -Pattern ("^\s*" + [regex]::Escape($IP) + "\s+")
                    foreach ($line in @($arpLines)) {
                        if ($line -match '([0-9A-Fa-f]{2}[:\-]){5}[0-9A-Fa-f]{2}') {
                            Add-ObservedMac -CandidateMAC $matches[0]
                        }
                    }
                }
                catch { }

                return $observedMacs.ToArray()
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

            # --- Open port test with retry ---
            function Test-PortWithRetry {
                param($IP, $Port, $Timeout, $Retries)
                for ($attempt = 1; $attempt -le $Retries; $attempt++) {
                    $tcp = $null
                    try {
                        $tcp = New-Object System.Net.Sockets.TcpClient
                        $conn = $tcp.BeginConnect($IP, $Port, $null, $null)
                        $wait = $conn.AsyncWaitHandle.WaitOne($Timeout, $false)
                        if ($wait) {
                            $tcp.EndConnect($conn)
                            return $true
                        }
                    }
                    catch { }
                    finally { if ($tcp) { try { $tcp.Close(); $tcp.Dispose() } catch {} } }
                    if ($attempt -lt $Retries) { Start-Sleep -Milliseconds 80 }
                }
                return $false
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
                    ResponseTime    = 0
                    OpenPorts       = @()
                    Services        = @()
                    ObservedMACs     = @()
                    ScanTime        = 0
                    Errors          = @()
                    Status          = "Not Responding"
                    DiscoveryMethod = "None"
                    DuplicateMAC    = $false   # true if this IP already appeared with a different MAC (ARP spoof/alias)
                    MultipleIPs     = $false   # true if this MAC was seen on another IP
                }

                $stopwatch = [System.Diagnostics.Stopwatch]::StartNew()

                # ---- Discovery phase: method-controlled (ICMP / TCP / Both / Aggressive) ----
                $discoveryResult = @{ IsAlive = $false; ResponseTime = 0; Method = "None" }
                $dm = "$DiscoveryMethod"  # Stringify enum for cross-runspace safety

                # ICMP: run unless TCP-only mode
                if ($dm -ne 'TCP') {
                    $discoveryResult = Test-ICMPWithRetry -IP $IPAddress -Timeout $TimeoutMs -Retries $MaxRetries
                }

                # TCP probe: run if ICMP failed AND method allows TCP
                if (-not $discoveryResult.IsAlive -and $dm -in @('TCP', 'Both', 'Aggressive')) {
                    $tcpProbePorts = @(80, 443, 22, 445, 135, 139, 3389, 8080, 53, 25)
                    $discoveryResult = Test-TCPProbe -IP $IPAddress -Timeout ([math]::Min($TimeoutMs, 1000)) -Retries $MaxRetries -ProbePorts $tcpProbePorts
                }

                # UDP probe: Aggressive mode only
                if (-not $discoveryResult.IsAlive -and $dm -eq 'Aggressive') {
                    $discoveryResult = Test-UDPProbe -IP $IPAddress -Timeout ([math]::Min($TimeoutMs, 1000))
                }

                $result.IsAlive = $discoveryResult.IsAlive
                $result.ResponseTime = $discoveryResult.ResponseTime
                $result.DiscoveryMethod = $discoveryResult.Method

                if ($result.IsAlive) {
                    $result.Status = "Alive"

                    # ---- Hostname resolution ----
                    $result.Hostname = Resolve-HostName -IP $IPAddress -TimeoutMs $TimeoutMs

                    # ---- MAC address (ARP) ----
                    $macObservations = [System.Collections.Generic.List[string]]::new()

                    function Add-MACObservations {
                        param([string[]]$CandidateMACs)
                        foreach ($candidate in @($CandidateMACs)) {
                            $normalized = Normalize-MACAddress -MACAddress $candidate
                            if ($normalized -and $normalized -notin $macObservations) {
                                $macObservations.Add($normalized)
                            }
                        }
                    }

                    Add-MACObservations -CandidateMACs (Get-MACObservations -IP $IPAddress)

                    # Force neighbor table updates if nothing has been learned yet
                    if ($macObservations.Count -eq 0) {
                        $arpPing = $null
                        try {
                            $arpPing = New-Object System.Net.NetworkInformation.Ping
                            $arpPing.Send($IPAddress, 200) | Out-Null
                        }
                        catch { }
                        finally {
                            if ($arpPing) { $arpPing.Dispose() }
                        }
                        Start-Sleep -Milliseconds 50
                        Add-MACObservations -CandidateMACs (Get-MACObservations -IP $IPAddress)
                    }
                    $result.ObservedMACs = $macObservations.ToArray()
                    $result.MACAddress = if ($macObservations.Count -gt 0) { $macObservations[0] } else { $null }

                    # ---- Port scanning ----
                    if ($EnablePortScanning) {
                        foreach ($port in $PortList) {
                            if (Test-PortWithRetry -IP $IPAddress -Port $port -Timeout $TimeoutMs -Retries $MaxRetries) {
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
                                            # Refine service name from banner
                                            switch -Regex ($banner) {
                                                'nginx' { $serviceInfo.Service = "nginx" }
                                                'Apache' { $serviceInfo.Service = "Apache HTTP" }
                                                'Microsoft-IIS' { $serviceInfo.Service = "IIS" }
                                                'OpenSSH' { $serviceInfo.Service = "OpenSSH" }
                                                'vsftpd' { $serviceInfo.Service = "vsftpd" }
                                                'ProFTPD' { $serviceInfo.Service = "ProFTPD" }
                                                'Postfix' { $serviceInfo.Service = "Postfix SMTP" }
                                                'Exim' { $serviceInfo.Service = "Exim SMTP" }
                                                '220.*FTP' { $serviceInfo.Service = "FTP" }
                                                'SSH-' { $serviceInfo.Service = "SSH" }
                                                'RFB ' { $serviceInfo.Service = "VNC" }
                                                'Redis' { $serviceInfo.Service = "Redis" }
                                            }
                                            # Extract version number
                                            if ($banner -match '(\d+\.\d+[\.\d]*)') { $serviceInfo.Version = $matches[1] }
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

                    # Re-sample after the scan to catch duplicate-IP conflicts that change ARP ownership over time.
                    Start-Sleep -Milliseconds 50
                    Add-MACObservations -CandidateMACs (Get-MACObservations -IP $IPAddress)
                    $result.ObservedMACs = $macObservations.ToArray()
                    if (-not $result.MACAddress -and $macObservations.Count -gt 0) {
                        $result.MACAddress = $macObservations[0]
                    }
                }

                $stopwatch.Stop()
                $result.ScanTime = $stopwatch.ElapsedMilliseconds
                return $result
            }
            catch {
                return @{
                    IPAddress  = $IPAddress
                    Hostname   = $null
                    MACAddress = $null
                    IsAlive    = $false
                    Status     = "Error"
                    Errors     = @($_.Exception.Message)
                    OpenPorts  = @()
                    Services   = @()
                    ScanTime   = 0
                }
            }
        }  # end $scriptBlock

        # -----------------------------------------------------------------------
        # Submit jobs in batches to avoid creating tens-of-thousands of runspace
        # objects at once (critical for /16 or larger ranges)
        # -----------------------------------------------------------------------
        $allJobs = [System.Collections.Generic.List[hashtable]]::new()
        $completedJobs = 0
        $lastProgressReport = Get-Date
        $hostIndex = 0

        Write-Log "Submitting hosts in batches of $batchSize..." -Level ([LogLevel]::INFO)

        while ($hostIndex -lt $HostList.Count -or $allJobs.Count -gt 0) {

            # Fill up to the current dynamic concurrency limit (respects resource-monitor adjustments)
            $activeConcurrencyLimit = [math]::Min($script:currentScanThreads, 1000)
            while ($hostIndex -lt $HostList.Count -and $allJobs.Count -lt $activeConcurrencyLimit) {
                $hostIP = $HostList[$hostIndex++]
                $ps = [powershell]::Create()
                $ps.RunspacePool = $runspacePool
                [void]$ps.AddScript($scriptBlock)
                [void]$ps.AddParameter("IPAddress", $hostIP)
                [void]$ps.AddParameter("PortList", $PortList)
                [void]$ps.AddParameter("TimeoutMs", $TimeoutMs)
                [void]$ps.AddParameter("DiscoveryMethod", $DiscoveryMethod)
                [void]$ps.AddParameter("ServicePorts", $Global:ServicePorts)
                [void]$ps.AddParameter("EnablePortScanning", $EnablePortScanning)
                [void]$ps.AddParameter("EnableServiceDetection", $EnableServiceDetection)
                [void]$ps.AddParameter("MaxRetries", $MaxRetries)

                $allJobs.Add(@{ PS = $ps; Handle = $ps.BeginInvoke(); HostIP = $hostIP })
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
                } else { '?' }
                Write-Log "Progress: $completedJobs/$($HostList.Count) hosts ($pct%) | Active jobs: $($allJobs.Count) | Threads: $($script:currentScanThreads) | ETA: $etaStr" -Level ([LogLevel]::INFO)
                $lastProgressReport = $now
            }
        }

        # Cleanup runspace pool
        $runspacePool.Close()
        $runspacePool.Dispose()

        # -----------------------------------------------------------------------
        # Retry pass — re-scan hosts that threw a job error in the main loop
        # -----------------------------------------------------------------------
        if ($retryQueue.Count -gt 0) {
            Write-Log "Retrying $($retryQueue.Count) host(s) that errored during initial scan..." -Level ([LogLevel]::INFO)
            $retryPoolSize = [math]::Min($retryQueue.Count, 50)
            $retryPool = [runspacefactory]::CreateRunspacePool(1, $retryPoolSize)
            $retryPool.Open()
            $retryJobs = [System.Collections.Generic.List[hashtable]]::new()

            foreach ($retryIP in $retryQueue) {
                $ps = [powershell]::Create()
                $ps.RunspacePool = $retryPool
                [void]$ps.AddScript($scriptBlock)
                [void]$ps.AddParameter("IPAddress", $retryIP)
                [void]$ps.AddParameter("PortList", $PortList)
                [void]$ps.AddParameter("TimeoutMs", $TimeoutMs)
                [void]$ps.AddParameter("DiscoveryMethod", $DiscoveryMethod)
                [void]$ps.AddParameter("ServicePorts", $Global:ServicePorts)
                [void]$ps.AddParameter("EnablePortScanning", $EnablePortScanning)
                [void]$ps.AddParameter("EnableServiceDetection", $EnableServiceDetection)
                [void]$ps.AddParameter("MaxRetries", $MaxRetries)
                $retryJobs.Add(@{ PS = $ps; Handle = $ps.BeginInvoke(); HostIP = $retryIP })
            }

            foreach ($rJob in $retryJobs) {
                try {
                    $res = $rJob.PS.EndInvoke($rJob.Handle)
                    if ($res) { $allResults.AddRange([object[]]$res) }
                }
                catch {
                    Write-Log "Retry also failed for $($rJob.HostIP): $($_.Exception.Message)" -Level ([LogLevel]::WARNING)
                    $allResults.Add(@{
                        IPAddress = $rJob.HostIP; Hostname = $null; MACAddress = $null
                        IsAlive = $false; Status = "JobError"; Errors = @($_.Exception.Message)
                        OpenPorts = @(); Services = @(); ScanTime = 0
                    })
                }
                finally { try { $rJob.PS.Dispose() } catch {} }
            }

            $retryPool.Close()
            $retryPool.Dispose()
            Write-Log "Retry pass complete." -Level ([LogLevel]::INFO)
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
                            ForEach-Object { Normalize-MACAddress -MACAddress $_ } |
                            Where-Object { -not [string]::IsNullOrWhiteSpace($_) } |
                            Sort-Object -Unique
                    )
                }
                elseif ($r.MACAddress) {
                    $normalized = Normalize-MACAddress -MACAddress $r.MACAddress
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

                $r.DuplicateMAC = (
                    -not [string]::IsNullOrWhiteSpace($r.IPAddress) -and
                    $anomalySummary.IPToMACs.Contains($r.IPAddress) -and
                    $anomalySummary.IPToMACs[$r.IPAddress].Count -gt 1
                )
            }
        }

        # Final statistics
        $totalElapsed = (Get-Date) - $scanStartTime
        $liveHosts = ($allResults | Where-Object { $_.IsAlive }).Count
        $totalOpenPorts = ($allResults | Where-Object { $_.OpenPorts } | ForEach-Object { $_.OpenPorts.Count } | Measure-Object -Sum).Sum

        $Global:ScriptConfig.ScannedHosts = $HostList.Count
        $Global:ScriptConfig.LiveHosts = $liveHosts
        $Global:ScriptConfig.TotalOpenPorts = $totalOpenPorts

        Write-Log "Adaptive scan completed successfully!" -Level ([LogLevel]::INFO)
        Write-Log "  - Total time: $([math]::Round($totalElapsed.TotalMinutes, 1)) minutes" -Level ([LogLevel]::INFO)
        Write-Log "  - Hosts scanned: $($HostList.Count)" -Level ([LogLevel]::INFO)
        Write-Log "  - Live hosts found: $liveHosts" -Level ([LogLevel]::INFO)
        Write-Log "  - Total open ports: $totalOpenPorts" -Level ([LogLevel]::INFO)
        Write-Log "  - Final thread count: $($script:currentScanThreads)" -Level ([LogLevel]::INFO)
        
        return $allResults.ToArray()
    }
    catch {
        Write-Log "Adaptive network scan failed: $($_.Exception.Message)" -Level ([LogLevel]::ERROR)
        throw
    }
    finally {
        # Stop resource monitoring
        Stop-ResourceMonitor
        $script:resourceMonitoringActive = $false
        
        Write-Log "Resource monitoring stopped and cleanup completed" -Level ([LogLevel]::INFO)
    }
}

function Get-SystemPerformanceTier {
    <#
    .SYNOPSIS
        Dynamically determine system performance tier based on actual hardware resources
        No hardcoded assumptions - works on any system configuration
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [int]$LogicalProcessors,
        
        [Parameter(Mandatory = $true)]
        [double]$FreeMemoryMB
    )
    
    try {
        # Calculate system performance score based on CPU and Memory
        # CPU component (0-50 points) - logarithmic scaling to handle extreme systems
        $cpuScore = if ($LogicalProcessors -le 1) { 5 }
        elseif ($LogicalProcessors -le 2) { 10 }
        elseif ($LogicalProcessors -le 4) { 20 }
        elseif ($LogicalProcessors -le 8) { 30 }
        elseif ($LogicalProcessors -le 16) { 40 }
        elseif ($LogicalProcessors -le 32) { 45 }
        else { 50 }  # 32+ cores = maximum CPU score
        
        # Memory component (0-50 points) - progressive scaling
        $memoryScore = if ($FreeMemoryMB -lt 1024) { 5 }        # <1GB free
        elseif ($FreeMemoryMB -lt 2048) { 10 }     # 1-2GB free
        elseif ($FreeMemoryMB -lt 4096) { 20 }     # 2-4GB free
        elseif ($FreeMemoryMB -lt 8192) { 30 }     # 4-8GB free
        elseif ($FreeMemoryMB -lt 16384) { 40 }    # 8-16GB free
        elseif ($FreeMemoryMB -lt 32768) { 45 }    # 16-32GB free
        else { 50 }                                # 32GB+ free = maximum memory score
        
        # Calculate total performance score (0-100)
        $totalScore = $cpuScore + $memoryScore
        
        # Determine tier based on total score
        $tier = if ($totalScore -ge 90) { "Ultra" }        # 90-100: Maximum performance systems
        elseif ($totalScore -ge 70) { "High" }      # 70-89: High performance systems
        elseif ($totalScore -ge 50) { "Medium" }    # 50-69: Medium-range systems
        elseif ($totalScore -ge 30) { "Low" }       # 30-49: Low-end systems
        else { "Minimal" }                          # 0-29: Minimal/embedded systems
        
        Write-Log "System Performance Analysis:" -Level ([LogLevel]::DEBUG)
        Write-Log "  - CPU Score: $cpuScore/50" -Level ([LogLevel]::DEBUG)
        Write-Log "  - RAM Score: $memoryScore/50" -Level ([LogLevel]::DEBUG)
        Write-Log "  - Total Score: $totalScore/100" -Level ([LogLevel]::DEBUG)
        Write-Log "  - Performance Tier: $tier" -Level ([LogLevel]::DEBUG)
        
        return $tier
    }
    catch {
        Write-Log "Error determining system performance tier: $($_.Exception.Message)" -Level ([LogLevel]::WARNING)
        return "Medium"  # Safe fallback
    }
}

#endregion

#region 5. REPORTING & OUTPUT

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
        $liveHosts = if ($Global:ScriptConfig.LiveHosts) { $Global:ScriptConfig.LiveHosts } else { ($Results | Where-Object { $_.IsAlive }).Count }
        $totalOpenPorts = if ($Global:ScriptConfig.TotalOpenPorts) { $Global:ScriptConfig.TotalOpenPorts } else { ($Results | Where-Object { $_.OpenPorts } | ForEach-Object { $_.OpenPorts.Count } | Measure-Object -Sum).Sum }
        
        # Generate HTML report using proper PowerShell string building techniques
        $scanRange = if ($script:NetworkRange) { $script:NetworkRange } else { "Interactive Scan" }
        $currentDate = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
        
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
        .col-hidden { display: none; }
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
                        <th class="col-hidden">Multiple IPs</th>
                        <th class="col-hidden">Duplicate MAC</th>
                    </tr>
                    <tr class="filter-row">
                        <th><input type="text" data-col="0" placeholder="Filter..." oninput="applyColumnFilters()"></th>
                        <th><input type="text" data-col="1" placeholder="Filter..." oninput="applyColumnFilters()"></th>
                        <th><input type="text" data-col="2" placeholder="Filter..." oninput="applyColumnFilters()"></th>
                        <th><input type="text" data-col="3" placeholder="Filter..." oninput="applyColumnFilters()"></th>
                        <th><input type="text" data-col="4" placeholder="Filter..." oninput="applyColumnFilters()"></th>
                        <th><input type="text" data-col="5" placeholder="Filter..." oninput="applyColumnFilters()"></th>
                        <th><input type="text" data-col="6" placeholder="Filter..." oninput="applyColumnFilters()"></th>
                        <th class="col-hidden"><input type="text" data-col="7" placeholder="Filter..." oninput="applyColumnFilters()"></th>
                        <th class="col-hidden"><input type="text" data-col="8" placeholder="Filter..." oninput="applyColumnFilters()"></th>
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
                'NotResponding' { 'status-notresponding' }
                default { 'status-unknown' }
            }
            $latency = if ($null -ne $result.ResponseTime -and $result.ResponseTime -gt 0) {
                "$($result.ResponseTime) ms"
            }
            else {
                ''
            }
            # Only add rows with a valid IP and at least one other non-empty field
            $hasData = $result.IPAddress -and (
                $openPortsList -or $servicesList -or $latency -or $result.Status -or $result.MACAddress
            )
            if ($hasData) {
                # Safely encode HTML entities to prevent XSS in the report
                $safeStatus = [System.Web.HttpUtility]::HtmlEncode($(if ($result.Status) { $result.Status } else { 'Unknown' }))
                $safeIPAddress = [System.Web.HttpUtility]::HtmlEncode($result.IPAddress)
                $safeHostname = [System.Web.HttpUtility]::HtmlEncode($(if ($result.Hostname) { $result.Hostname } else { 'N/A' }))
                $safeMAC = [System.Web.HttpUtility]::HtmlEncode($(if ($result.MACAddress) { $result.MACAddress } else { 'N/A' }))
                $safeOpenPorts = [System.Web.HttpUtility]::HtmlEncode($(if ($openPortsList) { $openPortsList } else { 'None' }))
                $safeServices = [System.Web.HttpUtility]::HtmlEncode($(if ($servicesList) { $servicesList } else { 'None' }))
                $safeLatency = [System.Web.HttpUtility]::HtmlEncode($(if ($latency) { $latency } else { 'N/A' }))
                # data-alive attribute used by filterLiveHosts JS
                $isAliveAttr = if ($result.IsAlive) { 'true' } else { 'false' }
                $safeMultipleIPs = [System.Web.HttpUtility]::HtmlEncode($(if ($result.MultipleIPs) { 'Yes' } else { 'No' }))
                $safeDuplicateMAC = [System.Web.HttpUtility]::HtmlEncode($(if ($result.DuplicateMAC) { 'Yes' } else { 'No' }))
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
                            <td class="col-hidden">$safeMultipleIPs</td>
                            <td class="col-hidden">$safeDuplicateMAC</td>
                        </tr>
"@
                [void]$html.AppendLine($tableRow)
            }
        }
        
        # Build the multi-IP / duplicate-MAC anomaly section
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
            [void]$dupMACRows.AppendLine("<tr><td>$safeIP</td><td>$safeMACs</td><td>Possible IP conflict or ARP anomaly</td></tr>")
        }
        
        $hasAnomalies = ($multiIPRows.Length -gt 0) -or ($dupMACRows.Length -gt 0)
        
        # Close HTML structure and add anomaly section + JavaScript
        $anomalyContent = ""
        if ($hasAnomalies) {
            $anomalyContent = @"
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

                <h4 style="margin:10px 0 4px 0;font-size:0.9em;">IPs with Multiple MACs (ARP anomaly)</h4>
                <table>
                    <thead><tr><th>IP Address</th><th>MAC Addresses</th><th>Note</th></tr></thead>
                    <tbody>$($dupMACRows.ToString())</tbody>
                </table>
"@
            }
            $anomalyContent += @"

            </div>
        </div>
"@
        }
        
        $htmlClosing = @"
                </tbody>
            </table>
        </div>

        $anomalyContent

        <div class="footer">
            <p>Report generated on: $currentDate</p>
            <p>Enhanced Network Scanner v2.0</p>
        </div>
    </div>

    <script>
        // Real-time case-insensitive per-column filtering
        function applyColumnFilters() {
            var inputs = document.querySelectorAll('.filter-row input');
            var filters = [];
            inputs.forEach(function(input) {
                filters.push(input.value.toLowerCase());
            });
            var rows = document.querySelectorAll('#resultsTable tbody tr');
            rows.forEach(function(row) {
                var cells = row.querySelectorAll('td');
                var visible = true;
                for (var i = 0; i < filters.length; i++) {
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
            document.querySelectorAll('#resultsTable tbody tr').forEach(function(row) { row.style.display = ''; });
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
            clearFilters();
            document.querySelectorAll('#resultsTable tbody tr').forEach(function(row) {
                row.style.display = (row.getAttribute('data-alive') === 'true') ? '' : 'none';
            });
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
                    Status       = if ($result.Status) { $result.Status } else { 'Unknown' }
                    IPAddress    = $result.IPAddress
                    Hostname     = if ($result.Hostname) { $result.Hostname } else { 'N/A' }
                    MACAddress   = if ($result.MACAddress) { $result.MACAddress } else { 'N/A' }
                    OpenPorts    = $openPortsList
                    Services     = $servicesList
                    Latency      = if ($null -ne $result.ResponseTime -and $result.ResponseTime -gt 0) { "$($result.ResponseTime) ms" } else { 'N/A' }
                    MultipleIPs  = if ($result.MultipleIPs) { 'Yes' } else { 'No' }
                    DuplicateMAC = if ($result.DuplicateMAC) { 'Yes' } else { 'No' }
                })
        }
        
        # Export to CSV
        $csvData | Export-Csv -Path $csvFile -NoTypeInformation -Encoding UTF8
        
        Write-Log "CSV export completed: $csvFile" -Level ([LogLevel]::INFO)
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
        [string]$SMTPServer = "smtp.gmail.com"
    )
    
    try {
        # Create the email message
        $emailMessage = New-Object System.Net.Mail.MailMessage
        $emailMessage.From = $Username
        $emailMessage.To.Add($ToEmail)
        $emailMessage.Subject = $Subject
        $emailMessage.Body = $Body
        $emailMessage.IsBodyHtml = $true
        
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
        Write-Host "                            Enhanced Network Scanner v2.0" -ForegroundColor White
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
        }
        
        # Log scan parameters
        Write-Log "=== Scan Configuration ===" -Level ([LogLevel]::INFO)
        Write-Log "Network Range: $script:NetworkRange" -Level ([LogLevel]::INFO)
        Write-Log "Ports to scan: $($Ports -join ', ')" -Level ([LogLevel]::INFO)
        Write-Log "Timeout: $Timeout ms" -Level ([LogLevel]::INFO)
        Write-Log "Output Path: $OutputPath" -Level ([LogLevel]::INFO)
        Write-Log "Port Scanning: $script:EnablePortScanning" -Level ([LogLevel]::INFO)
        Write-Log "Service Detection: $script:EnableServiceDetection" -Level ([LogLevel]::INFO)
        Write-Log "Discovery Method: $Discovery" -Level ([LogLevel]::INFO)
        Write-Log "Email Notifications: $EnableEmail" -Level ([LogLevel]::INFO)
        Write-Log "Memory Limit: $MemoryLimitMB MB" -Level ([LogLevel]::INFO)
        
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
        
        # Determine optimal thread count
        if (-not $MaxThreads) {
            Write-Log "Auto-calculating optimal thread count based on system resources..." -Level ([LogLevel]::INFO)
            $MaxThreads = Get-OptimalThreadCount -DefaultThreads 500 -TotalTargets $hostList.Count

            # Fetch actual free memory for tier check
            $freeMemForTier = 4096
            try {
                $osInfo = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
                $freeMemForTier = [math]::Round($osInfo.FreePhysicalMemory / 1024)
            }
            catch { }

            # Dynamic validation based on system performance tier
            $systemTier = Get-SystemPerformanceTier -LogicalProcessors ([int]$env:NUMBER_OF_PROCESSORS) -FreeMemoryMB $freeMemForTier
            $minimumThreads = switch ($systemTier) {
                "Ultra" { 500 }
                "High" { 300 }
                "Medium" { 200 }
                "Low" { 100 }
                "Minimal" { 50 }
                default { 100 }
            }
            $maximumThreads = switch ($systemTier) {
                "Ultra" { 5000 }
                "High" { 3000 }
                "Medium" { 2000 }
                "Low" { 1000 }
                "Minimal" { 500 }
                default { 1000 }
            }
            
            if ($MaxThreads -lt $minimumThreads) {
                Write-Log "Calculated thread count too low ($MaxThreads), using minimum of $minimumThreads for $systemTier-tier system" -Level ([LogLevel]::WARNING)
                $MaxThreads = $minimumThreads
            }
            elseif ($MaxThreads -gt $maximumThreads) {
                Write-Log "Calculated thread count extremely high ($MaxThreads), capping at $maximumThreads for $systemTier-tier system stability" -Level ([LogLevel]::WARNING)
                $MaxThreads = $maximumThreads
            }
            
            Write-Log "Using optimized thread count: $MaxThreads (based on $($hostList.Count) targets, $systemTier-tier system)" -Level ([LogLevel]::INFO)
        }
        else {
            Write-Log "Using user-specified thread count: $MaxThreads" -Level ([LogLevel]::INFO)
        }
        
        Write-Log "Using $MaxThreads threads for scanning $($hostList.Count) hosts" -Level ([LogLevel]::INFO)
        
        # Use adaptive scanning for better performance and resource utilization
        $discoveryMethod = [DiscoveryMethod]::$Discovery
        $allResults = Start-AdaptiveNetworkScan -HostList $hostList -PortList $Ports -InitialThreadCount $MaxThreads -TimeoutMs $Timeout -DiscoveryMethod $discoveryMethod -EnablePortScanning $script:EnablePortScanning -EnableServiceDetection $script:EnableServiceDetection -MaxRetries $MaxRetries
        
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
        
        # Send email notification if enabled
        if ($EnableEmail -and $EmailTo -and $SMTPUsername) {
            $securePassword = Read-Host "Enter SMTP password" -AsSecureString
            
            $safeScanRange = [System.Web.HttpUtility]::HtmlEncode($script:NetworkRange)
            $safeReportFile = [System.Web.HttpUtility]::HtmlEncode($Global:ScriptConfig.ReportFile)
            $emailSubject = "Network Scan Report - $script:NetworkRange"
            $emailBody = @"
<html>
<body>
<h2>Network Scan Completed</h2>
<p><strong>Scan Range:</strong> $safeScanRange</p>
<p><strong>Total Hosts:</strong> $($Global:ScriptConfig.TotalHosts)</p>
<p><strong>Live Hosts:</strong> $($Global:ScriptConfig.LiveHosts)</p>
<p><strong>Open Ports Found:</strong> $($Global:ScriptConfig.TotalOpenPorts)</p>
<p><strong>Report File:</strong> $safeReportFile</p>
<p>Please open the attached HTML report for complete scan details including service information and banners.</p>
</body>
</html>
"@
            
            Send-EmailNotification -ToEmail $EmailTo -Subject $emailSubject -Body $emailBody -Username $SMTPUsername -SecurePassword $securePassword -SMTPServer $SMTPServer
        }
        
        # Detect network anomalies from scan results
        $anomalySummary = Get-NetworkAnomalySummary -Results $ScanResults
        $multiIPDevices = $anomalySummary.MultiIPDevices
        $duplicateIPHosts = $anomalySummary.DuplicateIPHosts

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
        if ($multiIPDevices.Count -gt 0 -or $duplicateIPHosts.Count -gt 0) {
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

            Write-Host ""
            Write-Host "  See the HTML report's 'Network Anomalies' section for full details." -ForegroundColor Cyan
            Write-Host "================================================================================================" -ForegroundColor Red
        }
        else {
            Write-Host "Network Anomalies: None detected" -ForegroundColor Green
            Write-Log "No network anomalies (duplicate IPs or multi-IP devices) detected." -Level ([LogLevel]::INFO)
        }

        Write-Host ""
        Write-Host "Report File:" -ForegroundColor Cyan
        Write-Host "  HTML: $($Global:ScriptConfig.ReportFile)" -ForegroundColor White
        Write-Host "  Log:  $($Global:ScriptConfig.LogFile)" -ForegroundColor White
        Write-Host "================================================================================================" -ForegroundColor Green
        
        Write-Log "=== Scan Summary ===" -Level ([LogLevel]::INFO)
        Write-Log "Total Duration: $($totalDuration.ToString('hh\:mm\:ss'))" -Level ([LogLevel]::INFO)
        Write-Log "Hosts Scanned: $($Global:ScriptConfig.ScannedHosts)" -Level ([LogLevel]::INFO)
        Write-Log "Live Hosts: $($Global:ScriptConfig.LiveHosts)" -Level ([LogLevel]::INFO)
        Write-Log "Open Ports: $($Global:ScriptConfig.TotalOpenPorts)" -Level ([LogLevel]::INFO)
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
