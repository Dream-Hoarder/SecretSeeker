<#
.SYNOPSIS
    Hybrid Token Finder - PowerShell Front-End Wrapper.
    This script provides a user interface to interact with the Python scanning engine.

.DESCRIPTION
    This script prompts the user for a path to scan (file or directory),
    whether to scan recursively (if a directory), and an optional output file path.
    It then invokes the Python scanning engine (`app/scanner.py`) with the
    provided arguments and displays the results.
    It includes basic logging.

.PARAMETER PythonScriptPath
    The full path to the main Python scanning engine script (e.g., 'C:\HybridTokenFinder\app\scanner.py').
    If not provided, it defaults to '.\app\scanner.py' relative to the script's root.

.PARAMETER ConfigDirPath
    The full path to the configuration directory (e.g., 'C:\HybridTokenFinder\config').
    If not provided, it defaults to '.\config' relative to the script's root.

.EXAMPLE
    .\token-finder.ps1
    (This will prompt for all necessary inputs)

.EXAMPLE
    .\token-finder.ps1 -PythonScriptPath 'D:\MyTools\app\scanner.py' -ConfigDirPath 'D:\MyTools\config'

.NOTES
    - Requires Python 3.x to be installed and accessible via the 'python' command in PATH.
    - Ensure the Python project structure (app/, config/) is correctly set up relative to this script,
      or provide explicit paths via parameters.
    - For real-world use, consider more robust error handling, logging, and UI.
#>

param(
    [string]$PythonScriptPath = (Join-Path (Split-Path $PSScriptRoot -Parent) "app\scanner.py"),
    [string]$ConfigDirPath = (Join-Path (Split-Path $PSScriptRoot -Parent) "config")
)

# Determine the root directory of the project based on the PowerShell script's location
# This assumes the PowerShell script is in 'powershell' and the root is one level up.
$ProjectRoot = Split-Path $PSScriptRoot -Parent

# --- Configuration ---
$LogFilePath = Join-Path $ProjectRoot "output\scan_log.txt" # Log to the output folder

# --- Helper Functions ---
function Write-Log {
    param(
        [string]$Message,
        [string]$Level = "INFO" # INFO, WARN, ERROR
    )
    $Timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $LogEntry = "[$Timestamp] [$Level] $Message"
    Add-Content -Path $LogFilePath -Value $LogEntry -Encoding UTF8
    Write-Host $LogEntry # Also print to console
}

function Get-ValidatedPath {
    param(
        [string]$PromptMessage,
        [string]$PathType = "Any" # "Any", "File", "Directory"
    )
    $IsValidPath = $false
    $Path = ""
    while (-not $IsValidPath) {
        $Path = Read-Host $PromptMessage
        if ([string]::IsNullOrWhiteSpace($Path)) {
            Write-Log "Path cannot be empty. Please try again." "WARN"
        } elseif (-not (Test-Path -Path $Path)) {
            Write-Log "The specified path '$Path' does not exist. Please try again." "WARN"
        } elseif ($PathType -eq "File" -and -not (Test-Path -Path $Path -PathType Leaf)) {
            Write-Log "The specified path '$Path' is not a file. Please try again." "WARN"
        } elseif ($PathType -eq "Directory" -and -not (Test-Path -Path $Path -PathType Container)) {
            Write-Log "The specified path '$Path' is not a directory. Please try again." "WARN"
        } else {
            $IsValidPath = $true
        }
    }
    return $Path
}

# --- Main Script Logic ---
Write-Log "Starting Hybrid Token Finder..." "INFO"
Write-Log "Python Script Path: $PythonScriptPath" "INFO"
Write-Log "Configuration Directory Path: $ConfigDirPath" "INFO"
Write-Log "Log File Path: $LogFilePath" "INFO"

# Ensure output directory exists for logs
if (-not (Test-Path -Path (Split-Path $LogFilePath -Parent) -PathType Container)) {
    try {
        New-Item -ItemType Directory -Path (Split-Path $LogFilePath -Parent) -Force | Out-Null
        Write-Log "Created output directory: $(Split-Path $LogFilePath -Parent)" "INFO"
    } catch {
        Write-Log "Error creating output directory for logs: $($_.Exception.Message)" "ERROR"
    }
}


if (-not (Test-Path -Path $PythonScriptPath -PathType Leaf)) {
    Write-Log "Error: Python scanning engine script not found at '$PythonScriptPath'. Please ensure it exists." "ERROR"
    Write-Log "Exiting." "INFO"
    exit 1
}

if (-not (Test-Path -Path $ConfigDirPath -PathType Container)) {
    Write-Log "Error: Configuration directory not found at '$ConfigDirPath'. Please ensure it exists." "ERROR"
    Write-Log "Exiting." "INFO"
    exit 1
}

# 1. Get path to scan
$ScanPath = Get-ValidatedPath "Enter the path to scan (file or directory): "
Write-Log "Scan Path: $ScanPath" "INFO"

# 2. Determine if recursive scan is needed (if path is a directory)
$RecursiveSwitch = ""
if ((Get-Item $ScanPath).PSIsContainer) { # Check if it's a directory
    $ConfirmRecursive = Read-Host "Scan recursively? (y/n)"
    if ($ConfirmRecursive -eq 'y' -or $ConfirmRecursive -eq 'Y') {
        $RecursiveSwitch = "-r"
        Write-Log "Recursive scan enabled." "INFO"
    } else {
        Write-Log "Recursive scan disabled." "INFO"
    }
}

# 3. Get optional output file path
$OutputFilePath = Read-Host "Enter optional path to save JSON results file (e.g., C:\report.json), or leave blank for console output: "
if (-not ([string]::IsNullOrWhiteSpace($OutputFilePath))) {
    # Validate and create directory for output file
    $OutputDirectory = Split-Path -Path $OutputFilePath -Parent
    if (-not (Test-Path -Path $OutputDirectory -PathType Container)) {
        Write-Log "Output directory '$OutputDirectory' does not exist. Creating it." "INFO"
        try {
            New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
        } catch {
            Write-Log "Error creating output directory '$OutputDirectory': $($_.Exception.Message)" "ERROR"
            $OutputFilePath = "" # Revert to console output if directory creation fails
            Write-Log "Reverting to console output due to directory creation failure." "WARN"
        }
    }
    Write-Log "Results will be saved to: $OutputFilePath" "INFO"
} else {
    Write-Log "Results will be printed to console." "INFO"
}

# 4. Construct Python command
$PythonArgs = @(
    "-p", "`"$ScanPath`"", # Quote path to handle spaces
    $RecursiveSwitch, # Will be empty string if not recursive
    "-c", "`"$ConfigDirPath`"" # Quote config path
)
if (-not ([string]::IsNullOrWhiteSpace($OutputFilePath))) {
    $PythonArgs += @("-o", "`"$OutputFilePath`"") # Quote output path
}

# Filter out empty string from $PythonArgs if $RecursiveSwitch was empty
$PythonArgs = $PythonArgs | Where-Object { -not [string]::IsNullOrEmpty($_) }

$PythonCommand = "python"
$FullCommand = "$PythonCommand `"$PythonScriptPath`" $($PythonArgs -join ' ')"
Write-Log "Executing Python command: $FullCommand" "INFO"

# 5. Execute Python script
try {
    # Use Invoke-Expression for simplicity, but Start-Process is more robust for background tasks
    # Redirect stderr to stdout (2>&1) so Python errors are captured in $PythonOutput
    $PythonOutput = Invoke-Expression $FullCommand 2>&1 | Out-String
    Write-Log "Python script execution completed." "INFO"

    # If output was to console, display it here
    if ([string]::IsNullOrWhiteSpace($OutputFilePath)) {
        Write-Host "`n--- Python Scan Output ---"
        Write-Host $PythonOutput
        Write-Host "--- End Python Scan Output ---`n"
    } else {
        Write-Host "`nScan results have been saved to '$OutputFilePath'."
    }

} catch {
    Write-Log "Error executing Python script: $($_.Exception.Message)" "ERROR"
    # Attempt to get inner exception message if available
    if ($_.Exception.InnerException) {
        Write-Log "Python Inner Exception: $($_.Exception.InnerException.Message)" "ERROR"
    }
    Write-Host "`n--- Python Execution Error ---"
    Write-Host $_.Exception.Message
    Write-Host "--- End Python Execution Error ---`n"
}

Write-Log "Hybrid Token Finder finished." "INFO"

