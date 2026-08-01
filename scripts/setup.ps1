# Bootstrap shim: find a Python and hand over to setup_local.py.
#
# Deliberately contains no logic. Everything real lives in the Python script so there is
# only one implementation to keep correct — a .ps1/.sh pair that drift apart is how the
# previous setup instructions rotted.
#
# Windows PowerShell 5.1 compatible: no &&, no ternary, no null-coalescing.

$ErrorActionPreference = "Stop"

$python = $null
foreach ($candidate in @("py", "python", "python3")) {
    $cmd = Get-Command $candidate -ErrorAction SilentlyContinue
    if ($cmd) {
        # The Windows Store stub reports as python.exe but exits without running.
        if ($candidate -eq "py") { $python = @("py", "-3") } else { $python = @($candidate) }
        break
    }
}

if (-not $python) {
    Write-Error "No Python found. Install Python 3.10+ from https://www.python.org/downloads/ and re-run."
    exit 1
}

$script = Join-Path $PSScriptRoot "setup_local.py"
& $python[0] $python[1..($python.Length - 1)] $script @args
exit $LASTEXITCODE
