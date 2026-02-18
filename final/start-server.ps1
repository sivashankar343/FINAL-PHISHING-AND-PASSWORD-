# PhishGuard - Start Server Script
# Run this to start the PhishGuard web server

Write-Host ""
Write-Host "🛡️  Starting PhishGuard Server..." -ForegroundColor Cyan
Write-Host ""

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$serverScript = Join-Path $scriptDir "server.py"

# Check if server.py exists
if (-not (Test-Path $serverScript)) {
    Write-Host "❌ server.py not found in: $scriptDir" -ForegroundColor Red
    exit 1
}

# Check if Python is available
$pythonCmd = $null
foreach ($cmd in @("python", "python3", "py")) {
    try {
        $ver = & $cmd --version 2>&1
        if ($ver -match "Python") {
            $pythonCmd = $cmd
            Write-Host "✅ Found: $ver" -ForegroundColor Green
            break
        }
    } catch {}
}

if (-not $pythonCmd) {
    Write-Host "❌ Python not found. Please install Python from https://python.org" -ForegroundColor Red
    exit 1
}

Write-Host ""
Write-Host "🌐  Server will be available at: http://localhost:3000" -ForegroundColor Yellow
Write-Host "🔐  Login page: http://localhost:3000/login.html" -ForegroundColor Yellow
Write-Host "    Press Ctrl+C to stop the server." -ForegroundColor Gray
Write-Host ""

# Start the server
& $pythonCmd $serverScript
