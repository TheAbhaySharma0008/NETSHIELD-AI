# NetShield AI - one-click demo for Windows PowerShell
# Run from the project root:   powershell -ExecutionPolicy Bypass -File scripts\run_demo.ps1
# Sets up Python, starts the backend, runs the end-to-end API demo, and opens the API docs.

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
Write-Host "NetShield AI demo - project folder: $root" -ForegroundColor Cyan

# 1. Python virtual environment (Python 3.11 recommended; 3.13 cannot install the pinned packages)
if (-not (Test-Path "venv\Scripts\python.exe")) {
    Write-Host "Creating virtual environment..." -ForegroundColor Yellow
    $made = $false
    if (Get-Command py -ErrorAction SilentlyContinue) {
        & py -3.11 -m venv venv
        if ($LASTEXITCODE -eq 0) { $made = $true }
    }
    if (-not $made) {
        Write-Host "Python 3.11 launcher not found; using the default python." -ForegroundColor Yellow
        & python -m venv venv
        if ($LASTEXITCODE -ne 0) { throw "Could not create a virtual environment. Install Python 3.11 from python.org." }
    }
}
$py = Join-Path $root "venv\Scripts\python.exe"

# 2. Dependencies
Write-Host "Installing dependencies (first run takes a few minutes)..." -ForegroundColor Yellow
& $py -m pip install --quiet --upgrade pip
& $py -m pip install --quiet -r requirements.txt
if ($LASTEXITCODE -ne 0) { throw "pip install failed. Check that you are using Python 3.11." }

# 3. Configuration, database and admin account
if (-not (Test-Path ".env")) { Copy-Item ".env.example" ".env" }
(Get-Content ".env") -replace '^APP_ENV=.*', 'APP_ENV=development' -replace '^RATE_LIMIT_REQUESTS=.*', 'RATE_LIMIT_REQUESTS=600' | Set-Content ".env"
& $py scripts\setup_db.py
& $py scripts\create_admin.py

# 4. Start the backend in its own window
Write-Host "Starting the backend on http://127.0.0.1:8000 ..." -ForegroundColor Yellow
Start-Process -FilePath $py -ArgumentList "-m", "uvicorn", "backend.app.main:app", "--host", "127.0.0.1", "--port", "8000" -WorkingDirectory $root

$ok = $false
for ($i = 0; $i -lt 30; $i++) {
    Start-Sleep -Seconds 2
    try {
        $h = Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/v1/health" -TimeoutSec 3
        if ($h.status -eq "ok") { $ok = $true; break }
    } catch { }
}
if (-not $ok) { throw "The backend did not start. Look at the backend window for the error." }
Write-Host "Backend is running." -ForegroundColor Green

# 5. End-to-end demo through the API
& $py scripts\api_demo.py

# 6. Open the dashboard (the backend serves it from frontend\dist; no Node.js needed)
Start-Process "http://127.0.0.1:8000/"
Write-Host ""
Write-Host "Dashboard opened: http://127.0.0.1:8000/   (log in as admin / ChangeMe123!)" -ForegroundColor Cyan
Write-Host "API docs:         http://127.0.0.1:8000/docs (Authorize with the token printed above)" -ForegroundColor Cyan
Write-Host "Close the backend window to stop the server." -ForegroundColor Cyan
