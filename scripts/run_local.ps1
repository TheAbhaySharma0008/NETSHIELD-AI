$ErrorActionPreference = "Stop"
Set-Location (Split-Path $PSScriptRoot -Parent)

if (-not (Test-Path ".\.env")) {
    Copy-Item ".\.env.example" ".\.env"
}

# Local development defaults.
(Get-Content ".\.env") `
  -replace '^DATABASE_URL=.*$', 'DATABASE_URL=sqlite:///./netshield_ai.db' `
  -replace '^APP_ENV=.*$', 'APP_ENV=development' |
  Set-Content ".\.env"

if (-not (Test-Path ".\venv\Scripts\python.exe")) {
    python -m venv venv
}
& ".\venv\Scripts\python.exe" -m pip install --upgrade pip
& ".\venv\Scripts\python.exe" -m pip install -r requirements.txt
& ".\venv\Scripts\python.exe" scripts/setup_db.py
& ".\venv\Scripts\python.exe" -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000 --reload
