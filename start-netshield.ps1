# NetShield AI - Windows Startup Script
Write-Host "Starting NetShield AI..." -ForegroundColor Cyan

# Check if Docker is running
docker info 2>$null
if ($LASTEXITCODE -ne 0) {
    Write-Host "Docker is not running. Please start Docker Desktop first." -ForegroundColor Red
    exit 1
}

# Check if .env.staging exists
if (-not (Test-Path ".env.staging")) {
    Write-Host "Creating .env.staging from template..." -ForegroundColor Yellow
    copy .env.staging.example .env.staging
    Write-Host "Please edit .env.staging with your SECRET_KEY and POSTGRES_PASSWORD" -ForegroundColor Yellow
    notepad .env.staging
    Write-Host "Press Enter after saving .env.staging..." -ForegroundColor Yellow
    Read-Host
}

# Start services
Write-Host "Starting Docker Compose services..." -ForegroundColor Green
docker-compose -f docker-compose.staging.yml up -d

# Wait for services
Write-Host "Waiting for services to be ready..." -ForegroundColor Yellow
Start-Sleep -Seconds 30

# Check health
Write-Host "Checking backend health..." -ForegroundColor Yellow
try {
    $response = Invoke-WebRequest -Uri "http://localhost:8000/api/v1/health" -UseBasicParsing
    Write-Host "Backend health: $($response.Content)" -ForegroundColor Green
} catch {
    Write-Host "Backend health check failed. Check logs." -ForegroundColor Red
}

Write-Host ""
Write-Host "NetShield AI is running!" -ForegroundColor Green
Write-Host "Frontend: http://localhost" -ForegroundColor Cyan
Write-Host "Backend: http://localhost:8000" -ForegroundColor Cyan
Write-Host "API Docs: http://localhost:8000/docs" -ForegroundColor Cyan
Write-Host ""
Write-Host "Login: admin / ChangeMe123!" -ForegroundColor Yellow
