$ErrorActionPreference = "Stop"

$DeployDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $DeployDir

Write-Host "[1/3] Bootstrapping local Ed25519 keys & .env (idempotent)..." -ForegroundColor Cyan
python bootstrap.py
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "[2/3] Building & starting Aegis stack (loopback-only)..." -ForegroundColor Cyan
docker compose -f docker-compose.yml up -d --build --wait
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "[3/3] Running post-boot health & Control Plane node sync smoke check..." -ForegroundColor Cyan
python smoke_check.py --env-file "$DeployDir\.env"
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host ""
Write-Host "Aegis Zero-Trust Stack ONLINE:" -ForegroundColor Green
Write-Host "  Control Plane UI : http://127.0.0.1:8090/ui"
Write-Host "  Action Firewall  : http://127.0.0.1:8081/"
Write-Host "  RAG Ingest API   : http://127.0.0.1:8082/health"
Write-Host "  Tenant Vault API : http://127.0.0.1:8083/health"
Write-Host ""
Write-Host "Stop stack with: docker compose -f `"$DeployDir\docker-compose.yml`" down" -ForegroundColor Yellow
