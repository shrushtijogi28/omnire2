# OmniRE One-Command Hackathon Demo Launcher (Windows PowerShell)
# Starts FastAPI backend without --reload (:8000) and Vite production preview (:4173).

$ErrorActionPreference = "Stop"

$RootDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$BackendDir = Join-Path $RootDir "backend"
$VenvDir = Join-Path $BackendDir ".venv"
$VenvPython = Join-Path $VenvDir "Scripts\python.exe"
$VenvUvicorn = Join-Path $VenvDir "Scripts\uvicorn.exe"
$BackendProc = $null

Write-Host "=== OmniRE Live Demo Launcher (Windows) ===" -ForegroundColor Cyan

# 1. Check prerequisites
foreach ($cmd in @("python", "node", "npm")) {
    if (-not (Get-Command $cmd -ErrorAction SilentlyContinue)) {
        throw "'$cmd' is not installed or not on PATH."
    }
}

# 2. Ensure .env exists
$EnvPath = Join-Path $RootDir ".env"
if (-not (Test-Path $EnvPath)) {
    Write-Host "Creating .env from .env.example..."
    Copy-Item (Join-Path $RootDir ".env.example") $EnvPath
}

# 3. Prepare Python venv & dependencies
if (-not (Test-Path $VenvPython)) {
    Write-Host "Creating Python virtual environment at backend\.venv..."
    python -m venv $VenvDir
}

& $VenvPython -c "import fastapi, uvicorn, multipart, yara, pefile, elftools, capstone, unicorn" 2>$null
if ($LASTEXITCODE -ne 0) {
    Write-Host "Installing Python backend dependencies..."
    & $VenvPython -m pip install -r (Join-Path $BackendDir "requirements.txt")
}

# 4. Install frontend deps & build production bundle
Push-Location $RootDir
try {
    if (-not (Test-Path (Join-Path $RootDir "node_modules"))) {
        Write-Host "Installing frontend dependencies..."
        npm ci
    }
    Write-Host "Building production frontend bundle (stable mode, no dev HMR)..."
    npm run build

    # 5. Start FastAPI backend without --reload
    Write-Host "Starting FastAPI backend on http://localhost:8000 ..."
    $BackendProc = Start-Process -FilePath $VenvUvicorn `
        -ArgumentList "app.main:app", "--host", "127.0.0.1", "--port", "8000" `
        -WorkingDirectory $BackendDir `
        -PassThru `
        -NoNewWindow

    # 6. Wait for backend health check
    $Healthy = $false
    for ($i = 0; $i -lt 30; $i++) {
        try {
            $resp = Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/v1/health" -TimeoutSec 2
            if ($resp.status -eq "ok") {
                $Healthy = $true
                Write-Host "Backend healthy! Active engines:" -ForegroundColor Green
                $resp.engines.PSObject.Properties | ForEach-Object {
                    Write-Host ("  - {0}: {1}" -f $_.Name, $_.Value.active)
                }
                break
            }
        } catch {
            Start-Sleep -Milliseconds 500
        }
    }

    if (-not $Healthy) {
        throw "Backend failed to respond at http://localhost:8000/api/v1/health"
    }

    Write-Host ""
    Write-Host "============================================" -ForegroundColor Green
    Write-Host "  OmniRE Demo Ready!"
    Write-Host "  Frontend: http://localhost:4173/"
    Write-Host "  Backend : http://localhost:8000/docs"
    Write-Host "  Press Ctrl+C to stop both servers."
    Write-Host "============================================" -ForegroundColor Green
    Write-Host ""

    npm run preview -- --host 127.0.0.1 --port 4173 --strictPort
}
finally {
    Pop-Location
    if ($null -ne $BackendProc -and -not $BackendProc.HasExited) {
        Write-Host "`nStopping FastAPI backend..."
        Stop-Process -Id $BackendProc.Id -Force -ErrorAction SilentlyContinue
    }
    Write-Host "Stopped."
}
