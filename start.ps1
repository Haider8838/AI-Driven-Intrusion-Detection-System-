# Starts the whole ChainGuard prototype:
#   1. Python environment and Node packages (first run only)
#   2. local Hardhat blockchain node
#   3. contract deployment
#   4. model training (first run only)
#   5. dashboard at http://127.0.0.1:5000
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

$python = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"

if (-not (Test-Path $python)) {
    Write-Host "Creating Python environment..."
    python -m venv .venv
    & $python -m pip install -q --upgrade pip
    & $python -m pip install -q -r requirements.txt
}
if (-not (Test-Path "node_modules")) {
    Write-Host "Installing Node packages..."
    npm install
}

function Test-Node {
    try {
        $body = '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}'
        Invoke-RestMethod -Uri "http://127.0.0.1:8545" -Method Post -Body $body `
            -ContentType "application/json" -TimeoutSec 2 | Out-Null
        return $true
    } catch { return $false }
}

if (Test-Node) {
    Write-Host "Blockchain node already running on port 8545."
} else {
    Write-Host "Starting Hardhat blockchain node..."
    Start-Process -FilePath "cmd.exe" -ArgumentList "/c", "npx hardhat node" `
        -WorkingDirectory $PSScriptRoot -WindowStyle Minimized
    $ready = $false
    foreach ($i in 1..60) {
        if (Test-Node) { $ready = $true; break }
        Start-Sleep -Seconds 1
    }
    if (-not $ready) { throw "Hardhat node did not start on port 8545." }
}

Write-Host "Deploying the ChainGuard contract..."
npx hardhat run scripts/deploy.js --network localhost
if ($LASTEXITCODE -ne 0) { throw "Contract deployment failed." }

if (-not (Test-Path "models\ids_model.joblib")) {
    Write-Host "Training the intrusion detection model (about one minute)..."
    & $python -m chainguard.train
    if ($LASTEXITCODE -ne 0) { throw "Model training failed." }
}

Write-Host ""
Write-Host "Dashboard: http://127.0.0.1:5000   (Ctrl+C to stop)"
Start-Process "http://127.0.0.1:5000"
& $python -m chainguard.app
