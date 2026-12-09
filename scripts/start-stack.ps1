# One-click local stack launcher: QuickRelay (TURN + /admin) + QuickMeet (Signaling)
$ErrorActionPreference = "Stop"

Write-Host "[1/2] Starting QuickRelay (TURN :3478 + /admin :9090)..." -ForegroundColor Cyan
$qr = Start-Process -FilePath "F:\src\QuickRelay\target\debug\quickrelay.exe" `
    -ArgumentList "--config", "F:\src\QuickRelay\config.example.toml" -PassThru

Write-Host "[2/2] Starting QuickMeet Signaling (:8081)..." -ForegroundColor Green
$env:QM_NETWORK_BIND_HOST = "127.0.0.1"
$qm = Start-Process -FilePath "F:\src\QuickMeet\target\debug\qm-demo.exe" `
    -ArgumentList "--signal", "--bind", "127.0.0.1" -PassThru

Start-Sleep -Seconds 1
Write-Host "QuickRelay Admin Console: http://127.0.0.1:9090/admin" -ForegroundColor Yellow
Write-Host "Press Ctrl+C or Enter to stop both services."
Read-Host | Out-Null

if (-not $qr.HasExited) { Stop-Process -Id $qr.Id -Force }
if (-not $qm.HasExited) { Stop-Process -Id $qm.Id -Force }
Write-Host "Stopped."
