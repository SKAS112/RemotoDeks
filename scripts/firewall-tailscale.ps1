# Deja el firewall de Windows con UNA sola regla para RemotoDeks:
#   - solo conexiones ENTRANTES TCP a los puertos 47900-47910,
#   - solo desde Tailscale (100.64.0.0/10),
#   - solo para el .exe indicado.
# Quita antes las reglas que Windows creó al aceptar su aviso (que dejaban entrar desde redes
# públicas y desde cualquier IP).
#
# Ejecutar en PowerShell COMO ADMINISTRADOR, en cada PC donde se use RemotoDeks:
#   powershell -ExecutionPolicy Bypass -File .\scripts\firewall-tailscale.ps1 -Exe "C:\ruta\RemotoDeks.exe"
#
# Si después mueves o renombras el .exe, vuelve a ejecutarlo con la ruta nueva.
param(
    [Parameter(Mandatory = $true)]
    [string]$Exe
)

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) {
    Write-Host "Abre PowerShell como administrador y vuelve a ejecutarlo." -ForegroundColor Red
    exit 1
}
if (-not (Test-Path $Exe)) {
    Write-Host "No encuentro el programa: $Exe" -ForegroundColor Red
    exit 1
}
$exePath = (Resolve-Path $Exe).Path

# 1. Quitar las reglas viejas de cualquier remotodeks.exe y la nuestra si ya existía.
$viejas = Get-NetFirewallApplicationFilter -ErrorAction SilentlyContinue |
    Where-Object { $_.Program -like "*remotodeks*" } |
    Get-NetFirewallRule -ErrorAction SilentlyContinue
$viejas += Get-NetFirewallRule -DisplayName "RemotoDeks (solo Tailscale)" -ErrorAction SilentlyContinue
$viejas | Where-Object { $_ } | ForEach-Object {
    Write-Host "Quito la regla: $($_.DisplayName) ($($_.Profile))"
    Remove-NetFirewallRule -Name $_.Name
}

# 2. Una sola regla, acotada.
New-NetFirewallRule `
    -DisplayName "RemotoDeks (solo Tailscale)" `
    -Description "Conexión directa de RemotoDeks: solo TCP 47900-47910 y solo desde Tailscale." `
    -Direction Inbound -Action Allow `
    -Program $exePath -Protocol TCP -LocalPort 47900-47910 `
    -RemoteAddress 100.64.0.0/10 -Profile Any | Out-Null

Write-Host "Listo: solo Tailscale puede llegar a $exePath (TCP 47900-47910)." -ForegroundColor Green
