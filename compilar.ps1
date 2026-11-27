# Compila RemotoDeks y deja el programa listo en dist\RemotoDeks.exe (el ÚNICO .exe a usar).
#   .\compilar.ps1          compila y copia
#   .\compilar.ps1 -Tests   corre antes las pruebas
param([switch]$Tests)
Set-Location $PSScriptRoot
$env:CARGO_INCREMENTAL = "0"

# No se conservan versiones viejas: si un remotodeks.exe estaba abierto se aparta como
# "remotodeks-viejo-*.exe" para poder compilar, y aquí se borra en cuanto ya no está en uso.
Get-ChildItem target\release\remotodeks-viejo-*.exe -ErrorAction SilentlyContinue |
    Remove-Item -Force -ErrorAction SilentlyContinue
if (Get-Process remotodeks -ErrorAction SilentlyContinue | Where-Object { $_.Path -like "*\target\release\remotodeks.exe" }) {
    $viejo = "remotodeks-viejo-{0}.exe" -f (Get-Date -Format HHmmss)
    Rename-Item target\release\remotodeks.exe $viejo
    Write-Host "RemotoDeks estaba abierto: la versión vieja se apartó y se borrará la próxima vez." -ForegroundColor Yellow
}

if ($Tests) {
    cargo test
    if ($LASTEXITCODE) { Write-Host "Fallaron pruebas: no se compila." -ForegroundColor Red; exit 1 }
}
cargo build --release
if ($LASTEXITCODE) {
    Write-Host "No compiló. Si dice 'Acceso denegado', hay un remotodeks.exe abierto desde target\release." -ForegroundColor Red
    exit 1
}
New-Item -ItemType Directory -Force dist | Out-Null
try {
    Copy-Item target\release\remotodeks.exe dist\RemotoDeks.exe -Force -ErrorAction Stop
} catch {
    Write-Host "dist\RemotoDeks.exe está abierto: ciérralo y vuelve a ejecutar este script." -ForegroundColor Red
    exit 1
}
$version = git rev-parse --short HEAD
Write-Host "Listo: dist\RemotoDeks.exe (versión $version)" -ForegroundColor Green
