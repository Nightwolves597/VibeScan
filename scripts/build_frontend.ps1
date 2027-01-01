#Requires -Version 5.1
# Build the Flutter web bundle offline-ready and mirror it into backend\static\web
# (committed; served by FastAPI). Contributor-only: end users never run Flutter.
$ErrorActionPreference = 'Stop'

$Root = Split-Path -Parent $PSScriptRoot
$Frontend = Join-Path $Root 'frontend'
$Dest = Join-Path $Root 'backend\static\web'

if (-not (Get-Command flutter -ErrorAction SilentlyContinue)) {
  Write-Host 'ERROR: flutter not found on PATH (need Flutter 3.47.x).'
  exit 2
}

Push-Location $Frontend
try {
  & flutter --version | Select-Object -First 1
  & flutter pub get
  if ($LASTEXITCODE -ne 0) { throw "flutter pub get failed ($LASTEXITCODE)" }
  & flutter build web --release --csp --no-web-resources-cdn
  if ($LASTEXITCODE -ne 0) { throw "flutter build web failed ($LASTEXITCODE)" }
} finally {
  Pop-Location
}

$Python = Join-Path $Root 'backend\.venv\Scripts\python.exe'
if (-not (Test-Path $Python)) { $Python = 'python' }
& $Python -I (Join-Path $Root 'scripts\sort_wasm_hashes.py') (Join-Path $Frontend 'build\web')
if ($LASTEXITCODE -ne 0) { throw "sort_wasm_hashes failed ($LASTEXITCODE)" }

New-Item -ItemType Directory -Force -Path $Dest | Out-Null
& robocopy (Join-Path $Frontend 'build\web') $Dest /MIR /NFL /NDL /NJH /NJS /NP
if ($LASTEXITCODE -ge 8) { throw "robocopy failed ($LASTEXITCODE)" }

& $Python -I (Join-Path $Root 'scripts\check_build_stamp.py') --repo $Root --write
if ($LASTEXITCODE -ne 0) { throw "check_build_stamp failed ($LASTEXITCODE)" }

Write-Host 'Bundle copied to backend\static\web. Commit it together with .build-stamp.'
exit 0
