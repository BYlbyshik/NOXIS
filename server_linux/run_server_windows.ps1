$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
$pythonPath = Join-Path $PSScriptRoot '.venv/Scripts/python.exe'
if (-not (Test-Path -LiteralPath $pythonPath)) {
    & py -3.12 -m venv .venv
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}
$marker = Get-Item -LiteralPath '.venv/.dependencies-installed' -ErrorAction SilentlyContinue
if (-not $marker -or (Get-Item -LiteralPath 'requirements.txt').LastWriteTimeUtc -gt $marker.LastWriteTimeUtc) {
    & $pythonPath -m pip install -r requirements.txt
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    New-Item -ItemType File -Path '.venv/.dependencies-installed' -Force | Out-Null
}
& $pythonPath -X utf8 noxis_bridge_server.py @args
exit $LASTEXITCODE
