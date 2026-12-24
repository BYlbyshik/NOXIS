$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest
Set-Location $PSScriptRoot

$pyExe = $null
$pyPrefix = @()

if (Get-Command py -ErrorAction SilentlyContinue) {
    $v = & py -3.12 -c "import struct,sys; print('%d.%d;%d' % (sys.version_info.major, sys.version_info.minor, struct.calcsize('P')*8))" 2>$null
    if ($LASTEXITCODE -eq 0 -and $v -eq "3.12;64") {
        $pyExe = "py"
        $pyPrefix = @("-3.12")
    }
}
if (-not $pyExe -and (Get-Command python -ErrorAction SilentlyContinue)) {
    $v = & python -c "import struct,sys; print('%d.%d;%d' % (sys.version_info.major, sys.version_info.minor, struct.calcsize('P')*8))" 2>$null
    if ($LASTEXITCODE -eq 0 -and $v -eq "3.12;64") {
        $pyExe = "python"
        $pyPrefix = @()
    }
}
if (-not $pyExe) {
    throw "Python 3.12 x64 not found. Install CPython 3.12 x64 from python.org."
}
Write-Host "[1/7] Python 3.12 x64 detected"

# Run the source-only security/syntax preflight before creating or touching the
# dependency venv.  This makes a real leaked session/config fail immediately.
& $pyExe @pyPrefix .\tools\preflight_build.py --mode windows
if ($LASTEXITCODE -ne 0) { throw "Source preflight failed." }
Write-Host "[2/7] Source preflight passed"

if (Test-Path .\.build-venv\Scripts\python.exe) {
    & .\.build-venv\Scripts\python.exe -c "import struct,sys; assert sys.version_info[:2] == (3,12) and struct.calcsize('P')*8 == 64" 2>$null
    if ($LASTEXITCODE -ne 0) {
        Remove-Item -Recurse -Force .\.build-venv
    }
}
if (-not (Test-Path .\.build-venv\Scripts\python.exe)) {
    & $pyExe @pyPrefix -m venv .build-venv
    if ($LASTEXITCODE -ne 0) { throw "Unable to create .build-venv." }
}
$venvPy = (Resolve-Path .\.build-venv\Scripts\python.exe).Path
Write-Host "[3/7] Build virtualenv ready"

& $venvPy -m pip install --disable-pip-version-check --upgrade "pip>=25,<26" "setuptools>=75" wheel
if ($LASTEXITCODE -ne 0) { throw "Unable to update pip/setuptools/wheel." }
& $venvPy -m pip install --disable-pip-version-check -r .\build\windows\requirements-build.txt
if ($LASTEXITCODE -ne 0) { throw "Dependency installation failed." }
# A reused build venv from older NØXIS releases may still contain the embedded
# WinForms/WebView stack. Remove it explicitly so PyInstaller cannot activate its
# hooks even before the spec exclusions are applied.
#
# Windows PowerShell 5.1 converts native stderr into ErrorRecord objects. With
# $ErrorActionPreference = "Stop", harmless pip warnings such as
# "Skipping pywebview as it is not installed" can therefore abort the build even
# though pip itself exits with code 0. Temporarily relax only PowerShell's stderr
# handling, then still validate pip's real process exit code.
$previousErrorActionPreference = $ErrorActionPreference
$cleanupExitCode = 0
try {
    $ErrorActionPreference = "Continue"
    & $venvPy -m pip uninstall -y pywebview pythonnet clr-loader 2>$null | Out-Null
    $cleanupExitCode = $LASTEXITCODE
}
finally {
    $ErrorActionPreference = $previousErrorActionPreference
}
if ($cleanupExitCode -ne 0) {
    throw "Unable to clean legacy desktop WebView dependencies (pip exit code $cleanupExitCode)."
}

# Verify the modules that are easy to miss in a windowed PyInstaller build.
# opentele2 pulls its maintained TgCrypto-pyrofork implementation.
# The production desktop shell is external Chromium app mode, so pywebview/
# pythonnet are intentionally absent from the frozen runtime.
& $venvPy -c "import telethon, cryptg, cryptography, opentele2, selectolax, tgcrypto, pypdf, zstandard, psutil; import googleapiclient.discovery, google_auth_oauthlib.flow; print('runtime imports OK')"
if ($LASTEXITCODE -ne 0) { throw "Installed runtime dependencies failed to import." }
& $venvPy -m pip check
if ($LASTEXITCODE -ne 0) { throw "Installed build dependencies have conflicts." }
Write-Host "[4/7] Dependencies installed and import-tested"

# Regression check: generated/dependency trees must not be mistaken for source
# secrets while actual source .session/config files are still rejected.
& $venvPy .\tools\preflight_build.py --mode windows
if ($LASTEXITCODE -ne 0) { throw "Post-install build preflight failed." }
Write-Host "[5/7] Post-install preflight passed"

Remove-Item -Recurse -Force .\build\pyinstaller -ErrorAction SilentlyContinue
Remove-Item -Recurse -Force .\dist -ErrorAction SilentlyContinue
& $venvPy -m PyInstaller --clean --noconfirm --workpath .\build\pyinstaller .\build\windows\Noxis_Windows.spec
if ($LASTEXITCODE -ne 0) { throw "PyInstaller failed." }
& (Join-Path $PSScriptRoot "build\windows\build_quick.ps1") -Destination (Join-Path $PSScriptRoot "dist")
Write-Host "[6/7] Portable EXE built"

$exe = Join-Path $PSScriptRoot "dist\NOXIS.exe"
if (-not (Test-Path $exe)) { throw "NOXIS.exe was not produced." }
$size = (Get-Item $exe).Length
if ($size -lt 5000000) { throw "NOXIS.exe is unexpectedly small ($size bytes)." }
Write-Host "Running frozen bundle self-test..."
$selfTest = Start-Process -FilePath $exe -ArgumentList "--build-self-test" -WindowStyle Hidden -Wait -PassThru
if ($selfTest.ExitCode -ne 0) { throw "Frozen NOXIS.exe self-test failed with exit code $($selfTest.ExitCode)." }
Write-Host "Running frozen Qt WebEngine self-test..."
$hash = (Get-FileHash -Algorithm SHA256 $exe).Hash.ToLower()
Set-Content -Encoding ASCII -Path (Join-Path $PSScriptRoot "dist\NOXIS.exe.sha256") -Value "$hash  NOXIS.exe"
Write-Host "[7/7] Artifact verified"
Write-Host ""
Write-Host "Built: $exe"
Write-Host "Size: $size bytes"
Write-Host "SHA-256: $hash"
Write-Host "User data is stored outside the EXE in the NØXIS application-data directory."
