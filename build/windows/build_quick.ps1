param([Parameter(Mandatory=$true)][string]$Destination)
$ErrorActionPreference='Stop'
$root=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$vendor=Join-Path $PSScriptRoot 'quick_vendor'
$Destination=[IO.Path]::GetFullPath($Destination)
New-Item -ItemType Directory -Path $Destination -Force|Out-Null
foreach($name in @('Microsoft.Web.WebView2.Core.dll','Microsoft.Web.WebView2.WinForms.dll','WebView2Loader.dll','WebView2.LICENSE.txt')){
    Copy-Item -LiteralPath (Join-Path $vendor $name) -Destination $Destination -Force
}
$compiler=Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
& $compiler /nologo /target:winexe /platform:x64 /optimize+ /utf8output /reference:System.dll /reference:System.Core.dll /reference:System.Drawing.dll /reference:System.Windows.Forms.dll /reference:System.Web.Extensions.dll "/reference:$(Join-Path $vendor 'Microsoft.Web.WebView2.Core.dll')" "/reference:$(Join-Path $vendor 'Microsoft.Web.WebView2.WinForms.dll')" "/win32icon:$(Join-Path $root 'build\windows\noxis.ico')" "/out:$(Join-Path $Destination 'NOXIS.Quick.exe')" (Join-Path $root 'native\windows\NoxisQuick.cs') (Join-Path $root 'native\windows\NoxisFileExports.cs')
if($LASTEXITCODE -ne 0){throw 'NOXIS quick host compilation failed'}
Copy-Item -LiteralPath (Join-Path $root 'build\windows\noxis.ico') -Destination (Join-Path $Destination 'NOXIS.ico') -Force

Copy-Item -LiteralPath (Join-Path $root 'assets\filetypes\noxis-file.ico') -Destination (Join-Path $Destination 'NOXIS.File.ico') -Force
Copy-Item -LiteralPath (Join-Path $root 'assets\filetypes\noxis-container.ico') -Destination (Join-Path $Destination 'NOXIS.Container.ico') -Force
