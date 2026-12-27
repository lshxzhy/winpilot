[CmdletBinding()]
param([string]$OutputDir)
$ErrorActionPreference='Stop'
$src=Join-Path $PSScriptRoot '..\src\winpilot\native'
if (!$OutputDir) {
    $OutputDir=if ($env:WINPILOT_DATA_DIR) {Join-Path $env:WINPILOT_DATA_DIR bin} else {Join-Path $src bin}
}
$out=(New-Item -Force -ItemType Directory -Path $OutputDir).FullName
$fx = "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319"
$meta = "$env:WINDIR\System32\WinMetadata"
$common = @('/nologo','/target:exe','/platform:x64','/optimize+','/codepage:65001','/warnaserror+','/r:System.Web.Extensions.dll','/r:System.Drawing.dll','/r:System.Security.dll')
$observe = @("/r:$fx\WPF\UIAutomationClient.dll","/r:$fx\WPF\UIAutomationTypes.dll","/r:$fx\WPF\WindowsBase.dll",
    '/r:System.Runtime.dll','/r:System.Runtime.InteropServices.WindowsRuntime.dll','/r:System.Runtime.WindowsRuntime.dll',
    "/r:$meta\Windows.Foundation.winmd","/r:$meta\Windows.Graphics.winmd","/r:$meta\Windows.Storage.winmd")
# Match bridge.verify_sources: UTF-8 without BOM, LF line endings.
function SourceHash([string]$name) {
    $utf8 = [Text.UTF8Encoding]::new($false, $true)
    $text = [IO.File]::ReadAllText("$src\$name", $utf8) -replace "\r\n?", "`n"
    $stream = [IO.MemoryStream]::new($utf8.GetBytes($text))
    try { (Get-FileHash -Algorithm SHA256 -InputStream $stream).Hash.ToLowerInvariant() }
    finally { $stream.Dispose() }
}

$hashes = [ordered]@{}
$sources = [ordered]@{}
Push-Location $src
try {
    foreach ($part in 'Observe','Input','Watchdog') {
        $exe="WinPilot$part.exe"
        $extra=if ($part -eq 'Observe') {@('Hot.cs')+$observe} else {'/unsafe+','/r:System.Windows.Forms.dll','Guard.cs','Vault.cs'}
        if ($part -ne 'Observe') {$extra+=$observe[0..2]}
        if ($part -eq 'Watchdog') {$extra+='Confirm.cs'}
        $inputs = @($extra) + @('Common.cs', "$part.cs")
        foreach ($name in $inputs) {
            if ($name -like '*.cs' -and !$sources.Contains($name)) {
                $sources[$name] = SourceHash $name
            }
        }
        & "$fx\csc.exe" @common "/out:$out\$exe" @inputs
        if ($LASTEXITCODE) {throw "csc $part failed"}
        $sha=[Security.Cryptography.SHA256]::Create()
        try {
            $digest=$sha.ComputeHash([IO.File]::ReadAllBytes("$out\$exe"))
            $hashes[$exe]=[BitConverter]::ToString($digest).Replace('-','').ToLowerInvariant()
        } finally { $sha.Dispose() }
    }
    foreach ($name in $sources.Keys) {
        if ((SourceHash $name) -ne $sources[$name]) {throw "Source changed during build: $name"}
    }
    $manifest=[ordered]@{version='2.0.0'; protocol=2; platform='windows-x64'; sha256=$hashes; sources=$sources}
    [IO.File]::WriteAllText("$out\MANIFEST.json",($manifest | ConvertTo-Json -Compress),[Text.UTF8Encoding]::new($false))
} finally {Pop-Location}
