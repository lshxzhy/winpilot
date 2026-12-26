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
$hashes = [ordered]@{}
Push-Location $src
try {
    foreach ($part in 'Observe','Input','Watchdog') {
        $exe="WinPilot$part.exe"
        $extra=if ($part -eq 'Observe') {@('Hot.cs')+$observe} else {'/unsafe+','/r:System.Windows.Forms.dll','Guard.cs','Vault.cs'}
        if ($part -ne 'Observe') {$extra+=$observe[0..2]}
        if ($part -eq 'Watchdog') {$extra+='Confirm.cs'}
        & "$fx\csc.exe" @common "/out:$out\$exe" @extra Common.cs "$part.cs"
        if ($LASTEXITCODE) {throw "csc $part failed"}
        $sha=[Security.Cryptography.SHA256]::Create()
        try {
            $digest=$sha.ComputeHash([IO.File]::ReadAllBytes("$out\$exe"))
            $hashes[$exe]=[BitConverter]::ToString($digest).Replace('-','').ToLowerInvariant()
        } finally { $sha.Dispose() }
    }
    $pairs=foreach ($name in $hashes.Keys) { '"{0}":"{1}"' -f $name,$hashes[$name] }
    $manifest='{"version":"2.0.0","protocol":2,"platform":"windows-x64","sha256":{'+($pairs -join ',')+'}}'
    [IO.File]::WriteAllText("$out\MANIFEST.json",$manifest,[Text.UTF8Encoding]::new($false))
} finally {Pop-Location}
