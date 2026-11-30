#Requires -Version 5.1
<#
  Elevated launcher for mcbedrock-dumper.

  Minecraft.Windows.exe runs as an AppContainer/UWP process, so reading its
  memory needs admin rights. Run this file from an elevated PowerShell, or let
  it raise the UAC prompt itself.
#>
$ErrorActionPreference = 'Stop'

$isAdmin = ((whoami /groups) -join "`n") -match 'S-1-16-12288'
if (-not $isAdmin) {
    if ($env:MCDUMPER_ELEVATED) {
        throw 'elevation retry loop guard hit (MCDUMPER_ELEVATED set but not admin)'
    }
    Write-Host '[*] requesting elevation (UAC)...'
    $env:MCDUMPER_ELEVATED = '1'
    try {
        Start-Process -FilePath 'powershell.exe' -Verb RunAs -Wait -ArgumentList @(
            '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $PSCommandPath
        )
    }
    catch {
        Write-Host "[!] elevation failed: $($_.Exception.Message)"
        Write-Host "    open an admin PowerShell and run:"
        Write-Host "    powershell -NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`""
        exit 3
    }
    exit 0
}

$here = $PSScriptRoot
$outDir = Join-Path $here 'output'
New-Item -ItemType Directory -Force -Path $outDir | Out-Null

$python = 'C:\Users\18859\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe'
if (-not (Test-Path -LiteralPath $python)) {
    $python = (Get-Command python -ErrorAction SilentlyContinue | Select-Object -First 1).Source
}
if (-not $python) { throw 'python not found' }

$pkg = Get-AppxPackage Microsoft.MinecraftUWP -ErrorAction SilentlyContinue
$version = if ($pkg) { [string]$pkg.Version } else { 'unknown' }
$exe = if ($pkg) { Join-Path $pkg.InstallLocation 'Minecraft.Windows.exe' } else { $null }

$argList = @((Join-Path $here 'mcdumper.py'), '--out', $outDir, '--version', $version)
if ($exe) { $argList += @('--exe', $exe) }

& $python @argList
$code = $LASTEXITCODE

$logPath = Join-Path $outDir 'run.log'
if (Test-Path -LiteralPath $logPath) {
    Get-Content -LiteralPath $logPath -Tail 50
}
exit $code
