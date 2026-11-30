# Sweep a second benign population inside Windows Sandbox.
#
#   .\scripts\sandbox\run_benign_sandbox.ps1 -Out C:\Users\<you>\gkd-sandbox\run1
#   .\scripts\sandbox\run_benign_sandbox.ps1 -Out C:\Users\<you>\gkd-sandbox\trial -First 5
#
# Starts a throwaway Windows Sandbox that installs the programs listed in
# benchmarks\benign-sandbox\packages.txt with winget, installs Python and this
# checkout of gokdogan, and runs scripts\benign_sweep.py over the installed
# software (at most -PerProduct files per product folder). Nothing but the
# results reaches this machine: the checkout is mapped read-only and only the
# -Out folder is writable. Closing the sandbox discards everything else.
#
# Running it accepts, on your behalf, the license agreements of the listed
# packages and of the winget sources (winget's --accept-package-agreements
# and --accept-source-agreements): read the list first.
#
# Needs Windows Sandbox (Settings > System > Optional features > More Windows
# features > Windows Sandbox, then restart). -Out must be a new folder outside
# this repository; copy it into sweep_results afterwards.
param(
    [Parameter(Mandatory = $true)] [string] $Out,
    [string] $Packages = "benchmarks\benign-sandbox\packages.txt",
    [int] $First = 0,
    [int] $PerProduct = 40,
    [double] $MaxMb = 12,
    [int] $MemoryMb = 8192
)
$ErrorActionPreference = "Stop"
$repo = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path

if (-not (Test-Path "$env:WINDIR\System32\WindowsSandbox.exe")) {
    throw "Windows Sandbox is not enabled: Settings > System > Optional features > More Windows features > Windows Sandbox, then restart"
}
if (Get-Process -Name "WindowsSandbox*" -ErrorAction SilentlyContinue) {
    throw "a Windows Sandbox is already running: close it first (only one can run at a time)"
}
$outFull = [IO.Path]::GetFullPath($Out)
if (Test-Path $outFull) { throw "$outFull already exists: a run is never overwritten, choose a new folder" }
if ($outFull.ToLowerInvariant().StartsWith($repo.ToLowerInvariant())) {
    throw "-Out is inside the repository, which the sandbox sees read-only: choose a folder outside it"
}
$list = Join-Path $repo $Packages
if (-not (Test-Path $list)) { throw "no package list at $list" }
if ($PerProduct -lt 0 -or $First -lt 0 -or $MaxMb -le 0) { throw "-PerProduct and -First must be 0 or more, -MaxMb positive" }

# The engine the sandbox runs is this working tree: record which commit it is,
# and whether it has uncommitted changes, next to the results.
$commit = (git -C $repo rev-parse HEAD).Trim()
$dirty = [bool](git -C $repo status --porcelain --untracked-files=no)
if ($dirty) { Write-Warning "the checkout has uncommitted changes: the sweep will describe them, not $commit" }

New-Item -ItemType Directory -Force $outFull | Out-Null
Copy-Item $list (Join-Path $outFull "packages.txt")
[ordered]@{
    commit = $commit; dirty = $dirty; started_utc = (Get-Date).ToUniversalTime().ToString("s")
    first = $First; per_product = $PerProduct; max_mb = $MaxMb
} | ConvertTo-Json | Set-Content (Join-Path $outFull "settings.json") -Encoding ascii

$esc = { param($s) [Security.SecurityElement]::Escape($s) }
$wsb = @"
<Configuration>
  <MemoryInMB>$MemoryMb</MemoryInMB>
  <Networking>Enable</Networking>
  <ClipboardRedirection>Disable</ClipboardRedirection>
  <PrinterRedirection>Disable</PrinterRedirection>
  <AudioInput>Disable</AudioInput>
  <VideoInput>Disable</VideoInput>
  <MappedFolders>
    <MappedFolder>
      <HostFolder>$(& $esc $repo)</HostFolder>
      <SandboxFolder>C:\gkd-src</SandboxFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
    <MappedFolder>
      <HostFolder>$(& $esc $outFull)</HostFolder>
      <SandboxFolder>C:\gkd-out</SandboxFolder>
      <ReadOnly>false</ReadOnly>
    </MappedFolder>
  </MappedFolders>
  <LogonCommand>
    <Command>powershell.exe -ExecutionPolicy Bypass -NoExit -File C:\gkd-src\scripts\sandbox\inside.ps1</Command>
  </LogonCommand>
</Configuration>
"@
$wsbPath = Join-Path $outFull "gokdogan-benign.wsb"
[IO.File]::WriteAllText($wsbPath, $wsb, (New-Object Text.UTF8Encoding $false))

Write-Host "Results: $outFull"
Write-Host "The sandbox installs the programs, then sweeps them; progress is in progress.txt there."
Write-Host "When DONE appears in that folder, close the sandbox window."
Start-Process "$env:WINDIR\System32\WindowsSandbox.exe" -ArgumentList "`"$wsbPath`""
