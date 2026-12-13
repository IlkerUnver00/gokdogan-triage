# Runs inside Windows Sandbox at logon (see run_benign_sandbox.ps1): installs
# winget, Python, gokdogan and the listed programs, then sweeps the programs.
# C:\gkd-src holds the committed files (read-only), C:\gkd-out the results.
$ErrorActionPreference = "Continue"
$ProgressPreference = "SilentlyContinue"
$out = "C:\gkd-out"
Start-Transcript -Path "$out\sandbox.log" -Append | Out-Null
$settings = Get-Content "$out\settings.json" -Raw | ConvertFrom-Json

function Step([string] $message) {
    Write-Host "`n== $message" -ForegroundColor Cyan
    Add-Content "$out\progress.txt" "$((Get-Date).ToUniversalTime().ToString('s')) $message"
}
function Stop-Run([string] $message) {
    Step "STOPPED: $message"
    Stop-Transcript | Out-Null
    exit 1
}

# winget is not part of Windows Sandbox; this is Microsoft's documented way to add it.
Step "installing winget"
if (-not (Get-Command winget -ErrorAction SilentlyContinue)) {
    Install-PackageProvider -Name NuGet -Force | Out-Null
    Install-Module -Name Microsoft.WinGet.Client -Force -Repository PSGallery | Out-Null
    Repair-WinGetPackageManager -AllUsers
}
if (-not (Get-Command winget -ErrorAction SilentlyContinue)) { Stop-Run "winget could not be installed" }
$agree = @("--silent", "--disable-interactivity", "--accept-package-agreements", "--accept-source-agreements")

Step "installing Python"
winget install --id Python.Python.3.12 -e --scope machine @agree
$py = "C:\Program Files\Python312\python.exe"
if (-not (Test-Path $py)) { Stop-Run "Python did not install" }

Step "installing gokdogan from the checkout"
robocopy C:\gkd-src C:\gkd /E /XD sweep_results .git build dist __pycache__ .pytest_cache .ruff_cache /NFL /NDL /NJH /NJS | Out-Null
& $py -m pip install --disable-pip-version-check --quiet -e "C:\gkd[yara]"
& $py -c "import gokdogan, yara; print('gokdogan', gokdogan.__version__, 'from', gokdogan.__file__)"
if ($LASTEXITCODE -ne 0) { Stop-Run "gokdogan or yara-python did not install" }

$ids = @(Get-Content "$out\packages.txt" | ForEach-Object { $_.Trim() } | Where-Object { $_ -and -not $_.StartsWith("#") })
if ($settings.first -gt 0) { $ids = @($ids | Select-Object -First $settings.first) }
"id,exit_code" | Set-Content "$out\installs.csv" -Encoding ascii
$n = 0
foreach ($id in $ids) {
    $n++
    Step "installing $id ($n of $($ids.Count))"
    winget install --id $id -e --scope machine @agree
    $code = $LASTEXITCODE
    if ($code -ne 0) {
        # Some packages install per user only.
        winget install --id $id -e @agree
        $code = $LASTEXITCODE
    }
    "$id,$code" | Add-Content "$out\installs.csv" -Encoding ascii
}
winget export -o "$out\installed.json" --include-versions --accept-source-agreements --disable-interactivity | Out-Null

Step "sweeping the installed programs"
$roots = @("C:\Program Files", "C:\Program Files (x86)", "C:\msys64", "C:\Strawberry",
           "$env:LOCALAPPDATA\Programs", "$env:LOCALAPPDATA\Microsoft\WinGet\Packages",
           "$env:USERPROFILE\.cargo", "$env:USERPROFILE\.rustup")
$roots += @(Get-ChildItem C:\ -Directory -Filter "Ruby*" -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
$roots = @($roots | Where-Object { Test-Path $_ })
& $py C:\gkd\scripts\benign_sweep.py --roots @roots --per-product $settings.per_product `
    --max-mb $settings.max_mb --out "$out\sweep"
if ($LASTEXITCODE -ne 0) { Stop-Run "the sweep failed (exit $LASTEXITCODE)" }

Step "done"
Set-Content "$out\DONE" ((Get-Date).ToUniversalTime().ToString("s")) -Encoding ascii
Stop-Transcript | Out-Null
