# Run from repository root, Windows PowerShell.
$ErrorActionPreference = 'Stop'
$python = (Resolve-Path '.\.venv\Scripts\python.exe').Path
$env:PYTHONUTF8 = '1'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$OutputEncoding = [Console]::OutputEncoding
$root = Join-Path $env:LOCALAPPDATA 'ProtectedSoftwareLab\microclimate_monitoring_system\pr10'
$repo = (Get-Location).Path.TrimEnd('\')
$root = [IO.Path]::GetFullPath($root)
if ($root.Equals($repo, [StringComparison]::OrdinalIgnoreCase) -or $root.StartsWith($repo + '\', [StringComparison]::OrdinalIgnoreCase)) { throw 'Audit directory must be outside Git.' }
New-Item -ItemType Directory -Path $root -Force | Out-Null
$sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
function Protect-LabPath([string]$path, [bool]$isDirectory) {
    $rights = if ($isDirectory) { '(OI)(CI)F' } else { 'F' }
    $grant = '*' + $sid.Value + ':' + $rights
    & icacls.exe $path /grant:r $grant | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Unable to grant access to the current account.' }
    & icacls.exe $path /inheritance:r | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Unable to remove inherited permissions.' }
    $acl = Get-Acl -LiteralPath $path
    $other = @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) |
        Where-Object { $_.IdentityReference.Value -ne $sid.Value } |
        ForEach-Object { $_.IdentityReference.Value } | Sort-Object -Unique)
    foreach ($otherSid in $other) {
        & icacls.exe $path /remove ('*' + $otherSid) | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'Unable to restrict access to the lab path.' }
    }
    $acl = Get-Acl -LiteralPath $path
    $rules = @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))
    if (-not $acl.AreAccessRulesProtected -or $rules.Count -eq 0 -or
        @($rules | Where-Object { $_.IdentityReference.Value -ne $sid.Value -or $_.AccessControlType -ne 'Allow' }).Count -ne 0) {
        throw 'Lab path ACL verification failed.'
    }
}

Protect-LabPath $root $true
$run = Join-Path $root ('run-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $run | Out-Null
Protect-LabPath $run $true
function Invoke-CheckedPython([string[]]$arguments) {
    & $python @arguments
    if ($LASTEXITCODE -ne 0) { throw ('Python failed: ' + ($arguments -join ' ')) }
}
Write-Host "Results: $run"
& $python --version
& $python -c "import cryptography; print('cryptography', cryptography.__version__)"
git --version
Get-Acl -LiteralPath $run | Select-Object -ExpandProperty AccessToString
$experiment = Join-Path $run 'experiment'
$integration = Join-Path $run 'integration'
Write-Host '=== A-F and P1 ==='
Invoke-CheckedPython @('experiment_pr10.py', $experiment)
Write-Host '=== P1 ==='
Get-Content -LiteralPath (Join-Path $experiment 'profile-p1.json')
Write-Host '=== Integration ==='
Invoke-CheckedPython @('demo_v10.py', $integration)
Write-Host '=== PR10 tests ==='
Invoke-CheckedPython @('-m','pytest','-q','tests/test_v10.py')
Write-Host '=== Full regression ==='
Invoke-CheckedPython @('-m','pytest','-q')
Write-Host "PR10 completed. Results: $run"
