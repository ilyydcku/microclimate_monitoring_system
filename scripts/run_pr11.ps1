# Run from the repository root in VS Code PowerShell.
$ErrorActionPreference = 'Stop'
$python = (Resolve-Path '.\.venv\Scripts\python.exe').Path
$env:PYTHONUTF8 = '1'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$root = Join-Path $env:LOCALAPPDATA 'ProtectedSoftwareLab\microclimate_monitoring_system\pr11'
New-Item -ItemType Directory -Path $root -Force | Out-Null
$run = Join-Path $root ('run-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $run | Out-Null
function Invoke-CheckedPython([string[]]$arguments) {
    & $python @arguments
    if ($LASTEXITCODE -ne 0) { throw ('Python failed: ' + ($arguments -join ' ')) }
}
Write-Host "Results: $run"
& $python --version
git --version
Write-Host '=== Windows IPv4 configuration ==='
Get-NetIPConfiguration | Out-String -Width 180 | Set-Content (Join-Path $run 'ip-configuration.txt') -Encoding UTF8
Get-NetIPAddress -AddressFamily IPv4 | Select-Object InterfaceIndex, InterfaceAlias, IPAddress, PrefixLength |
    Export-Csv (Join-Path $run 'ipv4-addresses.csv') -NoTypeInformation -Encoding UTF8
Get-NetRoute -AddressFamily IPv4 | Select-Object DestinationPrefix, NextHop, InterfaceIndex, RouteMetric |
    Export-Csv (Join-Path $run 'ipv4-routes.csv') -NoTypeInformation -Encoding UTF8
# Select a connected interface with an IPv4 default gateway; prefer a physical adapter.
$config = Get-NetIPConfiguration | Where-Object { $_.IPv4DefaultGateway -and $_.IPv4Address -and $_.NetAdapter.Status -eq 'Up' } |
    Sort-Object @{Expression={if ($_.NetAdapter.HardwareInterface) {0} else {1}}}, InterfaceIndex | Select-Object -First 1
if ($config) {
    $ip = $config.IPv4Address | Select-Object -First 1
    $gateway = $config.IPv4DefaultGateway | Select-Object -First 1
    $cidr = "$($ip.IPAddress)/$($ip.PrefixLength)"
    $network = & $python -c "import ipaddress,sys; print(ipaddress.IPv4Interface(sys.argv[1]).network)" $cidr
    if ($LASTEXITCODE -ne 0) { throw 'Interface calculation failed.' }
    $route = Get-NetRoute -AddressFamily IPv4 -InterfaceIndex $config.InterfaceIndex | Where-Object DestinationPrefix -eq $network
    $summary = [ordered]@{ InterfaceAlias=$config.InterfaceAlias; InterfaceIndex=$config.InterfaceIndex; IPv4=$cidr; Gateway=$gateway.NextHop; Network=$network; ConnectedRoute=(@($route).Count -gt 0) }
    $summary | ConvertTo-Json | Set-Content (Join-Path $run 'selected-interface.json') -Encoding UTF8
    $summary | Format-Table -AutoSize
    $route | Select-Object DestinationPrefix, NextHop, InterfaceIndex, RouteMetric | Format-Table -AutoSize
} else {
    Write-Warning 'No active interface with an IPv4 default gateway; inspect saved configuration manually.'
}
Write-Host '=== Reference ==='
Invoke-CheckedPython @('experiment_pr11.py','0',(Join-Path $run 'reference'))
Write-Host '=== Variant 17 ==='
Invoke-CheckedPython @('experiment_pr11.py','17',(Join-Path $run 'variant17'))
Import-Csv (Join-Path $run 'variant17\address_plan.csv') | Format-Table segment,devices,reserve,required,network,gateway,capacity,spare -AutoSize
Import-Csv (Join-Path $run 'variant17\observations.csv') | Format-Table -AutoSize
Write-Host '=== PR11 tests ==='
Invoke-CheckedPython @('-m','pytest','-q','tests/test_v11.py')
Write-Host '=== Full regression ==='
Invoke-CheckedPython @('-m','pytest','-q')
Write-Host "PR11 completed. Results: $run"
