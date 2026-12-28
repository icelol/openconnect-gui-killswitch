# SPDX-License-Identifier: GPL-2.0-or-later
# Starts the test gateway in WSL and the way to it. Disposable machines only.
param([string]$Shared)
$ErrorActionPreference = 'Stop'
$env:WSL_UTF8 = 1
New-Item -ItemType Directory -Force $Shared | Out-Null
function Random($length) { -join (1..$length | ForEach-Object { '0123456789abcdefghijkmnpqrstuvwxyz'[(Get-Random -Maximum 34)] }) }
[IO.File]::WriteAllText("$Shared\user", "user-" + (Random 6))
[IO.File]::WriteAllText("$Shared\password", (Random 20))
function Linux($path) { "/mnt/" + $path.Substring(0,1).ToLower() + $path.Substring(2).Replace('\','/') }
$script = Linux "$PSScriptRoot\gateway.sh"
function Stage($name) { "$(Get-Date -Format HH:mm:ss) $name" }
Stage 'Linux'
wsl --install -d Ubuntu-24.04 --no-launch | Select-Object -Last 1
Stage 'packages'
wsl -d Ubuntu-24.04 -u root -- $script install
if ($LASTEXITCODE) { throw "the gateway could not be installed" }
Stage 'gateway'
Start-Process wsl -ArgumentList '-d','Ubuntu-24.04','-u','root','--',$script,'start',(Linux $Shared) `
    -RedirectStandardOutput "$Shared\gateway-start.log" -RedirectStandardError "$Shared\gateway-error.log" -WindowStyle Hidden
foreach ($i in 1..40) { if ((Test-Path "$Shared\address") -and (Get-Item "$Shared\address").Length) { break }; Start-Sleep 1 }
Get-Content "$Shared\gateway-start.log", "$Shared\gateway-error.log"
Stage 'route'
$address = (Get-Content "$Shared\address").Trim()
# The gateway is "somewhere else": behind a router, not on this link.
route add 192.0.2.0 mask 255.255.255.0 $address
# The better way than any other: Windows takes this link for a last resort.
Set-NetIPInterface -InterfaceIndex (Find-NetRoute -RemoteIPAddress 192.0.2.10 | Select-Object -First 1).InterfaceIndex -AddressFamily IPv4 -InterfaceMetric 1
Test-Connection 192.0.2.10 -Count 1 | Format-Table Address, Status
