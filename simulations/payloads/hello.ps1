# HARMLESS lab payload for Attack 3 (T1059.001 / T1105).
# It only writes a marker file and prints a message - the point is the
# download-and-execute *pattern*, which is what the detections look for.
$marker = "C:\SOCLab\out\payload-ran-$(Get-Date -Format yyyyMMdd-HHmmss).txt"
New-Item -ItemType Directory -Path (Split-Path $marker) -Force | Out-Null
"SOC lab payload executed on $env:COMPUTERNAME as $env:USERNAME at $(Get-Date -Format o)" | Out-File $marker
Write-Output "[lab payload] marker written to $marker"
