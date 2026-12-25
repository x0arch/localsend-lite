param(
    [ValidateSet("enable", "disable", "status")]
    [string]$Action = "enable",
    [string]$ExePath = "$PSScriptRoot\..\..\send.exe",
    [string]$DownloadDir = ""
)

$ErrorActionPreference = "Stop"
$ResolvedExe = (Resolve-Path $ExePath).Path

if ($Action -eq "enable") {
    if ($DownloadDir -ne "") {
        & $ResolvedExe autostart on --dir $DownloadDir
    } else {
        & $ResolvedExe autostart on
    }
} elseif ($Action -eq "disable") {
    & $ResolvedExe autostart off
    & $ResolvedExe stop
} else {
    & $ResolvedExe autostart status
    & $ResolvedExe status
}
