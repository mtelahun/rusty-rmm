# Runs as a one-shot SYSTEM scheduled task (see update_install_windows.rs). The selected
# UpdateIDs are the `pending` list in update-install.json next to this script, less the Updates
# the `held` keys name (by UpdateID, or by a KB token as the Server matches Holds); the per-Update
# results and the reboot state go to update-<id>.json, written atomically.
param([Parameter(Mandatory = $true)][string]$Id)
$ErrorActionPreference = 'Stop'
if ($Id -notmatch '^[0-9a-fA-F-]{36}$') { exit 2 }
$dir = $PSScriptRoot
Start-Transcript -Path "$dir\update-$Id.log" -Force | Out-Null
$results = @()
$heldIds = @()
$reboot = $null
function Test-Held($u) {
    foreach ($h in $held) {
        if ($h -eq $u.Identity.UpdateID) { return $true }
        foreach ($m in [regex]::Matches($h, '(?i)kb(\d+)')) {
            if (@($u.KBArticleIDs) -contains $m.Groups[1].Value) { return $true }
        }
    }
    return $false
}
try {
    $state = Get-Content -Raw "$dir\update-install.json" | ConvertFrom-Json
    $want = @($state.pending)
    $held = @($state.held | Where-Object { $_ })
    $session = New-Object -ComObject Microsoft.Update.Session
    $found = $session.CreateUpdateSearcher().Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
    $coll = New-Object -ComObject Microsoft.Update.UpdateColl
    foreach ($u in $found.Updates) {
        if ($want -contains $u.Identity.UpdateID) {
            if (Test-Held $u) { $heldIds += $u.Identity.UpdateID; continue }
            if (-not $u.EulaAccepted) { $u.AcceptEula() }
            [void]$coll.Add($u)
        }
    }
    if ($coll.Count -gt 0) {
        $downloader = $session.CreateUpdateDownloader()
        $downloader.Updates = $coll
        [void]$downloader.Download()
        $installer = $session.CreateUpdateInstaller()
        $installer.Updates = $coll
        $installer.AllowSourcePrompts = $false
        $r = $installer.Install()
        $reboot = $r.RebootRequired
        for ($i = 0; $i -lt $coll.Count; $i++) {
            $x = $r.GetUpdateResult($i)
            $results += [pscustomobject]@{
                UpdateID   = $coll.Item($i).Identity.UpdateID
                ResultCode = [int]$x.ResultCode
                HResult    = [int]$x.HResult
            }
        }
    }
    else { $reboot = (New-Object -ComObject Microsoft.Update.SystemInfo).RebootRequired }
}
catch { Write-Output "Update Install failed: $_" }
finally {
    $json = ConvertTo-Json -InputObject @{ Updates = @($results); RebootRequired = $reboot; Held = @($heldIds) }
    $tmp = "$dir\update-$Id.json.tmp"
    [IO.File]::WriteAllText($tmp, $json, (New-Object Text.UTF8Encoding $false))
    Move-Item -Force $tmp "$dir\update-$Id.json"
    schtasks /Delete /TN "valancermm-update-$Id" /F | Out-Null
    Stop-Transcript | Out-Null
}
