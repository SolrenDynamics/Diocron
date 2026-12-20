<#
.SYNOPSIS
  Read-only safe exporter for the Diocron Offline Migration Analyzer.
  Exports custom Windows Task Scheduler XMLs and/or VisualCron jobs.xml (NEVER credentials or keys)
  into a single local ZIP archive that you can drag-and-drop into the Diocron browser analyzer.

.DESCRIPTION
  - 100% read-only; modifies zero tasks, services, or registry keys.
  - Excludes built-in \Microsoft\ Windows system tasks by default.
  - Auto-checks both 64-bit (C:\Program Files\VisualCron\settings) and 32-bit (C:\Program Files (x86)\VisualCron\settings).
  - Explicitly skips VisualCron credentials.xml, connections.xml, certificates, SSH keys, and PGP keyrings.
  - Zero network calls. Output stays strictly on your local disk.

.EXAMPLE
  .\Export-SchedulerAudit.ps1
  .\Export-SchedulerAudit.ps1 -OutputPath C:\Temp\server01-audit.zip -IncludeVisualCron
#>
[CmdletBinding()]
param(
    [string]$OutputPath = (Join-Path (Get-Location) ("Diocron-Audit-" + $env:COMPUTERNAME + ".zip")),
    [switch]$IncludeMicrosoftTasks,
    [switch]$IncludeVisualCron,
    [string]$VisualCronSettingsDir = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("diocron-export-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tempRoot -Force | Out-Null

$exportedCount = 0

try {
    # 1. Export Windows Task Scheduler XMLs
    $wtsDir = Join-Path $tempRoot "windows-task-scheduler"
    New-Item -ItemType Directory -Path $wtsDir -Force | Out-Null

    $tasks = Get-ScheduledTask | Where-Object {
        $IncludeMicrosoftTasks -or ($_.TaskPath -notlike "\Microsoft\*")
    }

    foreach ($t in $tasks) {
        try {
            $xml = Export-ScheduledTask -TaskName $t.TaskName -TaskPath $t.TaskPath
            # Normalize encoding declaration to match UTF-8 output cleanly
            $xml = $xml -replace 'encoding="UTF-16"', 'encoding="UTF-8"'
            $safeName = ($t.TaskPath.Trim('\') + "_" + $t.TaskName) -replace '[^A-Za-z0-9._-]', '_'
            $safeName = $safeName.Trim('_')
            if ([string]::IsNullOrWhiteSpace($safeName)) { $safeName = "task_$exportedCount" }
            $dest = Join-Path $wtsDir ($safeName + ".xml")
            [System.IO.File]::WriteAllText($dest, $xml, [System.Text.UTF8Encoding]::new($false))
            $exportedCount++
        } catch {
            Write-Warning "Skipped task $($t.TaskPath)$($t.TaskName): $($_.Exception.Message)"
        }
    }

    # 2. Auto-detect VisualCron settings dir (64-bit & 32-bit) and copy jobs.xml ONLY
    $vcCandidates = @()
    if (-not [string]::IsNullOrWhiteSpace($VisualCronSettingsDir)) {
        $vcCandidates += $VisualCronSettingsDir
    } else {
        $vcCandidates += "C:\Program Files\VisualCron\settings"
        $vcCandidates += "C:\Program Files (x86)\VisualCron\settings"
    }

    $vcJobsPath = $null
    foreach ($dir in $vcCandidates) {
        $candidate = Join-Path $dir "jobs.xml"
        if (Test-Path $candidate) {
            $vcJobsPath = $candidate
            break
        }
    }

    if ($vcJobsPath) {
        $vcDir = Join-Path $tempRoot "visualcron"
        New-Item -ItemType Directory -Path $vcDir -Force | Out-Null
        Copy-Item -Path $vcJobsPath -Destination (Join-Path $vcDir "jobs.xml") -Force
        Write-Host "[OK] Copied VisualCron jobs.xml from $vcJobsPath (credentials/connections/keys excluded)." -ForegroundColor Green
        $exportedCount++
    } elseif ($IncludeVisualCron) {
        Write-Warning "VisualCron jobs.xml not found in default paths. Pass -VisualCronSettingsDir to specify a custom folder."
    }

    if ($exportedCount -eq 0) {
        Write-Warning "No custom scheduled tasks or VisualCron jobs.xml were found."
        return
    }

    if (Test-Path $OutputPath) {
        Remove-Item -Path $OutputPath -Force
    }

    Compress-Archive -Path (Join-Path $tempRoot "*") -DestinationPath $OutputPath -CompressionLevel Optimal
    Write-Host ""
    Write-Host "[DONE] Created safe audit archive: $OutputPath" -ForegroundColor Cyan
    Write-Host "       Exported $exportedCount item(s). Zero credentials or secrets included."
    Write-Host "       Drag-and-drop this ZIP into: https://solrendynamics.github.io/Diocron/#analyzer"
}
finally {
    if (Test-Path $tempRoot) {
        Remove-Item -Path $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
