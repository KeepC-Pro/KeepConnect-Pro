param(
    [string]$TargetDir = (Get-Location).Path,
    [string]$BackupFile = (Join-Path $PSScriptRoot "keepconnectDev.txt")
)
$ErrorActionPreference = "Stop"
if (-not (Test-Path $BackupFile)) {
    throw "Backup file not found: $BackupFile"
}
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$lines = [System.IO.File]::ReadAllLines($BackupFile, $utf8NoBom)

$currentRel = $null
$buf = New-Object System.Text.StringBuilder
$restoredCount = 0

function Flush-CurrentFile {
    if ([string]::IsNullOrWhiteSpace($script:currentRel)) { return }
    $destPath = Join-Path $TargetDir ($script:currentRel.Replace('/', '\'))
    $parent = Split-Path -Parent $destPath
    if (-not (Test-Path $parent)) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
    if (Test-Path $destPath) { try { attrib -r "$destPath" 2>$null } catch {} }
    [System.IO.File]::WriteAllText($destPath, $script:buf.ToString(), $utf8NoBom)
    $script:restoredCount++
}

foreach ($line in $lines) {
    if ($line.StartsWith("// === FILE: ") -and $line.EndsWith(" ===")) {
        Flush-CurrentFile
        $script:currentRel = $line.Substring(13, $line.Length - 17).Trim()
        [void]$script:buf.Clear()
    } elseif ($line -eq "// === END_BACKUP ===") {
        Flush-CurrentFile
        $script:currentRel = $null
        break
    } elseif ($null -ne $script:currentRel) {
        [void]$script:buf.AppendLine($line)
    }
}
Flush-CurrentFile
Write-Host "Restored $restoredCount files cleanly into '$TargetDir' with 0 AI tokens!" -ForegroundColor Green