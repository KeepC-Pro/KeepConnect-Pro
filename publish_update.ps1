$ErrorActionPreference = "Stop"
$projectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $projectRoot

$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$cfgPath = Join-Path $projectRoot "local_publish_cfg.json"
$gradlePath = Join-Path $projectRoot "app\build.gradle.kts"
$ksPropsPath = Join-Path $projectRoot "keystore.properties"

if (Test-Path $cfgPath) {
    $cfg = Get-Content $cfgPath -Raw -Encoding UTF8 | ConvertFrom-Json
    $vpsHost = [string]$cfg.vpsHost
    $sshPort = [string]$cfg.sshPort
    $sshUser = [string]$cfg.sshUser
    $remoteDir = if ($cfg.PSObject.Properties.Name -contains 'remoteDir' -and -not [string]::IsNullOrWhiteSpace([string]$cfg.remoteDir)) { [string]$cfg.remoteDir } else { "/var/www/kpc-update" }
} else {
    $vpsHost = (Read-Host "Enter VPS IP or Domain").Trim()
    if ([string]::IsNullOrWhiteSpace($vpsHost)) { throw "VPS host is empty." }
    $portIn = (Read-Host "SSH Port [default: 22]").Trim()
    $sshPort = if ([string]::IsNullOrWhiteSpace($portIn)) { "22" } else { $portIn }
    $userIn = (Read-Host "SSH Username [default: root]").Trim()
    $sshUser = if ([string]::IsNullOrWhiteSpace($userIn)) { "root" } else { $userIn }
    $dirIn = (Read-Host "Remote Web Root [default: /var/www/app-update]").Trim()
    $remoteDir = if ([string]::IsNullOrWhiteSpace($dirIn)) { "/var/www/app-update" } else { $dirIn }
    $cfgObj = [ordered]@{ vpsHost = $vpsHost; sshPort = $sshPort; sshUser = $sshUser; remoteDir = $remoteDir }
    [System.IO.File]::WriteAllText($cfgPath, ($cfgObj | ConvertTo-Json), $utf8NoBom)
    Write-Host "[OK] Saved VPS config to local_publish_cfg.json" -ForegroundColor Green
}

$origGradleText = [System.IO.File]::ReadAllText($gradlePath, $utf8NoBom) -replace "`r`n", "`n"
$gradleText = $origGradleText
if ($gradleText -notmatch 'versionCode\s*=\s*(\d+)') { throw "versionCode not found in app\build.gradle.kts" }
$curCode = [int]$matches[1]
$nextCode = $curCode + 1

if ($gradleText -notmatch 'versionName\s*=\s*"([^"]+)"') { throw "versionName not found in app\build.gradle.kts" }
$curName = $matches[1]
$nameParts = $curName.Split('.')
if ($nameParts.Count -ge 3 -and ($nameParts[-1] -as [int]) -ne $null) {
    $nameParts[-1] = ([int]$nameParts[-1] + 1).ToString()
    $suggestedName = $nameParts -join '.'
} else {
    $suggestedName = "$curName.1"
}

Write-Host "Current version: $curName (versionCode=$curCode)" -ForegroundColor Cyan
$verIn = (Read-Host "New versionName [Enter for $suggestedName]").Trim()
$finalName = if ([string]::IsNullOrWhiteSpace($verIn)) { $suggestedName } else { $verIn }

$defaultChgFa = [regex]::Unescape("\u0631\u0641\u0639 \u06a9\u0627\u0645\u0644 \u067e\u06cc\u0646\u06af \u0648 \u0627\u062a\u0635\u0627\u0644 Firefox VPN \u0628\u0627 \u0644\u0648\u06af\u0648\u06cc \u0631\u0633\u0645\u06cc \u0648 \u0627\u0641\u0632\u0648\u062f\u0646 \u0647\u0645\u0647\u060c \u0646\u0645\u0627\u06cc\u0634 \u062d\u062c\u0645 \u0648\u0627\u0642\u0639\u06cc 50 \u06af\u06cc\u06af\u060c \u0631\u0641\u0639 \u0642\u0637\u0639\u06cc Riseup VPN\u060c \u0628\u0647\u06cc\u0646\u0647\u200c\u0633\u0627\u0632\u06cc \u0633\u0631\u0639\u062a \u0644\u0648\u062f\u060c \u0633\u0648\u06cc\u06cc\u0686 \u06a9\u0627\u0646\u0641\u06cc\u06af \u0648 \u0628\u0627\u062a\u0631\u06cc")
$chgFaIn = (Read-Host "Persian changelog (separate items with comma) [Enter for default]").Trim()
$chgFa = if ([string]::IsNullOrWhiteSpace($chgFaIn)) { $defaultChgFa } else { $chgFaIn }
$chgEnIn = (Read-Host "English changelog (e.g. Fixes some bugs, Battery optimization) [Enter for default]").Trim()
$chgEn = if ([string]::IsNullOrWhiteSpace($chgEnIn)) { "Fixed Firefox VPN ping/connect/50GB quota + official logo & Add All, fixed Riseup VPN fetch, faster startup & battery optimization" } else { $chgEnIn }

$gradleText = [regex]::Replace($gradleText, 'versionCode\s*=\s*\d+', "versionCode = $nextCode", 1)
$gradleText = [regex]::Replace($gradleText, 'versionName\s*=\s*"[^"]+"', "versionName = `"$finalName`"", 1)
[System.IO.File]::WriteAllText($gradlePath, $gradleText, $utf8NoBom)
Write-Host "[OK] Bumped version to $finalName (versionCode=$nextCode)" -ForegroundColor Green

$isReleaseSigned = (Test-Path $ksPropsPath) -and $gradleText.Contains("signingConfigs") -and $gradleText.Contains("signingConfig")
$gradleTask = if ($isReleaseSigned) { "assembleRelease" } else { "assembleDebug" }
$variantDir = if ($isReleaseSigned) { "release" } else { "debug" }

try {
    if (-not $env:JAVA_HOME -and (Test-Path "C:\Program Files\Android\Android Studio\jbr")) {
        $env:JAVA_HOME = "C:\Program Files\Android\Android Studio\jbr"
    }
    Write-Host "[...] Building ($gradleTask)..." -ForegroundColor Yellow
    & .\gradlew $gradleTask --no-configuration-cache
    if ($LASTEXITCODE -ne 0) { throw "Gradle build failed!" }

    $apkDir = Join-Path $projectRoot "app\build\outputs\apk\$variantDir"
    $arm64Apk = Get-ChildItem -Path $apkDir -Filter "*arm64-v8a*.apk" -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -notlike "*-unsigned.apk" } | Select-Object -First 1
    if (-not $arm64Apk) {
        $arm64Apk = Get-ChildItem -Path $apkDir -Filter "*.apk" -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -notlike "*-unsigned.apk" } | Select-Object -First 1
    }
    if (-not $arm64Apk) { throw "Signed APK not found in $apkDir" }

    $armv7Apk = Get-ChildItem -Path $apkDir -Filter "*armeabi-v7a*.apk" -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -notlike "*-unsigned.apk" } | Select-Object -First 1

    $stageDir = Join-Path $env:TEMP "kpc_upload_stage"
    if (Test-Path $stageDir) { Remove-Item $stageDir -Recurse -Force }
    New-Item -ItemType Directory -Path $stageDir -Force | Out-Null

    $stageArm64 = Join-Path $stageDir "KeepConnectPro-arm64-v8a.apk"
    Copy-Item $arm64Apk.FullName $stageArm64 -Force
    $shaArm64 = (Get-FileHash -Path $stageArm64 -Algorithm SHA256).Hash.ToLowerInvariant()
    $uploadTargets = @($stageArm64)

    $shaArmv7 = $shaArm64
    if ($armv7Apk) {
        $stageArmv7 = Join-Path $stageDir "KeepConnectPro-armeabi-v7a.apk"
        Copy-Item $armv7Apk.FullName $stageArmv7 -Force
        $shaArmv7 = (Get-FileHash -Path $stageArmv7 -Algorithm SHA256).Hash.ToLowerInvariant()
        $uploadTargets += $stageArmv7
    }

    $manifestObj = [ordered]@{
        versionCode   = $nextCode
        versionName   = $finalName
        apkUrl        = "KeepConnectPro-arm64-v8a.apk"
        apkUrlArm64   = "KeepConnectPro-arm64-v8a.apk"
        apkUrlArmv7   = if ($armv7Apk) { "KeepConnectPro-armeabi-v7a.apk" } else { "KeepConnectPro-arm64-v8a.apk" }
        sha256        = $shaArm64
        sha256Arm64   = $shaArm64
        sha256Armv7   = $shaArmv7
        forceUpdate   = $false
        changelog_fa  = $chgFa
        changelog_en  = $chgEn
    }
    $jsonOutPath = Join-Path $stageDir "update.json"
    [System.IO.File]::WriteAllText($jsonOutPath, ($manifestObj | ConvertTo-Json -Depth 3), $utf8NoBom)
    $uploadTargets += $jsonOutPath

    Write-Host ("[OK] arm64 APK: {0} ({1:N2} MB) | SHA-256: {2}" -f $arm64Apk.Name, ($arm64Apk.Length / 1MB), $shaArm64) -ForegroundColor DarkCyan
    if ($armv7Apk) { Write-Host ("[OK] armv7 APK: {0} ({1:N2} MB) | SHA-256: {2}" -f $armv7Apk.Name, ($armv7Apk.Length / 1MB), $shaArmv7) -ForegroundColor DarkCyan }

    Write-Host "[...] Uploading to ${sshUser}@${vpsHost}:${remoteDir}/ ..." -ForegroundColor Yellow
    & ssh -p $sshPort "${sshUser}@${vpsHost}" "mkdir -p $remoteDir"
    if ($LASTEXITCODE -ne 0) { throw "SSH connection failed." }

    & scp -P $sshPort @uploadTargets "${sshUser}@${vpsHost}:${remoteDir}/"
    if ($LASTEXITCODE -ne 0) { throw "SCP upload failed." }

    Remove-Item $stageDir -Recurse -Force -ErrorAction SilentlyContinue
    Write-Host "[DONE] Published v$finalName (versionCode=$nextCode | $variantDir) with SHA-256 to VPS!" -ForegroundColor Green
} catch {
    [System.IO.File]::WriteAllText($gradlePath, $origGradleText, $utf8NoBom)
    Write-Host "[WARN] Error occurred; rolled back app\build.gradle.kts to $curName ($curCode)." -ForegroundColor Yellow
    throw
}