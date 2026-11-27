param(
    [string]$RemoteHost = "",
    [string]$RemoteDir = "~/WG-Kuma",
    [switch]$CopyToMacDesktop = $true,
    [switch]$PullDmgLocally = $false
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path

if ([string]::IsNullOrWhiteSpace($RemoteHost)) {
    if (-not [string]::IsNullOrWhiteSpace($env:WGKUMA_MAC_HOST)) {
        $RemoteHost = $env:WGKUMA_MAC_HOST
    } else {
        $LocalCfgPath = Join-Path $PSScriptRoot ".remote-mac.local.json"
        if (Test-Path $LocalCfgPath) {
            $LocalCfg = Get-Content -Raw $LocalCfgPath | ConvertFrom-Json
            if ($LocalCfg.RemoteHost) { $RemoteHost = [string]$LocalCfg.RemoteHost }
            if ($LocalCfg.RemoteDir -and $RemoteDir -eq "~/WG-Kuma") { $RemoteDir = [string]$LocalCfg.RemoteDir }
        }
    }
}

if ([string]::IsNullOrWhiteSpace($RemoteHost)) {
    throw "RemoteHost not specified. Pass -RemoteHost 'user@mac-host', set `$env:WGKUMA_MAC_HOST, or create git-ignored scripts/.remote-mac.local.json with { `"RemoteHost`": `"user@mac-host`" }."
}

Write-Host "==> Checking SSH connectivity to $RemoteHost ..."
ssh -o BatchMode=yes -o ConnectTimeout=10 $RemoteHost "mkdir -p $RemoteDir"
if ($LASTEXITCODE -ne 0) {
    throw "Cannot connect to $RemoteHost over SSH. Make sure your MacBook is awake and reachable."
}

$TempArchive = Join-Path $env:TEMP ("wg-kuma-src-" + [Guid]::NewGuid().ToString("N") + ".tar.gz")
Write-Host "==> Packing source archive..."
Push-Location $RepoRoot
try {
    tar --exclude=".git" --exclude="dist" --exclude="app/.build" --exclude="engine/bin" --exclude="engine/wgk-run" --exclude="scripts/.remote-mac.local.*" -czf $TempArchive .
    if ($LASTEXITCODE -ne 0) { throw "tar failed" }
} finally {
    Pop-Location
}

try {
    Write-Host "==> Uploading archive to ${RemoteHost}:${RemoteDir} ..."
    scp -o BatchMode=yes -o ConnectTimeout=15 $TempArchive "${RemoteHost}:${RemoteDir}/.src.tar.gz"
    if ($LASTEXITCODE -ne 0) { throw "scp failed" }
} finally {
    Remove-Item -Force -ErrorAction SilentlyContinue $TempArchive
}

Write-Host "==> Syncing source cleanly on Mac (preserving engine/bin and app/.build caches)..."
$syncCmd = "cd $RemoteDir && rm -rf .stage && mkdir -p .stage && tar -xzf .src.tar.gz -C .stage && rm -f .src.tar.gz && rsync -a --delete --exclude='engine/bin/' --exclude='engine/wgk-run' --exclude='app/.build/' --exclude='dist/' --exclude='.stage/' --exclude='.src.tar.gz' .stage/ ./ && rm -rf .stage && chmod +x scripts/*.sh && (chmod +x engine/*.sh 2>/dev/null || true)"
ssh -o BatchMode=yes -o ConnectTimeout=15 $RemoteHost $syncCmd
if ($LASTEXITCODE -ne 0) { throw "remote sync failed" }

Write-Host "==> Running tests and universal build on $RemoteHost ..."
ssh -o BatchMode=yes -o ServerAliveInterval=15 $RemoteHost "cd $RemoteDir && caffeinate -i ./scripts/build-app.sh"
if ($LASTEXITCODE -ne 0) { throw "remote build failed" }

if ($CopyToMacDesktop) {
    Write-Host "==> Copying WG-Kuma.dmg to Mac Desktop ..."
    ssh -o BatchMode=yes $RemoteHost "cp -f $RemoteDir/dist/WG-Kuma.dmg ~/Desktop/WG-Kuma.dmg && ls -lh ~/Desktop/WG-Kuma.dmg"
}

if ($PullDmgLocally) {
    $LocalDist = Join-Path $RepoRoot "dist"
    New-Item -ItemType Directory -Force -Path $LocalDist | Out-Null
    scp -o BatchMode=yes "${RemoteHost}:${RemoteDir}/dist/WG-Kuma.dmg" (Join-Path $LocalDist "WG-Kuma.dmg")
    Write-Host "==> Pulled DMG to $LocalDist\WG-Kuma.dmg"
}
