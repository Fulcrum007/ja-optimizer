param(
    [string]$DistDirectory = (Join-Path $PSScriptRoot '..\dist'),
    [string]$TargetDirectory = 'target'
)

# cargo writes progress to stderr; PowerShell 5 treats redirected stderr as an
# error record under Stop, so native failures are checked via $LASTEXITCODE.
$ErrorActionPreference = 'Continue'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$dist = [System.IO.Path]::GetFullPath($DistDirectory)
$targetRoot = if ([System.IO.Path]::IsPathRooted($TargetDirectory)) {
    [System.IO.Path]::GetFullPath($TargetDirectory)
} else {
    [System.IO.Path]::GetFullPath((Join-Path $root $TargetDirectory))
}

Push-Location $root
try {
    cargo test --locked --target-dir $targetRoot
    if ($LASTEXITCODE -ne 0) { throw 'cargo test failed' }
    cargo build --release --locked --target-dir $targetRoot
    if ($LASTEXITCODE -ne 0) { throw 'cargo build failed' }

    $exe = Join-Path $targetRoot 'release\ja-optimizer.exe'
    if (-not (Test-Path -LiteralPath $exe)) { throw "Missing release binary: $exe" }

    $folder = Join-Path $dist 'JA-Performance-Suite-2.0-win64'
    if (Test-Path -LiteralPath $folder) {
        Remove-Item -LiteralPath $folder -Recurse -Force
    }
    New-Item -ItemType Directory -Force -Path $folder | Out-Null

    Copy-Item -LiteralPath $exe -Destination (Join-Path $folder 'ja-optimizer.exe') -Force
    Copy-Item -LiteralPath (Join-Path $root 'README.md') -Destination $folder -Force
    Copy-Item -LiteralPath (Join-Path $root 'LICENSE') -Destination $folder -Force
    Copy-Item -LiteralPath (Join-Path $root 'THIRD_PARTY_NOTICES.md') -Destination $folder -Force
    $assetFolder = Join-Path $folder 'assets'
    New-Item -ItemType Directory -Force -Path $assetFolder | Out-Null
    foreach ($asset in @('ja-optimizer-256.png', 'ja-optimizer-1024.png', 'ja-optimizer.ico')) {
        $assetPath = Join-Path (Join-Path $root 'assets') $asset
        if (Test-Path -LiteralPath $assetPath) {
            Copy-Item -LiteralPath $assetPath -Destination $assetFolder -Force
        }
    }
    foreach ($image in @(
        'screenshot-ui.png',
        'screenshot-gaming.png',
        'screenshot-laptop.png',
        'screenshot-recovery.png',
        'screenshot-diagnosis.png',
        'screenshot-responsiveness.png'
    )) {
        $sourceImage = Join-Path $root $image
        if (Test-Path -LiteralPath $sourceImage) {
            Copy-Item -LiteralPath $sourceImage -Destination $folder -Force
        }
    }

    New-Item -ItemType Directory -Force -Path $dist | Out-Null
    $zip = Join-Path $dist 'JA-Performance-Suite-2.0-win64.zip'
    if (Test-Path -LiteralPath $zip) { Remove-Item -LiteralPath $zip -Force }
    Compress-Archive -Path (Join-Path $folder '*') -DestinationPath $zip

    Copy-Item -LiteralPath $exe -Destination (Join-Path $dist 'ja-optimizer.exe') -Force
    Copy-Item -LiteralPath (Join-Path $root 'README.md') -Destination $dist -Force
    Copy-Item -LiteralPath (Join-Path $root 'LICENSE') -Destination $dist -Force

    & (Join-Path $PSScriptRoot 'flatten-single-file.ps1') -OutputDirectory (Join-Path $dist 'single-file')
    if ($LASTEXITCODE -ne 0) { throw 'single-file flatten failed' }

    $singleTarget = Join-Path $dist 'single-file\target'
    if (Test-Path -LiteralPath $singleTarget) {
        Remove-Item -LiteralPath $singleTarget -Recurse -Force
    }
    $singleZip = Join-Path $dist 'JA-Performance-Suite-2.0-single-file.zip'
    if (Test-Path -LiteralPath $singleZip) { Remove-Item -LiteralPath $singleZip -Force }
    Compress-Archive -Path (Join-Path $dist 'single-file\*') -DestinationPath $singleZip

    $sourceStage = Join-Path $dist '_source'
    if (Test-Path -LiteralPath $sourceStage) {
        Remove-Item -LiteralPath $sourceStage -Recurse -Force
    }
    New-Item -ItemType Directory -Force -Path $sourceStage | Out-Null
    foreach ($item in @(
        '.gitignore', '.github', 'src', 'scripts', 'assets', 'build.rs',
        'Cargo.toml', 'Cargo.lock', 'README.md', 'LICENSE',
        'CONTRIBUTING.md', 'SECURITY.md', 'THIRD_PARTY_NOTICES.md',
        'screenshot-ui.png', 'screenshot-gaming.png', 'screenshot-laptop.png',
        'screenshot-recovery.png', 'screenshot-diagnosis.png',
        'screenshot-responsiveness.png', 'screenshot-small.png'
    )) {
        $itemPath = Join-Path $root $item
        if (Test-Path -LiteralPath $itemPath) {
            Copy-Item -LiteralPath $itemPath -Destination $sourceStage -Recurse -Force
        }
    }
    $sourceZip = Join-Path $dist 'JA-Performance-Suite-2.0-source.zip'
    if (Test-Path -LiteralPath $sourceZip) { Remove-Item -LiteralPath $sourceZip -Force }
    Compress-Archive -Path (Join-Path $sourceStage '*') -DestinationPath $sourceZip -Force
    Remove-Item -LiteralPath $sourceStage -Recurse -Force

    Write-Host "Packaged release artifacts in $dist"
} finally {
    Pop-Location
}
