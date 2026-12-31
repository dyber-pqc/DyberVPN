<#
.SYNOPSIS
    Builds the Windows desktop installers, signed with the EV code-signing
    certificate on the YubiKey, and can replace the unsigned installers in a
    GitHub release.

.DESCRIPTION
    The EV private key lives on a YubiKey and cannot be copied into GitHub
    Actions, so the Desktop Release workflow publishes unsigned Windows
    installers. Run this script on the machine the YubiKey is plugged into to
    build signed ones:

      1. checks the YubiKey, jsign, Java and Yubico PIV Tool, and asks for the PIV PIN once;
      2. builds and signs the dybervpn CLI sidecar (a wrong PIN fails here, before the long build);
      3. runs `tauri build` with scripts/windows-sign.ps1 as the signing command,
         so the app, the CLI sidecar, the NSIS uninstaller and both installers are signed;
      4. verifies every signature and prints the SHA-256 checksums;
      5. with -Tag: uploads the installers to that release (replacing the unsigned
         ones), rewrites their lines in SHA256SUMS-desktop.txt and marks Windows
         as signed in the release notes.

    With -Tag, the checkout must be clean and at that tag, and the tag must
    match the app version.

.PARAMETER Tag
    Release tag (for example v0.4.0) to upload the signed installers to.

.EXAMPLE
    scripts\build-desktop-windows.ps1
    Builds and signs the installers locally.

.EXAMPLE
    scripts\build-desktop-windows.ps1 -Tag v0.4.0
    Builds, signs and replaces the Windows installers in the v0.4.0 release.
#>
[CmdletBinding()]
param(
    [ValidatePattern('^v\d+\.\d+\.\d+(-[0-9A-Za-z.]+)?$')]
    [string]$Tag
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$root = Split-Path -Parent $PSScriptRoot
$signScript = Join-Path $PSScriptRoot 'windows-sign.ps1'
$desktop = Join-Path $root 'desktop'
$tauriDir = Join-Path $desktop 'src-tauri'
$repo = 'dyber-pqc/DyberVPN'

function Invoke-Checked([string]$What, [scriptblock]$Command) {
    & $Command
    if ($LASTEXITCODE -ne 0) { throw "$What failed with exit code $LASTEXITCODE" }
}

if ($env:OS -ne 'Windows_NT') { throw 'Run this on Windows.' }

$version = (Get-Content (Join-Path $tauriDir 'tauri.conf.json') -Raw | ConvertFrom-Json).version
Write-Host "DyberVPN desktop $version"

if ($Tag) {
    if ($Tag -ne "v$version") { throw "Tag $Tag does not match the app version $version." }
    if (-not (Get-Command gh -ErrorAction SilentlyContinue)) { throw 'The GitHub CLI (gh) is needed to upload to the release.' }
    Push-Location $root
    try {
        if (git status --porcelain --untracked-files=no) { throw 'The checkout has uncommitted changes; commit or stash them first.' }
        $head = git rev-parse HEAD
        $tagCommit = git rev-parse "$Tag^{commit}" 2>$null
        if ($LASTEXITCODE -ne 0) { throw "Tag $Tag does not exist locally; run: git fetch --tags" }
        if ($head -ne $tagCommit) { throw "HEAD is not at $Tag; run: git checkout $Tag" }
    } finally { Pop-Location }
    Invoke-Checked 'gh release view' { gh release view $Tag --repo $repo --json tagName | Out-Null }
}

# Ask for the PIN once; windows-sign.ps1 and every signing call Tauri makes
# read it from this variable. It is removed when the script ends.
$secure = Read-Host -AsSecureString 'YubiKey PIV PIN (3 wrong tries lock it)'
$env:DYBERVPN_SIGN_PIN = [Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure))
$overlay = Join-Path ([IO.Path]::GetTempPath()) 'dybervpn-tauri-windows-signing.json'

try {
    # 1. CLI sidecar, staged the way the Desktop Release workflow does it.
    Push-Location $root
    try {
        $triple = (rustc -vV | Select-String '^host: ').Line -replace '^host: ', ''
        Invoke-Checked 'cargo build (CLI)' { cargo build --release --locked -p dybervpn-cli }
        $binaries = Join-Path $tauriDir 'binaries'
        New-Item -ItemType Directory -Force $binaries | Out-Null
        $sidecar = Join-Path $binaries "dybervpn-$triple.exe"
        Copy-Item (Join-Path $root 'target\release\dybervpn.exe') $sidecar -Force
    } finally { Pop-Location }

    # 2. Sign the sidecar now: a wrong PIN or a missing tool stops us before
    #    the long build, and the sidecar is signed whether or not Tauri signs
    #    external binaries itself.
    & $signScript $sidecar

    # 3. Tauri build with our signing command.
    @{ bundle = @{ windows = @{ signCommand = @{
        cmd  = 'powershell.exe'
        args = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $signScript, '%1')
    } } } } | ConvertTo-Json -Depth 6 | Set-Content -Path $overlay -Encoding ascii

    Push-Location $desktop
    try {
        if (-not (Test-Path 'node_modules')) { Invoke-Checked 'npm ci' { npm ci } }
        Invoke-Checked 'tauri build' { npx --no tauri build --bundles nsis,msi --config $overlay }
    } finally { Pop-Location }
} finally {
    Remove-Item Env:DYBERVPN_SIGN_PIN -ErrorAction SilentlyContinue
    Remove-Item $overlay -Force -ErrorAction SilentlyContinue
}

# 4. Verify what we are about to ship.
$bundleDir = Join-Path $tauriDir 'target\release\bundle'
$installers = @(
    Get-Item (Join-Path $bundleDir "nsis\DyberVPN_${version}_x64-setup.exe")
    Get-Item (Join-Path $bundleDir "msi\DyberVPN_${version}_x64_en-US.msi")
)
$binariesBuilt = Get-ChildItem (Join-Path $tauriDir 'target\release') -Filter *.exe -File
foreach ($f in @($binariesBuilt) + $installers) {
    $sig = Get-AuthenticodeSignature -LiteralPath $f.FullName
    $ok = $sig.Status -eq 'Valid' -and $sig.SignerCertificate.Subject -like '*CN="Dyber, Inc."*' -and $sig.TimeStamperCertificate
    if (-not $ok) { throw "$($f.Name): not signed by Dyber, Inc. with a timestamp ($($sig.Status))" }
    Write-Host ("Verified signature: {0}" -f $f.Name)
}

$sums = foreach ($f in $installers) {
    '{0}  {1}' -f (Get-FileHash -Algorithm SHA256 -LiteralPath $f.FullName).Hash.ToLowerInvariant(), $f.Name
}
Write-Host ''
$sums | ForEach-Object { Write-Host $_ }

if (-not $Tag) {
    Write-Host "`nSigned installers are in $bundleDir"
    return
}

# 5. Replace the unsigned installers in the release.
$work = Join-Path ([IO.Path]::GetTempPath()) "dybervpn-release-$Tag"
Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory $work | Out-Null
try {
    Invoke-Checked 'gh release upload (installers)' { gh release upload $Tag --repo $repo --clobber @($installers.FullName) }

    $sumsFile = Join-Path $work 'SHA256SUMS-desktop.txt'
    Invoke-Checked 'gh release download (checksums)' { gh release download $Tag --repo $repo --pattern 'SHA256SUMS-desktop.txt' --dir $work }
    $names = $installers.Name
    $kept = Get-Content $sumsFile | Where-Object { $_ -and ($names -notcontains ($_ -split '\s+', 2)[1].TrimStart('*')) }
    $lines = @($kept) + @($sums) | Sort-Object { ($_ -split '\s+', 2)[1] }
    [IO.File]::WriteAllText($sumsFile, (($lines -join "`n") + "`n"))
    Invoke-Checked 'gh release upload (checksums)' { gh release upload $Tag --repo $repo --clobber $sumsFile }

    $notesFile = Join-Path $work 'notes.md'
    $body = gh release view $Tag --repo $repo --json body --jq .body
    if ($LASTEXITCODE -ne 0) { throw 'gh release view failed' }
    $signedLine = '- **Windows** (.exe, .msi): Authenticode-signed by Dyber, Inc. (SSL.com EV code-signing certificate) and timestamped.'
    $newBody = ($body -join "`n") -replace '(?m)^- \*\*Windows\*\* \(\.exe, \.msi\):.*$', $signedLine
    if ($newBody -notmatch [regex]::Escape($signedLine)) { $newBody += "`n`n$signedLine" }
    [IO.File]::WriteAllText($notesFile, $newBody + "`n")
    Invoke-Checked 'gh release edit' { gh release edit $Tag --repo $repo --notes-file $notesFile }
} finally {
    Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host "`nRelease $Tag now has signed Windows installers and updated checksums."
