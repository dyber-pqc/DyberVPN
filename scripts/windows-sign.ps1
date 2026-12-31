<#
.SYNOPSIS
    Authenticode-signs files with the Dyber, Inc. EV code-signing certificate
    held on a YubiKey.

.DESCRIPTION
    The private key is in PIV slot 9A of a YubiKey and never leaves it. This
    script signs through Yubico's PKCS#11 module (from Yubico PIV Tool) and
    jsign, which talk to the YubiKey directly. That works even when other
    smart-card middleware, such as ActivClient, owns the card in Windows and
    signtool cannot see the key.

    The PIV PIN is read from the DYBERVPN_SIGN_PIN environment variable. If it
    is not set, the script asks for it. The PIN is passed to jsign through
    that variable, never on a command line. The YubiKey locks the PIN after
    3 wrong tries.

    Every file is signed with SHA-256, timestamped by SSL.com (RFC 3161) so
    the signature stays valid after the certificate expires, and then checked
    with Get-AuthenticodeSignature.

    Tauri calls this script once per binary (bundle.windows.signCommand) when
    scripts/build-desktop-windows.ps1 builds the installers.

.PARAMETER Path
    Files to sign (.exe, .dll, .msi, ...).

.EXAMPLE
    scripts\windows-sign.ps1 .\DyberVPN_0.4.0_x64-setup.exe

.NOTES
    Requirements, all on the signing machine:
      - Yubico PIV Tool (winget install Yubico.PIVTool), which provides libykcs11.dll
      - jsign 7.x (https://github.com/ebourg/jsign/releases), by default in
        %USERPROFILE%\tools\jsign\, or set JSIGN_JAR
      - Java 8 or newer (JAVA_HOME, Eclipse Temurin, or java on PATH)
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory, ValueFromRemainingArguments)]
    [string[]]$Path
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

# What the signature must look like.
$ExpectedSigner = 'CN="Dyber, Inc."'
$TimestampUrl = if ($env:DYBERVPN_TIMESTAMP_URL) { $env:DYBERVPN_TIMESTAMP_URL } else { 'http://ts.ssl.com' }
# ykcs11 names PIV slot 9A "X.509 Certificate for PIV Authentication".
$Alias = if ($env:DYBERVPN_SIGN_ALIAS) { $env:DYBERVPN_SIGN_ALIAS } else { 'X.509 Certificate for PIV Authentication' }
$PivSlot = '9a'

function Find-PivToolBin {
    foreach ($base in @($env:ProgramFiles, ${env:ProgramFiles(x86)})) {
        if (-not $base) { continue }
        $bin = Join-Path $base 'Yubico\Yubico PIV Tool\bin'
        if (Test-Path (Join-Path $bin 'libykcs11.dll')) { return $bin }
    }
    throw 'Yubico PIV Tool is not installed (libykcs11.dll not found). Install it with: winget install Yubico.PIVTool'
}

function Find-Java {
    $candidates = @()
    if ($env:JAVA_HOME) { $candidates += Join-Path $env:JAVA_HOME 'bin\java.exe' }
    $candidates += Get-ChildItem "$env:ProgramFiles\Eclipse Adoptium" -Recurse -Filter java.exe -ErrorAction SilentlyContinue |
        Sort-Object FullName -Descending | Select-Object -ExpandProperty FullName
    $onPath = Get-Command java -ErrorAction SilentlyContinue
    if ($onPath) { $candidates += $onPath.Source }
    foreach ($c in $candidates) { if ($c -and (Test-Path $c)) { return $c } }
    throw 'Java was not found. Install a JDK (for example: winget install EclipseAdoptium.Temurin.21.JDK) or set JAVA_HOME.'
}

function Find-Jsign {
    if ($env:JSIGN_JAR) {
        if (Test-Path $env:JSIGN_JAR) { return $env:JSIGN_JAR }
        throw "JSIGN_JAR points to a missing file: $env:JSIGN_JAR"
    }
    $jar = Get-ChildItem (Join-Path $env:USERPROFILE 'tools\jsign') -Filter 'jsign-*.jar' -ErrorAction SilentlyContinue |
        Sort-Object { [version]($_.BaseName -replace '^jsign-', '') } -Descending | Select-Object -First 1
    if ($jar) { return $jar.FullName }
    throw "jsign was not found. Download jsign-<version>.jar from https://github.com/ebourg/jsign/releases into $env:USERPROFILE\tools\jsign\ or set JSIGN_JAR."
}

# Builds a PKCS#7 file with the signing certificate and its intermediates, so
# the signature carries the whole chain (the YubiKey stores only the leaf).
function New-ChainFile([string]$PivTool) {
    $pem = & $PivTool -a read-certificate -s $PivSlot 2>$null
    if ($LASTEXITCODE -ne 0 -or -not $pem) {
        throw "Could not read the certificate in PIV slot $PivSlot. Is the YubiKey plugged in?"
    }
    $leaf = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new([Text.Encoding]::ASCII.GetBytes(($pem -join "`n")))
    if ($leaf.Subject -notlike "*$ExpectedSigner*") {
        throw "The certificate in slot $PivSlot is not the Dyber, Inc. code-signing certificate: $($leaf.Subject)"
    }
    $now = Get-Date
    if ($now -lt $leaf.NotBefore -or $now -gt $leaf.NotAfter) {
        throw "The code-signing certificate is not valid now (valid $($leaf.NotBefore) to $($leaf.NotAfter)). Renew it with SSL.com."
    }

    $chain = [System.Security.Cryptography.X509Certificates.X509Chain]::new()
    $chain.ChainPolicy.RevocationMode = 'NoCheck'
    [void]$chain.Build($leaf)
    $certs = [System.Security.Cryptography.X509Certificates.X509Certificate2Collection]::new()
    foreach ($element in $chain.ChainElements) {
        # Leave out the self-signed root: Windows already has it.
        if ($element.Certificate.Subject -ne $element.Certificate.Issuer) { [void]$certs.Add($element.Certificate) }
    }
    if ($certs.Count -lt 2) {
        Write-Warning 'Could not find the SSL.com intermediate certificate; the signature will carry only the leaf.'
    }
    $file = Join-Path ([IO.Path]::GetTempPath()) ("dybervpn-codesign-chain-{0}.p7b" -f [guid]::NewGuid())
    [IO.File]::WriteAllBytes($file, $certs.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Pkcs7))
    return $file
}

$files = foreach ($p in $Path) { (Resolve-Path -LiteralPath $p).ProviderPath }

$pivBin = Find-PivToolBin
$pivTool = Join-Path $pivBin 'yubico-piv-tool.exe'
$java = Find-Java
$jsign = Find-Jsign

$askedForPin = $false
if (-not $env:DYBERVPN_SIGN_PIN) {
    if (-not [Environment]::UserInteractive) { throw 'DYBERVPN_SIGN_PIN is not set and there is no console to ask for the PIN.' }
    $secure = Read-Host -AsSecureString 'YubiKey PIV PIN (3 wrong tries lock it)'
    $env:DYBERVPN_SIGN_PIN = [Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure))
    $askedForPin = $true
}

$chainFile = $null
$oldPath = $env:PATH
try {
    $chainFile = New-ChainFile $pivTool
    # libykcs11.dll loads its own dependencies from this folder.
    $env:PATH = "$pivBin;$env:PATH"

    $jsignArgs = @(
        '-jar', $jsign,
        '--storetype', 'YUBIKEY',
        '--storepass', 'env:DYBERVPN_SIGN_PIN',
        '--alias', $Alias,
        '--certfile', $chainFile,
        '--alg', 'SHA-256',
        '--tsaurl', $TimestampUrl,
        '--tsmode', 'RFC3161',
        '--tsretries', '5',
        '--tsretrywait', '10',
        '--replace'
    ) + $files
    & $java @jsignArgs
    if ($LASTEXITCODE -ne 0) { throw "jsign failed with exit code $LASTEXITCODE" }
} finally {
    $env:PATH = $oldPath
    if ($chainFile) { Remove-Item -LiteralPath $chainFile -Force -ErrorAction SilentlyContinue }
    if ($askedForPin) { Remove-Item Env:DYBERVPN_SIGN_PIN -ErrorAction SilentlyContinue }
}

foreach ($f in $files) {
    $sig = Get-AuthenticodeSignature -LiteralPath $f
    if ($sig.Status -ne 'Valid') { throw "$f is not validly signed: $($sig.Status) $($sig.StatusMessage)" }
    if ($sig.SignerCertificate.Subject -notlike "*$ExpectedSigner*") { throw "$f is signed by an unexpected certificate: $($sig.SignerCertificate.Subject)" }
    if (-not $sig.TimeStamperCertificate) { throw "$f is signed but not timestamped" }
    Write-Host "Signed and verified: $f"
}
