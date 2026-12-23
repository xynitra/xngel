param(
    [string]$Pfx = (Join-Path $env:USERPROFILE '.xngel\xngel-signing.pfx')
)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$signtool = 'C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64\signtool.exe'
$version = (Select-String -Path (Join-Path $root 'Cargo.toml') -Pattern '^version = "(.+)"' | Select-Object -First 1).Matches[0].Groups[1].Value
$dist = Join-Path $root 'dist'
$stage = Join-Path $dist "xngel-$version"
$zip = Join-Path $dist "xngel-$version.zip"
$exe = Join-Path $root 'target\release\xngel.exe'
$secure = Read-Host -AsSecureString 'Password for the .pfx'
$password = [Net.NetworkCredential]::new('', $secure).Password
Push-Location $root
try {
    cargo build --release
    if ($LASTEXITCODE -ne 0) { throw 'cargo build failed' }
    & $signtool sign /fd SHA256 /f $Pfx /p $password /tr http://timestamp.digicert.com /td SHA256 $exe
    if ($LASTEXITCODE -ne 0) { throw 'signtool sign failed' }
    & $signtool verify /pa $exe
    if ($LASTEXITCODE -ne 0) { throw 'signtool verify failed' }
    New-Item -ItemType Directory -Force -Path $dist | Out-Null
    cargo about generate about.hbs -o (Join-Path $dist 'THIRD-PARTY-LICENSES.html')
    if ($LASTEXITCODE -ne 0) { throw 'cargo about failed' }
    if (Test-Path $stage) { Remove-Item -Recurse -Force $stage }
    New-Item -ItemType Directory -Path $stage | Out-Null
    Copy-Item -Destination $stage -Path $exe, (Join-Path $root 'LICENSE'), (Join-Path $dist 'THIRD-PARTY-LICENSES.html'), (Join-Path $root 'certs\xngel-signing.cer'), (Join-Path $root 'README.md')
    if (Test-Path $zip) { Remove-Item -Force $zip }
    Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $zip
    Write-Output "zip=$zip"
    Write-Output "sha256=$((Get-FileHash -Algorithm SHA256 $zip).Hash.ToLower())"
} finally {
    $password = $null
    Pop-Location
}