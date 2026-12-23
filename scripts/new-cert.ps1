param(
    [string]$Pfx = (Join-Path $env:USERPROFILE '.xngel\xngel-signing.pfx')
)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$target = [IO.Path]::GetFullPath($Pfx)
foreach ($forbidden in @($root, $env:OneDrive, $env:OneDriveConsumer, $env:OneDriveCommercial) | Where-Object { $_ }) {
    $prefix = [IO.Path]::GetFullPath($forbidden).TrimEnd('\') + '\'
    if ($target.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) { throw "The .pfx must live outside $forbidden" }
}
$cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=Xynitra Xngel' -KeyAlgorithm RSA -KeyLength 3072 -HashAlgorithm SHA256 -NotAfter (Get-Date).AddYears(5) -CertStoreLocation Cert:\CurrentUser\My
$password = Read-Host -AsSecureString 'Password for the .pfx'
New-Item -ItemType Directory -Force -Path (Split-Path $target -Parent) | Out-Null
Export-PfxCertificate -Cert $cert -FilePath $target -Password $password | Out-Null
$cer = Join-Path $root 'certs\xngel-signing.cer'
New-Item -ItemType Directory -Force -Path (Split-Path $cer -Parent) | Out-Null
Export-Certificate -Cert $cert -FilePath $cer | Out-Null
Write-Output "pfx=$target"
Write-Output "cer=$cer"
Write-Output "thumbprint=$($cert.Thumbprint)"