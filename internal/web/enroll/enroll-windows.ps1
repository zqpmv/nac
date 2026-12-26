# {{t "enroll.windows.run"}}
#   powershell -ExecutionPolicy Bypass -File .\enroll-windows.ps1 -Interface "Ethernet"
#Requires -RunAsAdministrator
param([string]$Interface = "Ethernet")
$ErrorActionPreference = "Stop"
$pw = Read-Host "{{t "enroll.password"}}" -AsSecureString
Import-Certificate -FilePath "$PSScriptRoot\ca.crt" -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
Import-Certificate -FilePath "$PSScriptRoot\issuing.crt" -CertStoreLocation Cert:\LocalMachine\CA | Out-Null
$new = Import-PfxCertificate -FilePath "$PSScriptRoot\{{.Name}}.p12" -CertStoreLocation Cert:\LocalMachine\My -Password $pw |
  Where-Object { $_.HasPrivateKey }
# {{t "enroll.windows.old"}}
Get-ChildItem Cert:\LocalMachine\My |
  Where-Object { $_.Subject -eq "CN={{.Name}}" -and $_.Issuer -eq "CN={{.Issuer}}" -and $_.Thumbprint -ne $new.Thumbprint } |
  Remove-Item

$xml = @'
<?xml version="1.0"?>
<LANProfile xmlns="http://www.microsoft.com/networking/LAN/profile/v1">
  <MSM><security>
    <OneXEnforced>false</OneXEnforced>
    <OneXEnabled>true</OneXEnabled>
    <OneX xmlns="http://www.microsoft.com/networking/OneX/v1">
      <authMode>machine</authMode>
      <EAPConfig>
        <EapHostConfig xmlns="http://www.microsoft.com/provisioning/EapHostConfig">
          <EapMethod>
            <Type xmlns="http://www.microsoft.com/provisioning/EapCommon">13</Type>
            <VendorId xmlns="http://www.microsoft.com/provisioning/EapCommon">0</VendorId>
            <VendorType xmlns="http://www.microsoft.com/provisioning/EapCommon">0</VendorType>
            <AuthorId xmlns="http://www.microsoft.com/provisioning/EapCommon">0</AuthorId>
          </EapMethod>
          <Config xmlns="http://www.microsoft.com/provisioning/EapHostConfig">
            <Eap xmlns="http://www.microsoft.com/provisioning/BaseEapConnectionPropertiesV1">
              <Type>13</Type>
              <EapType xmlns="http://www.microsoft.com/provisioning/EapTlsConnectionPropertiesV1">
                <CredentialsSource><CertificateStore><SimpleCertSelection>true</SimpleCertSelection></CertificateStore></CredentialsSource>
                <ServerValidation>
                  <DisableUserPromptForServerValidation>true</DisableUserPromptForServerValidation>
                  <ServerNames>{{.Server}}</ServerNames>
                  <TrustedRootCA>{{.RootSHA1}}</TrustedRootCA>
                </ServerValidation>
                <DifferentUsername>false</DifferentUsername>
                <PerformServerValidation xmlns="http://www.microsoft.com/provisioning/EapTlsConnectionPropertiesV2">true</PerformServerValidation>
                <AcceptServerName xmlns="http://www.microsoft.com/provisioning/EapTlsConnectionPropertiesV2">true</AcceptServerName>
              </EapType>
            </Eap>
          </Config>
        </EapHostConfig>
      </EAPConfig>
    </OneX>
  </security></MSM>
</LANProfile>
'@
$file = Join-Path $env:TEMP "nac-lan.xml"
Set-Content -Path $file -Value $xml -Encoding UTF8
Set-Service dot3svc -StartupType Automatic
Start-Service dot3svc
netsh lan add profile filename="$file" interface="$Interface"
if ($LASTEXITCODE -ne 0) { throw "{{t "enroll.windows.failed"}}" }
Remove-Item $file
Write-Host "{{t "enroll.done"}}"
