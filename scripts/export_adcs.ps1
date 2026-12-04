<#
.SYNOPSIS
  Read-only export of an AD CS certification authority for certexpiry: pki.csv with the CA's own certificate and the
  certificates it issued that have not expired yet (template, subject, end date, revoked or not).

.DESCRIPTION
  Runs certutil -view on the CA (or a server with the CA tools), which only reads the CA database. Run it as a member
  of a group with read access to the CA. AutoEnroll is taken from -AutoTemplates: the templates you renew through
  autoenrollment or Intune.

.EXAMPLE
  .\scripts\export_adcs.ps1 -Config "ca01.corp.example.com\Example Issuing CA 01" -AutoTemplates Workstation,User -Out data
#>
param(
    [Parameter(Mandatory = $true)] [string] $Config,
    [string[]] $AutoTemplates = @(),
    [string] $Out = "data"
)
$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Force -Path $Out | Out-Null
$caName = $Config.Split("\")[-1]
$rows = @()

# the CA's own certificate
$caCert = certutil -config $Config -ca.cert "$env:TEMP\ca.cer" | Out-Null
$c = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 "$env:TEMP\ca.cer"
$rows += [pscustomobject]@{ CA = $caName; Kind = "CA"; Template = ""; Subject = $c.GetNameInfo("SimpleName", $false);
                            NotBefore = $c.NotBefore.ToString("yyyy-MM-dd HH:mm:ss"); NotAfter = $c.NotAfter.ToString("yyyy-MM-dd HH:mm:ss"); Status = "Issued"; AutoEnroll = "false" }
Remove-Item "$env:TEMP\ca.cer"

# issued (20) and revoked (21) certificates that have not expired yet
$now = (Get-Date).ToString("MM/dd/yyyy")
$csv = certutil -config $Config -view -restrict "NotAfter>=$now" -out "Request.Disposition,CertificateTemplate,CommonName,NotBefore,NotAfter" csv
$csv | Select-Object -Skip 0 | ConvertFrom-Csv | ForEach-Object {
    $disp = $_."Request Disposition"
    if ($disp -notmatch "^(20|21)") { return }
    $tpl = $_."Certificate Template"
    $rows += [pscustomobject]@{ CA = $caName; Kind = "Issued"; Template = $tpl; Subject = $_."Issued Common Name";
                                NotBefore = ([datetime]$_."Certificate Effective Date").ToString("yyyy-MM-dd HH:mm:ss");
                                NotAfter = ([datetime]$_."Certificate Expiration Date").ToString("yyyy-MM-dd HH:mm:ss");
                                Status = $(if ($disp -match "^21") { "Revoked" } else { "Issued" });
                                AutoEnroll = $(if ($AutoTemplates | Where-Object { $tpl -like "*$_*" }) { "true" } else { "false" }) }
}
$rows | Export-Csv -Path (Join-Path $Out "pki.csv") -NoTypeInformation -Encoding UTF8
Write-Host "$(Join-Path $Out 'pki.csv') : $($rows.Count) rows"
Write-Host "Add the root CA's certificate as a CA row by hand if it is offline."
