[CmdletBinding()]
param(
    [string]$ConfigPath = '',
    [int]$TimeoutSeconds = 12,
    [string[]]$Domains,
    [string]$OutputDir = '',
    [int]$ReportRetentionDays = -1,
    [switch]$NoOpenDashboard
)

$ErrorActionPreference = 'Stop'

$scriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Definition }
if ([string]::IsNullOrWhiteSpace($ConfigPath)) {
    $ConfigPath = Join-Path $scriptDir 'SSL-Monitor-Config.json'
}
if ([string]::IsNullOrWhiteSpace($OutputDir)) {
    $OutputDir = $scriptDir
}

$thresholds = @(30, 15, 7, 3)
$retentionDays = 30
$defaultDomains = @(
    'aarambhphysio.com',
    'abvmschool.com',
    'aleut.tech',
    'arogyaman.in',
    'brijwasidawatcaterers.com',
    'buzzhive.social',
    'buzzisotope.com',
    'choprachest.aleut.tech',
    'choprachesthospital.com',
    'drambedkarcollege.co.in',
    'drshubhamthori.com',
    'edteckh.co.in',
    'edteckh.com',
    'gkheritage.in',
    'greenbeeagri.com',
    'indianmoversassociation.com',
    'ipsschool.co.in',
    'jainpaanbhandar.com',
    'jpbpaan.aleut.tech',
    'kmcch.com',
    'krishnacolleges.co.in',
    'maheshwarilogistics.com',
    'maheshwaripackersandmovers.co.in',
    'misssillschool.com',
    'mountliteraaskn.com',
    'okmytrips.com',
    'rivierafashion.in',
    'rsmakeupstudio.in',
    'saiopticians.com',
    'sanjivinidental.com',
    'shivacollege.in',
    'shivaschool.in',
    'smilecaredental.co.in',
    'springvalleyschool.info',
    'umbrellatree.co.in',
    'umbrellatree.in',
    'umbrellatreeai.co.in',
    'uniqueeyecare.aleut.tech',
    'uniqueeyecare.in',
    'forms.umbrellatree.co.in',
    'greenbee.buzzhive.social'
)

$notifyEnabled = $false
$domainList = @($defaultDomains)

if (Test-Path -LiteralPath $ConfigPath) {
    try {
        $config = Get-Content -LiteralPath $ConfigPath -Raw | ConvertFrom-Json
        if ($config.ThresholdDays) {
            $thresholds = @($config.ThresholdDays | ForEach-Object { [int]$_ } | Sort-Object -Descending -Unique)
            if ($thresholds.Count -eq 0 -or $thresholds[-1] -lt 1) {
                throw 'ThresholdDays must be positive.'
            }
        }
        if ($config.Domains -and @($config.Domains).Count -gt 0) {
            $configuredDomains = @($config.Domains | ForEach-Object { ([string]$_).Trim() } | Where-Object { $_ })
            if ($configuredDomains.Count -gt 0) {
                $domainList = $configuredDomains
            }
        }
        if ($null -ne $config.ReportRetentionDays) {
            $parsedRetention = [int]$config.ReportRetentionDays
            if ($parsedRetention -lt 0) {
                throw 'ReportRetentionDays must be 0 or greater.'
            }
            $retentionDays = $parsedRetention
        }
        if ($null -ne $config.Notifications) {
            $notifyEnabled = [bool]$config.Notifications.Enabled
        }
    }
    catch {
        Write-Warning "Config could not be read; using safe defaults. $($_.Exception.Message)"
    }
}

if ($ReportRetentionDays -ge 0) {
    $retentionDays = $ReportRetentionDays
}

if ($Domains -and $Domains.Count -gt 0) {
    $domainList = @($Domains | ForEach-Object { ([string]$_).Trim() } | Where-Object { $_ })
}

if ($TimeoutSeconds -lt 1) {
    throw 'TimeoutSeconds must be at least 1.'
}

function Get-ExceptionText {
    param([Exception]$Exception)

    $parts = @()
    $current = $Exception
    while ($null -ne $current) {
        if ($current.Message -and $parts -notcontains $current.Message) {
            $parts += $current.Message
        }
        $current = $current.InnerException
    }
    return ($parts -join ' --> ')
}

function Get-Status {
    param(
        $Days,
        $HostnameValid,
        $TrustValid
    )

    if ($null -eq $Days) { return 'CHECK FAILED' }
    if ($Days -lt 0) { return 'EXPIRED' }
    if ($HostnameValid -eq $false) { return 'HOSTNAME MISMATCH' }
    if ($TrustValid -eq $false) { return 'TRUST ERROR' }

    foreach ($threshold in ($thresholds | Sort-Object)) {
        if ($Days -le $threshold) {
            return "EXPIRING IN $threshold DAYS"
        }
    }

    return 'VALID'
}

function Get-SanDomains {
    param([System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate)

    $names = [System.Collections.Generic.List[string]]::new()
    if ($null -eq $Certificate) { return @() }

    $ext = $Certificate.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.17' } | Select-Object -First 1
    if ($null -eq $ext) { return @() }

    try {
        $raw = $ext.RawData
        if ($raw.Length -ge 2 -and $raw[0] -eq 0x30) {
            $pos = 1
            $lenByte = $raw[$pos++]
            if (($lenByte -band 0x80) -ne 0) {
                $pos += ($lenByte -band 0x7F)
            }
            while ($pos -lt $raw.Length) {
                $tag = $raw[$pos++]
                if ($pos -ge $raw.Length) { break }
                $l = $raw[$pos++]
                if (($l -band 0x80) -ne 0) {
                    $numBytes = $l -band 0x7F
                    $l = 0
                    for ($b = 0; $b -lt $numBytes -and $pos -lt $raw.Length; $b++) {
                        $l = ($l -shl 8) -bor $raw[$pos++]
                    }
                }
                if ($l -lt 0 -or ($pos + $l) -gt $raw.Length) { break }
                if ($tag -eq 0x82 -and $l -gt 0) {
                    $dns = [System.Text.Encoding]::ASCII.GetString($raw, $pos, $l).Trim()
                    if ($dns -and -not $names.Contains($dns)) {
                        $names.Add($dns)
                    }
                }
                $pos += $l
            }
        }
    }
    catch { }

    if ($names.Count -eq 0) {
        $formatted = $ext.Format($true) -split "`r?`n"
        foreach ($line in $formatted) {
            if ($line -match '^\s*DNS Name\s*=\s*(.+)$') {
                $dns = $Matches[1].Trim()
                if ($dns -and -not $names.Contains($dns)) {
                    $names.Add($dns)
                }
            }
        }
    }

    return @($names)
}

function Get-CertificateResult {
    param([string]$Domain)

    $tcp = $null
    $ssl = $null
    $remoteCert = $null
    $connectionError = ''
    $expiry = $null
    $daysRemaining = $null
    $issuer = ''
    $subject = ''
    $thumbprint = ''
    $protocol = ''
    $hostnameValid = $null
    $trustValid = $null
    $errorsText = 'None'
    $chainIssues = @()
    $sanDomains = @()
    $wildcardDomains = @()

    try {
        $tcp = [System.Net.Sockets.TcpClient]::new()
        $async = $tcp.BeginConnect($Domain, 443, $null, $null)
        if (-not $async.AsyncWaitHandle.WaitOne([TimeSpan]::FromSeconds($TimeoutSeconds))) {
            throw "TCP connection to ${Domain}:443 timed out after $TimeoutSeconds seconds."
        }
        $tcp.EndConnect($async)

        $networkStream = $tcp.GetStream()
        $networkStream.ReadTimeout = $TimeoutSeconds * 1000
        $networkStream.WriteTimeout = $TimeoutSeconds * 1000

        $callback = [System.Net.Security.RemoteCertificateValidationCallback]{
            param($sender, $certificate, $chain, $errors)
            $script:capturedSslErrors = $errors.ToString()
            $issues = @()
            if ($chain) {
                foreach ($element in $chain.ChainStatus) {
                    if ($element.Status -ne [System.Security.Cryptography.X509Certificates.X509ChainStatusFlags]::NoError) {
                        $issues += $element.StatusInformation.Trim()
                    }
                }
            }
            $script:capturedChainIssues = $issues
            return $true
        }

        $script:capturedSslErrors = 'None'
        $script:capturedChainIssues = @()

        $ssl = [System.Net.Security.SslStream]::new($networkStream, $false, $callback)
        $ssl.ReadTimeout = $TimeoutSeconds * 1000
        $ssl.WriteTimeout = $TimeoutSeconds * 1000
        $ssl.AuthenticateAsClient($Domain)

        if ($null -eq $ssl.RemoteCertificate) {
            throw "TLS handshake succeeded without returning a certificate for $Domain."
        }

        $remoteCert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($ssl.RemoteCertificate)
        $expiry = $remoteCert.NotAfter.ToUniversalTime().ToString('o')
        $daysRemaining = [int][Math]::Floor(($remoteCert.NotAfter - (Get-Date)).TotalDays)
        $errorsText = [string]$script:capturedSslErrors
        $chainIssues = @($script:capturedChainIssues)
        $hostnameValid = ($errorsText -notmatch 'RemoteCertificateNameMismatch') -and ($errorsText -notmatch 'RemoteCertificateNotAvailable')
        $trustValid = (($errorsText -notmatch 'RemoteCertificateChainErrors') -and ($errorsText -notmatch 'RemoteCertificateNotAvailable') -and $chainIssues.Count -eq 0)
        $issuer = $remoteCert.Issuer
        $subject = $remoteCert.Subject
        $thumbprint = $remoteCert.Thumbprint
        $protocol = $ssl.SslProtocol.ToString()
        $sanDomains = @(Get-SanDomains -Certificate $remoteCert)
        $wildList = [System.Collections.Generic.List[string]]::new()
        foreach ($sName in $sanDomains) {
            if ($sName.StartsWith('*.') -and -not $wildList.Contains($sName)) {
                $wildList.Add($sName)
            }
        }
        if ($subject -match 'CN=([^,]+)') {
            $cnVal = $Matches[1].Trim()
            if ($cnVal.StartsWith('*.') -and -not $wildList.Contains($cnVal)) {
                $wildList.Add($cnVal)
            }
        }
        $wildcardDomains = @($wildList)
    }
    catch {
        $connectionError = Get-ExceptionText $_.Exception
        $errorsText = 'ConnectionFailed'
    }
    finally {
        if ($ssl) { $ssl.Dispose() }
        if ($tcp) { $tcp.Dispose() }
        if ($remoteCert) { $remoteCert.Dispose() }
    }

    [PSCustomObject]@{
        Domain          = $Domain
        CheckedAt       = (Get-Date).ToString('o')
        ExpiryDate      = $expiry
        DaysRemaining   = $daysRemaining
        Status          = (Get-Status -Days $daysRemaining -HostnameValid $hostnameValid -TrustValid $trustValid)
        HostnameValid   = $hostnameValid
        TrustValid      = $trustValid
        SslPolicyErrors = $errorsText
        ChainErrors     = ($chainIssues -join '; ')
        ConnectionError = $connectionError
        Issuer          = $issuer
        Subject         = $subject
        SanDomains      = ($sanDomains -join '; ')
        WildcardDomains = ($wildcardDomains -join '; ')
        Thumbprint      = $thumbprint
        TlsProtocol     = $protocol
    }
}

$runAt = Get-Date
$results = [System.Collections.Generic.List[object]]::new()
Write-Host "SSL Monitor | $($domainList.Count) domains | $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')" -ForegroundColor Cyan

for ($i = 0; $i -lt $domainList.Count; $i++) {
    $domain = $domainList[$i]
    try {
        Write-Progress -Activity 'Checking certificates' -Status "$($i + 1)/$($domainList.Count): $domain" -PercentComplete ((($i + 1) / $domainList.Count) * 100) -ErrorAction SilentlyContinue
    }
    catch { }
    $item = Get-CertificateResult -Domain $domain
    $results.Add($item)

    $color = if ($item.Status -eq 'VALID') { 'Green' } elseif ($item.Status -eq 'CHECK FAILED') { 'Red' } else { 'Yellow' }
    Write-Host "[$($i + 1)/$($domainList.Count)] $domain`: $($item.Status)" -ForegroundColor $color
}

try {
    Write-Progress -Activity 'Checking certificates' -Completed -ErrorAction SilentlyContinue
}
catch { }

New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
$reportsDir = Join-Path $OutputDir 'Reports'
New-Item -ItemType Directory -Path $reportsDir -Force | Out-Null

$stamp = $runAt.ToString('yyyyMMdd-HHmmss')
$historyCsv = Join-Path $reportsDir "SSL-Expiry-$stamp.csv"
$latestCsv = Join-Path $OutputDir 'SSL-Expiry-Report.csv'
$dashboardPath = Join-Path $OutputDir 'index.html'

$sorted = @($results | Sort-Object @{ Expression = { if ($null -eq $_.DaysRemaining) { 999999 } else { $_.DaysRemaining } } }, Domain)
$sorted | Export-Csv -LiteralPath $historyCsv -NoTypeInformation -Encoding UTF8
$sorted | Export-Csv -LiteralPath $latestCsv -NoTypeInformation -Encoding UTF8

$removedReports = 0
if ($retentionDays -gt 0) {
    $cutoffDate = $runAt.AddDays(-$retentionDays)
    Get-ChildItem -LiteralPath $reportsDir -Filter 'SSL-Expiry-*.csv' -File | Where-Object {
        $_.FullName -ne $historyCsv -and $_.LastWriteTime -lt $cutoffDate
    } | ForEach-Object {
        Remove-Item -LiteralPath $_.FullName -Force
        $removedReports++
    }
}

$summary = [ordered]@{
    Total          = $sorted.Count
    Valid          = @($sorted | Where-Object Status -eq 'VALID').Count
    Expiring       = @($sorted | Where-Object Status -like 'EXPIRING IN *').Count
    Expired        = @($sorted | Where-Object Status -eq 'EXPIRED').Count
    HostnameIssues = @($sorted | Where-Object Status -eq 'HOSTNAME MISMATCH').Count
    TrustIssues    = @($sorted | Where-Object Status -eq 'TRUST ERROR').Count
    Failed         = @($sorted | Where-Object Status -eq 'CHECK FAILED').Count
}

$json = ConvertTo-Json -InputObject ([ordered]@{
    GeneratedAt = $runAt.ToString('o')
    Summary     = $summary
    Thresholds  = $thresholds
    Results     = $sorted
}) -Depth 8 -Compress
$json = $json.Replace('</', '<\/')

$templatePath = Join-Path $scriptDir 'dashboard-template.html'
if (-not (Test-Path -LiteralPath $templatePath)) { throw "Dashboard template not found: $templatePath" }
$html = Get-Content -LiteralPath $templatePath -Raw -Encoding UTF8
$html = $html.Replace('__DATA__', $json)
Set-Content -LiteralPath $dashboardPath -Value $html -Encoding UTF8

Write-Host "`nSummary: $($summary.Total) total | $($summary.Valid) valid | $($summary.Expiring) expiring | $($summary.Expired) expired | $($summary.HostnameIssues) hostname issues | $($summary.TrustIssues) trust issues | $($summary.Failed) failed" -ForegroundColor Cyan
Write-Host "Latest CSV: $latestCsv`nHistory: $historyCsv`nDashboard: $dashboardPath"
if ($removedReports -gt 0) {
    Write-Host "Cleanup: Removed $removedReports historical report(s) older than $retentionDays days." -ForegroundColor DarkGray
}

if ($notifyEnabled) {
    Write-Warning 'Notifications are marked enabled, but no mail sender is included. No email was sent.'
}

if (-not $NoOpenDashboard) {
    try {
        Start-Process $dashboardPath
    }
    catch {
        Write-Warning $_.Exception.Message
    }
}

