<#
.SYNOPSIS
    Retrieves various DNS records (NS, MX, SPF, DMARC, DKIM) for specified domains.

.DESCRIPTION
    This script queries DNS records for one or more domains.
    It can be run against a single domain provided as a parameter,
    or against a list of domains read from a text file.

    It retrieves:
    - Name Server (NS) records
    - Mail Exchanger (MX) records
    - Sender Policy Framework (SPF) records (TXT records containing 'v=spf')
    - DMARC Policy (TXT records for '_dmarc.domain.tld')
    - DKIM Record (attempts a comprehensive list of common selectors,
      including following CNAMEs)

.PARAMETER Domain
    Specifies a single domain name for which to retrieve DNS records.
    Example: -Domain "example.com"

.PARAMETER File
    Specifies a path to a text file containing a list of domain names,
    one domain per line. The script will process each domain in the file.
    Example: -File "C:\Temp\domains.txt"

.EXAMPLE
    ./GetDNSRecords.ps1 -Domain "google.com"
    Retrieves DNS records for google.com.

.EXAMPLE
    ./GetDNSRecords.ps1 -File "C:\Users\User\Desktop\mydomains.txt"
    Retrieves DNS records for all domains listed in mydomains.txt.

.NOTES
    - Requires PowerShell 5.1 or later (for Resolve-DnsName cmdlet).
    - Full WHOIS information is not directly retrievable by this script,
      as it requires external tools or web APIs.
    - DKIM records require a specific selector. This script now attempts
      to query a comprehensive list of common selectors and will follow
      CNAME records to find the actual TXT key.
#>

[CmdletBinding(DefaultParameterSetName = 'Domain')]
param (
    [Parameter(Mandatory = $true, ParameterSetName = 'Domain')]
    [string]$Domain,

    [Parameter(Mandatory = $true, ParameterSetName = 'File')]
    [string]$File
)

# Function to generate DKIM selectors based on patterns
function Get-DkimSelectors {
    param (
        [string[]]$SelectorPatterns
    )

    $selectors = New-Object System.Collections.Generic.HashSet[string]

    foreach ($pattern in $SelectorPatterns) {
        # Handle %N<start>,<end>% pattern (e.g., %N1,20%, %N01,20%)
        if ($pattern -match '^(.*?)(%N(\d+),(\d+)%)(.*)$') {
            $prefix = $Matches[1]
            $startNum = [int]$Matches[3]
            $endNum = [int]$Matches[4]
            $suffix = $Matches[5]
            $padZero = $pattern -match '%N0\d+,\d+%' # Check if padding with zero is implied by '01'

            for ($i = $startNum; $i -le $endNum; $i++) {
                $num = if ($padZero -and $i -lt 10) { "0$i" } else { "$i" }
                [void]$selectors.Add("$prefix$num$suffix")
            }
        }
        # Handle %L<val1>,<val2>,...% pattern (e.g., %L384,512,768,1024,2048%)
        elseif ($pattern -match '^(.*?)(%L([\d,]+)%)(.*)$') {
            $prefix = $Matches[1]
            $lengths = $Matches[3].Split(',')
            $suffix = $Matches[4]

            foreach ($len in $lengths) {
                [void]$selectors.Add("$prefix$len$suffix")
            }
        }
        # Handle plain selectors
        else {
            [void]$selectors.Add($pattern)
        }
    }
    return $selectors | Sort-Object
}

function Get-DomainDnsRecords {
    param (
        [string]$TargetDomain
    )

    Write-Host "`n--- Processing Domain: $($TargetDomain) ---" -ForegroundColor Cyan

    $results = [PSCustomObject]@{
        Domain               = $TargetDomain
        NSRecords            = @()
        MXRecords            = @()
        SPFRecord            = ""
        DMARCRecord          = ""
        DKIMRecord           = ""
        Errors               = @()
        DKIMCheckedSelectors = 0 # Initialize the property
    }

    # --- NS Records ---
    try {
        Write-Host "Checking NS Records..." -ForegroundColor DarkYellow
        $nsRecords = Resolve-DnsName -Name $TargetDomain -Type NS -ErrorAction SilentlyContinue | Select-Object -ExpandProperty NameHost
        if ($nsRecords) {
            $results.NSRecords = $nsRecords
            $nsRecords | ForEach-Object { Write-Host "  NS: $_" }
        } else {
            Write-Host "  No NS records found." -ForegroundColor Yellow
            $results.NSRecords = "N/A"
        }
    }
    catch {
        Write-Host "  Error retrieving NS records: $($_.Exception.Message)" -ForegroundColor Red
        $results.Errors += "NS Error: $($_.Exception.Message)"
        $results.NSRecords = "Error"
    }

    # --- MX Records ---
    try {
        Write-Host "Checking MX Records..." -ForegroundColor DarkYellow
        $mxRecords = Resolve-DnsName -Name $TargetDomain -Type MX -ErrorAction SilentlyContinue | Select-Object -Property Preference, NameExchange
        if ($mxRecords) {
            $results.MXRecords = $mxRecords | ForEach-Object { "$($_.Preference) $($_.NameExchange)" }
            $mxRecords | ForEach-Object { Write-Host "  MX: $($_.Preference) $($_.NameExchange)" }
        } else {
            Write-Host "  No MX records found." -ForegroundColor Yellow
            $results.MXRecords = "N/A"
        }
    }
    catch {
        Write-Host "  Error retrieving MX records: $($_.Exception.Message)" -ForegroundColor Red
        $results.Errors += "MX Error: $($_.Exception.Message)"
        $results.MXRecords = "Error"
    }

    # --- SPF Record ---
    try {
        Write-Host "Checking SPF Record..." -ForegroundColor DarkYellow
        $spfRecord = Resolve-DnsName -Name $TargetDomain -Type TXT -ErrorAction SilentlyContinue | Where-Object { $_.Strings -like "*v=spf*" } | Select-Object -ExpandProperty Strings -First 1
        if ($spfRecord) {
            $results.SPFRecord = $spfRecord
            Write-Host "  SPF: $($spfRecord)"
        } else {
            Write-Host "  No SPF record found." -ForegroundColor Yellow
            $results.SPFRecord = "N/A"
        }
    }
    catch {
        Write-Host "  Error retrieving SPF record: $($_.Exception.Message)" -ForegroundColor Red
        $results.Errors += "SPF Error: $($_.Exception.Message)"
        $results.SPFRecord = "Error"
    }

    # --- DMARC Policy ---
    try {
        Write-Host "Checking DMARC Policy..." -ForegroundColor DarkYellow
        $dmarcDomain = "_dmarc.$TargetDomain"
        $dmarcRecord = Resolve-DnsName -Name $dmarcDomain -Type TXT -ErrorAction SilentlyContinue | Where-Object { $_.Strings -like "*v=DMARC1*" } | Select-Object -ExpandProperty Strings -First 1
        if ($dmarcRecord) {
            $results.DMARCRecord = $dmarcRecord
            Write-Host "  DMARC: $($dmarcRecord)"
        } else {
            Write-Host "  No DMARC policy found for $($dmarcDomain)." -ForegroundColor Yellow
            $results.DMARCRecord = "N/A"
        }
    }
    catch {
        Write-Host "  Error retrieving DMARC policy: $($_.Exception.Message)" -ForegroundColor Red
        $results.Errors += "DMARC Error: $($_.Exception.Message)"
        $results.DMARCRecord = "Error"
    }

    # --- DKIM Record (comprehensive check, including CNAMEs) ---
    Write-Host "Checking DKIM Record (comprehensive selector list, including CNAME follow-up)..." -ForegroundColor DarkYellow

    # List of common DKIM selector patterns
    $dkimSelectorPatterns = @(
        "k%N1,20%", "default", "google", "mail", "class",
        "s%L384,512,768,1024,2048%", "m%L384,512,768,1024,2048%",
        "smtpapi", "dkim", "bfi", "spop", "spop1024", "beta", "domk",
        "key%N1,20%", "dk", "ei", "yesmail%N1,20%", "smtpout", "sm",
        "selector%N1,20%", "authsmtp", "alpha", "v%N1,5%", "mesmtp",
        "cm", "prod", "pm", "gamma", "dkrnt", "dkimrnt", "private",
        "gmmailerd", "pmta", "m%N1,20%", "x", "selector", "qcdkim",
        "postfix", "mikd", "main", "m", "dk20050327", "delta", "yibm",
        "wesmail", "test", "stigmate", "squaremail", "sitemail",
        "sel%N1,20%", "sasl", "sailthru", "rsa%N1,20%", "responsys",
        "publickey", "proddkim", "my%N1,20%", "mail-in", "ls%N1,20%",
        "key", "ED-DKIM", "ebmailerd", "eb%N1,20%", "dk%N1,20%",
        "Corporate", "care", "0xdeadbeef", "yousendit", "www", "tilprivate",
        "testdk", "snowcrash", "smtpcomcustomers", "smtpauth", "smtp",
        "sl%N1,20%", "sl", "sharedpool", "ses", "server", "scooby",
        "scarlet", "safe", "s", "s%N1,20%", "pvt", "primus", "primary",
        "postfix.private", "outbound", "originating", "one", "neomailout",
        "mx", "msa", "monkey", "mkt", "mimi", "mdaemon", "mailrelay",
        "mailjet", "mail-dkim", "mailo", "mandrill", "lists", "iweb",
        "iport", "id", "hubris", "googleapps", "global", "gears",
        "exim4u", "exim", "et", "dyn", "duh", "dksel", "dkimmail",
        "corp", "centralsmtp", "ca", "bfi", "auth", "allselector",
        "zendesk1", "dk%N01,20%", "dk%N1,9%", "dkim%N01,20%", "dkim%N1,9%", "dkim",
        "proddkim", "testdkim", "selector1", "selector2"
    )

    $expandedSelectors = Get-DkimSelectors -SelectorPatterns $dkimSelectorPatterns
    $dkimFound = $false

    foreach ($selector in $expandedSelectors) {
        $dkimLookupDomain = "$selector._domainkey.$TargetDomain"
        Write-Verbose "DEBUG: Attempting DKIM lookup for '$dkimLookupDomain' with selector '$selector'." # Added debug

        try {
            # --- Attempt 1: Check for direct TXT record ---
            Write-Verbose "DEBUG: Querying '$dkimLookupDomain' for TXT record directly."
            $dkimTxtQueryResult = Resolve-DnsName -Name $dkimLookupDomain -Type TXT -ErrorAction SilentlyContinue

            $dkimTxtRecordObject = $dkimTxtQueryResult | Where-Object { $_.RecordType -eq 'TXT' -and $_.Strings } | Select-Object -First 1

            if ($dkimTxtRecordObject) {
                $dkimRecord = $dkimTxtRecordObject.Strings
                $results.DKIMRecord = "$($selector): $($dkimRecord)"
                Write-Host "  DKIM ($($selector) - Direct TXT): $($dkimRecord)" -ForegroundColor Green
                $dkimFound = $true
                break # Stop after finding the first one
            }
            else {
                Write-Verbose "DEBUG: No direct TXT record found for '$dkimLookupDomain'. Checking for CNAME."

                # --- Attempt 2: Check for CNAME record and follow it ---
                $cnameQueryResult = Resolve-DnsName -Name $dkimLookupDomain -Type CNAME -ErrorAction SilentlyContinue

                $cnameObject = $cnameQueryResult | Where-Object { $_.RecordType -eq 'CNAME' -and -not [string]::IsNullOrWhiteSpace($_.NameHost) } | Select-Object -First 1

                if ($cnameObject) {
                    $cnameTarget = $cnameObject.NameHost
                    Write-Host "  Found CNAME for DKIM selector $($selector): $($cnameTarget). Attempting to resolve TXT at target..." -ForegroundColor DarkCyan
                    Write-Verbose "DEBUG: Following CNAME to target: '$cnameTarget'." # Added debug

                    # Now, resolve TXT records at the CNAME target
                    $cnameTargetTxtResults = Resolve-DnsName -Name $cnameTarget -Type TXT -ErrorAction SilentlyContinue

                    if ($cnameTargetTxtResults) {
                        Write-Verbose "DEBUG: Raw TXT query result for CNAME target '$cnameTarget':" # Added debug
                        $cnameTargetTxtResults | ForEach-Object {
                            Write-Verbose "DEBUG:   RecordType: $($_.RecordType), Name: $($_.Name)"
                            if ($_.RecordType -eq 'TXT' -and $_.Strings) {
                                Write-Verbose "DEBUG:   TXT Value: $($_.Strings -join '; ')"
                            }
                        }

                        $dkimTxtRecordObject = $cnameTargetTxtResults | Where-Object { $_.RecordType -eq 'TXT' -and $_.Strings } | Select-Object -First 1

                        if ($dkimTxtRecordObject) {
                            $dkimRecord = $dkimTxtRecordObject.Strings
                            $results.DKIMRecord = "$($selector) (via CNAME $($cnameTarget)): $($dkimRecord)"
                            Write-Host "  DKIM ($($selector) - via CNAME $($cnameTarget)): $($dkimRecord)" -ForegroundColor Green
                            $dkimFound = $true
                            break # Stop after finding the first one
                        } else {
                            Write-Verbose "  No valid TXT record found at CNAME target '$cnameTarget'."
                        }
                    } else {
                         Write-Verbose "  DEBUG: No DNS query results for CNAME target '$cnameTarget'." # Added debug
                    }
                } else {
                    Write-Verbose "DEBUG: No CNAME record found for '$dkimLookupDomain'."
                }
            }
        }
        catch {
            # Log error but don't stop the loop, as other selectors might work
            Write-Verbose "  Error checking DKIM for $($dkimLookupDomain) or its CNAME target: $($_.Exception.Message)"
            $results.Errors += "DKIM for $($selector) Error: $($_.Exception.Message)"
        }
    }

    if (-not $dkimFound) {
        Write-Host "  No DKIM record found with common selectors (including CNAME follow-up)." -ForegroundColor Yellow
        $results.DKIMRecord = "N/A (no common selector found or resolved via CNAME)"
    }
    # Set the count of checked selectors
    $results.DKIMCheckedSelectors = $expandedSelectors.Count

    return $results
}

# --- Main Script Logic ---
$allResults = @()

if ($PSCmdlet.ParameterSetName -eq 'Domain') {
    # Process a single domain
    $allResults += Get-DomainDnsRecords -TargetDomain $Domain
}
elseif ($PSCmdlet.ParameterSetName -eq 'File') {
    # Validate file path
    if (-not (Test-Path $File)) {
        Write-Error "The specified file '$File' does not exist."
        exit 1
    }

    # Read domains from file and process each
    $domainsFromFile = Get-Content $File | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }

    if ($domainsFromFile.Count -eq 0) {
        Write-Warning "The file '$File' contains no valid domain names."
        exit 0
    }

    foreach ($line in $domainsFromFile) {
        # Trim whitespace and ensure it's not an empty line
        $currentDomain = $line.Trim()
        if ([string]::IsNullOrWhiteSpace($currentDomain)) {
            continue # Skip empty lines
        }
        $allResults += Get-DomainDnsRecords -TargetDomain $currentDomain
    }
}

Write-Host "`n--- Summary of All Results ---" -ForegroundColor Green
$allResults | Format-Table -AutoSize
