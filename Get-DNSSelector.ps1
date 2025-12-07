<#
.SYNOPSIS
    Queries a domain or a list of domains for their DKIM selectors and associated TXT records.

.DESCRIPTION
    This script discovers DKIM selectors and validates DKIM TXT records for specified domains.
    It attempts to resolve a comprehensive list of known common DKIM selectors.

    Outputs structured objects (PSCustomObject) for easy filtering, sorting, or exporting.

.PARAMETER Domain
    The domain name(s) to query (e.g., 'example.com', 'contoso.org').
    Can accept a single domain or an array of domains.
    Required when running the script directly.

.PARAMETER CustomSelectors
    Optional. An array of custom DKIM selectors to check in addition to the
    default common selectors.

.EXAMPLE
    .\Get-DkimSelector.ps1 -Domain "google.com"

    Queries 'google.com' for common DKIM selectors and displays the results.

.EXAMPLE
    .\Get-DkimSelector.ps1 -Domain "microsoft.com", "amazon.com"

    Queries multiple domains specified on the command line.

.EXAMPLE
    "domain1.com", "domain2.net" | .\Get-DkimSelector.ps1

    Pipes a list of domains to the script for DKIM selector lookup.

.EXAMPLE
    .\Get-DkimSelector.ps1 -Domain "yourdomain.com" -CustomSelectors @("myselector", "prodkey")

    Queries 'yourdomain.com' using common selectors and also 'myselector' and 'prodkey'.

.OUTPUTS
    PSCustomObject for each domain processed, with properties:
    - Domain: The domain name queried.
    - DkimSelector: The specific selector found (e.g., 'default', 'google'), or $null if none.
    - DkimRecordContent: The full content of the DKIM TXT record, or $null if none found.
    - DkimStatus: 'Found' if a valid DKIM record was discovered, otherwise 'Not Found'.
    - ErrorMessage: Any error message encountered during DNS lookup for that domain/selector, or $null.
#>

# --- Script-level Param Block ---
# This allows the script to directly accept parameters when executed from the command line.
param(
    [Parameter(Mandatory = $false, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
    [string[]]$Domain,

    [Parameter(Mandatory = $false)]
    [string[]]$CustomSelectors
)

# --- Function Definition ---
# Encapsulates the core logic for reusability.
function Invoke-DkimScan {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Low')]
    param(
        [Parameter(Mandatory = $true, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [string[]]$Domain,

        [Parameter(Mandatory = $false)]
        [string[]]$CustomSelectors
    )

    begin {
        # Comprehensive list of common DKIM selectors
        $commonDkimSelectors = @(
            "default",      # Most common selector
            "google",       # Google Workspace (formerly G Suite)
            "selector1",    # Generic/various providers
            "selector2",    # Generic/various providers
            "k1",           # Mailchimp, Mandrill
            "s1",           # SendGrid
            "s2",           # SendGrid
            "hs1",          # HubSpot
            "hs2",          # HubSpot
            "ac",           # ActiveCampaign
            "gr",           # GetResponse
            "ml",           # MailerLite
            "emarsys",      # Emarsys
            "sendgrid",     # Sometimes used literally
            "office365",    # Less common, but seen
            "msa",          # Older Office 365
            "mandrill",     # Mandrill (sometimes used directly)
            "dkim",         # Generic
            "mail",         # Generic
            "mta",          # Generic
            "smtp",         # Generic
            "ses",          # Amazon SES
            "amazonses",    # Amazon SES (alternative)
            "cloudkey",     # Cloudflare
            "cf",           # Cloudflare (less common)
            "zoho",         # Zoho Mail
            "zmail",        # Zoho Mail
            "pardot",       # Pardot
            "campaigner",   # Campaigner
            "intercom",     # Intercom
            "docusign",     # DocuSign
            "sparkpost",    # SparkPost (sometimes followed by numbers, e.g., sp0000)
            "outlook",      # Outlook.com / Microsoft (less common)
            "cpanel",       # cPanel setups
            "dreamhost",    # DreamHost
            "fastmail",     # FastMail
            "rackspace",    # Rackspace
            "20180907",     # Example of a date-based selector (Google, often changes)
            "20200810",     # Another common date pattern
            "selector-01",  # Some specific setups
            "selector-02"   # Some specific setups
        )

        # Combine common and any custom selectors, ensure uniqueness and sort for consistent checking
        $allSelectors = ($commonDkimSelectors + $CustomSelectors) | Sort-Object -Unique

        Write-Verbose "Initialized with $($allSelectors.Count) unique selectors to check."
    }

    process {
        foreach ($currentDomain in $Domain) {
            if ($PSCmdlet.ShouldProcess($currentDomain, "Querying DKIM records for")) {
                Write-Verbose "Processing domain: $currentDomain"
                $foundSelector = $null
                $dkimRecordContent = $null
                $dkimFound = $false
                $domainErrorMessage = $null # To store any DNS resolution error for the domain

                foreach ($selector in $allSelectors) {
                    $recordName = "$selector._domainkey.$currentDomain"
                    Write-Verbose "Attempting to resolve TXT record for: $recordName"

                    try {
                        # Resolve-DnsName will throw an error if the record doesn't exist or DNS server is unreachable
                        # -ErrorAction Stop ensures the 'catch' block is triggered for any DNS resolution failure.
                        $dnsRecords = Resolve-DnsName -Name $recordName -Type TXT -ErrorAction Stop

                        if ($dnsRecords) {
                            foreach ($record in $dnsRecords) {
                                # Check if the TXT record content matches DKIM format (v=DKIM1 and k=)
                                if ($record.Strings -match "v=DKIM1" -and $record.Strings -match "k=") {
                                    $foundSelector = $selector
                                    # Join array of strings into one if the TXT record is split across multiple strings
                                    $dkimRecordContent = ($record.Strings -join ' ')
                                    $dkimFound = $true
                                    Write-Verbose "Found DKIM record for $currentDomain with selector $selector"
                                    break # Exit inner loop, valid DKIM record found
                                }
                            }
                        }
                    }
                    catch {
                    # Capture exception object robustly
                    $caughtException = $_.Exception
                    # Extract the message into a plain string variable
                    $exceptionMessage = $caughtException.Message
                    # Construct error message using explicit string concatenation
                    $domainErrorMessage = "DNS lookup failed for " + $recordName + ": " + $exceptionMessage
                    Write-Verbose $domainErrorMessage
                }

                    if ($dkimFound) {
                        break # Exit outer loop if a DKIM record was found for the current domain
                    }
                }

                # Output the structured result for the current domain
                [PSCustomObject]@{
                    Domain            = $currentDomain
                    DkimSelector      = $foundSelector
                    DkimRecordContent = $dkimRecordContent
                    DkimStatus        = if ($dkimFound) {"Found"} else {"Not Found"}
                    ErrorMessage      = $domainErrorMessage # Report any DNS error if no DKIM found
                }
            }
        }
    }

    end {
        # No specific cleanup needed here.
    }
}

# --- Script Execution ---
# This block decides how the script runs based on whether parameters were passed.

# If the 'Domain' parameter (or pipeline input) was provided to the script,
# call the Invoke-DkimScan function with those parameters.
# The `if ($PSCmdlet.MyInvocation.BoundParameters.ContainsKey('Domain'))` check is more reliable
# than just counting, as it specifically checks if 'Domain' was provided by the user.
# Using the script's own $Domain and $CustomSelectors variables.
if ($Domain.Length -gt 0 -or $PSCmdlet.MyInvocation.MyCommand.Parameters.ContainsKey('Domain') ) {
    Write-Verbose "Script invoked with domain(s) or pipeline input. Performing scan."
    Invoke-DkimScan -Domain $Domain -CustomSelectors $CustomSelectors
}
else {
    # If no 'Domain' parameter was provided to the script, display a helpful message
    # and run example usage.
    Write-Host "No domain(s) provided directly to the script. Running example usage."
    Write-Host "To use, call like: .\Get-DkimSelector.ps1 -Domain \"example.com\""
    Write-Host "Or pipe: \"domain1.com\", \"domain2.net\" | .\Get-DkimSelector.ps1"
    Write-Host ""

    # --- Example Usage (these will only run if no parameters are provided to the script) ---

    Write-Host "--- Example 1: Querying a single well-known domain (google.com) ---"
    Invoke-DkimScan -Domain "google.com"
    Write-Host "`n"

    Write-Host "--- Example 2: Querying multiple domains from a list ---"
    $exampleDomains = @(
        "microsoft.com",
        "amazon.com",
        "example.com",        # Typically has a basic DKIM record
        "fakedomain12345.com", # Example of a domain that likely won't have a DKIM record
        "wikipedia.org"
    )
    Invoke-DkimScan -Domain $exampleDomains
    Write-Host "`n"

    Write-Host "--- Example 3: Querying a domain with a custom selector (example.com with mycustomkey) ---"
    Invoke-DkimScan -Domain "example.com" -CustomSelectors "mycustomkey" -Verbose # Using -Verbose to see detailed steps
    Write-Host "`n"

    Write-Host "--- Example 4: Piping domains to the script ---"
    "apple.com", "facebook.com", "unknown.invalid" | Invoke-DkimScan
    Write-Host "`n"
}