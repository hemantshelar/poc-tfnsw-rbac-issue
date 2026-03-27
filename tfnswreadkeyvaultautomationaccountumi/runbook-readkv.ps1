#requires -Version 7.2
<#
.SYNOPSIS
  Same behavior as tfnswreadkeyvaultmi: read the alphabetically first Key Vault secret.

.DESCRIPTION
  Cross-tenant path (matches ClientAssertionCredential in .NET):
  1) User-assigned MI token for api://AzureADTokenExchange (federated credential audience)
  2) OAuth2 client_credentials at the Key Vault tenant token endpoint with that JWT as client_assertion
  3) Key Vault REST: list secrets (paged), pick first name by ordinal sort, GET secret value

  Configure Automation Account variables (recommended) or edit defaults below.
  Attach user-assigned managed identity mi-int-test to the Automation Account.

  Source folder: tfnswreadkeyvaultautomationaccountumi
#>

#region ---- Configuration (override via Automation variables if set) ----

$KeyVaultVaultUri = 'https://testkeyvalutrbac.vault.azure.net/'
$AzureAdTenantId = 'd71b85a1-bd52-4608-b997-4a1d5cd16f6a'
$AzureAdFederatedApplicationClientId = 'ea991637-3132-47d7-968a-b7108777b50b'
# mi-int-test client id
$ManagedIdentityClientId = '02d1026a-3b79-4f77-b5cf-921ca3472a29'

# Optional: if you store these in Automation variables (same names without type prefix)
function Get-AutomationVariableSafe {
    param([string]$Name)
    try {
        return Get-AutomationVariable -Name $Name -ErrorAction Stop
    } catch {
        return $null
    }
}

if ($null -ne (Get-AutomationVariableSafe 'KeyVaultVaultUri')) { $KeyVaultVaultUri = Get-AutomationVariableSafe 'KeyVaultVaultUri' }
if ($null -ne (Get-AutomationVariableSafe 'AzureAdTenantId')) { $AzureAdTenantId = Get-AutomationVariableSafe 'AzureAdTenantId' }
if ($null -ne (Get-AutomationVariableSafe 'AzureAdFederatedApplicationClientId')) { $AzureAdFederatedApplicationClientId = Get-AutomationVariableSafe 'AzureAdFederatedApplicationClientId' }
if ($null -ne (Get-AutomationVariableSafe 'ManagedIdentityClientId')) { $ManagedIdentityClientId = Get-AutomationVariableSafe 'ManagedIdentityClientId' }

#endregion

$ErrorActionPreference = 'Stop'
$FedExchangeResource = 'api://AzureADTokenExchange'
$KvScope = 'https://vault.azure.net/.default'
$KvApiVersion = '7.4'

function Get-ManagedIdentityAssertionToken {
    param(
        [Parameter(Mandatory)][string]$Resource,
        [Parameter(Mandatory)][string]$UserAssignedClientId
    )

    # App Service / Functions / Automation (managed identity endpoint)
    if ($env:IDENTITY_ENDPOINT -and $env:IDENTITY_HEADER) {
        $encoded = [uri]::EscapeDataString($Resource)
        $uri = "$($env:IDENTITY_ENDPOINT)?resource=$encoded&api-version=2019-08-01&client_id=$UserAssignedClientId"
        $resp = Invoke-RestMethod -Uri $uri -Method Get -Headers @{ 'X-IDENTITY-HEADER' = $env:IDENTITY_HEADER }
        return $resp.access_token
    }

    # IMDS fallback
    $encoded = [uri]::EscapeDataString($Resource)
    $uri = "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=$encoded&client_id=$UserAssignedClientId"
    $resp = Invoke-RestMethod -Uri $uri -Method Get -Headers @{ Metadata = 'true' }
    return $resp.access_token
}

function Get-KeyVaultAccessTokenFromFederation {
    param(
        [Parameter(Mandatory)][string]$TenantId,
        [Parameter(Mandatory)][string]$FederatedAppClientId,
        [Parameter(Mandatory)][string]$ClientAssertionJwt
    )

    $tokenUri = "https://login.microsoftonline.com/$TenantId/oauth2/v2.0/token"
    $body = @(
        "client_id=$([uri]::EscapeDataString($FederatedAppClientId))",
        "scope=$([uri]::EscapeDataString($KvScope))",
        'grant_type=client_credentials',
        "client_assertion_type=$([uri]::EscapeDataString('urn:ietf:params:oauth:client-assertion-type:jwt-bearer'))",
        "client_assertion=$([uri]::EscapeDataString($ClientAssertionJwt))"
    ) -join '&'

    $resp = Invoke-RestMethod -Uri $tokenUri -Method Post -Body $body -ContentType 'application/x-www-form-urlencoded'
    return $resp.access_token
}

function Get-SecretNameFromListItemId {
    param([string]$Id)
    # List API may return .../secrets/name/version or .../secrets/name (no version segment)
    if ($Id -match '/secrets/([^/?#]+)') {
        return $Matches[1]
    }
    throw "Could not parse secret name from id: $Id"
}

# --- main ---

if ([string]::IsNullOrWhiteSpace($KeyVaultVaultUri)) {
    throw 'KeyVaultVaultUri is required.'
}

$vaultBase = $KeyVaultVaultUri.TrimEnd('/')

Write-Output "Getting MI token for federated exchange (resource=$FedExchangeResource)..."
$assertion = Get-ManagedIdentityAssertionToken -Resource $FedExchangeResource -UserAssignedClientId $ManagedIdentityClientId

Write-Output "Exchanging assertion for Key Vault token (tenant=$AzureAdTenantId)..."
$kvToken = Get-KeyVaultAccessTokenFromFederation -TenantId $AzureAdTenantId -FederatedAppClientId $AzureAdFederatedApplicationClientId -ClientAssertionJwt $assertion

$headers = @{ Authorization = "Bearer $kvToken" }

Write-Output 'Listing secrets (all pages)...'
$allItems = [System.Collections.Generic.List[object]]::new()
$next = "$vaultBase/secrets?api-version=$KvApiVersion"
while ($next) {
    $page = Invoke-RestMethod -Uri $next -Headers $headers -Method Get
    foreach ($item in $page.value) {
        [void]$allItems.Add($item)
    }
    $next = $page.nextLink
}

if ($allItems.Count -eq 0) {
    throw 'Key Vault contains no secrets.'
}

$names = foreach ($item in $allItems) {
    Get-SecretNameFromListItemId -Id $item.id
}


# Match C# string.CompareOrdinal: smallest name in ordinal order
$firstName = $null
foreach ($n in $names) {
    if ($null -eq $firstName -or [string]::CompareOrdinal($n, $firstName) -lt 0) {
        $firstName = $n
    }
}
Write-Output "First secret (ordinal sort): $firstName"

$secretUrl = "$vaultBase/secrets/$([uri]::EscapeDataString($firstName))?api-version=$KvApiVersion"
$secret = Invoke-RestMethod -Uri $secretUrl -Headers $headers -Method Get

Write-Output "secretName=$($secret.id)"
# Do not log secret value in production logs; output for POC verification (same as HTTP function body)
Write-Output "secretValue=$($secret.value)"
