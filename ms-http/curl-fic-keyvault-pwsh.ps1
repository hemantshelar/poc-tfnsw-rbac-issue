# PowerShell Cloud Shell: do NOT use "curl" for HTTP — use Invoke-RestMethod (same as runbook-readkv.ps1).
# This file is the same flow without curl; use curl-fic-keyvault.sh in Bash Cloud Shell for literal curl.
#
# Cloud Shell may not have your user-assigned MI attached (same caveat as curl-fic-keyvault.sh).

$ErrorActionPreference = 'Stop'

$KeyVaultVaultUri = 'https://testkeyvalutrbac.vault.azure.net/'
$AzureAdTenantId = 'd71b85a1-bd52-4608-b997-4a1d5cd16f6a'
$AzureAdFederatedApplicationClientId = 'ea991637-3132-47d7-968a-b7108777b50b'
$ManagedIdentityClientId = '02d1026a-3b79-4f77-b5cf-921ca3472a29'
$FedExchangeResource = 'api://AzureADTokenExchange'
$KvScope = 'https://vault.azure.net/.default'
$KvApiVersion = '7.4'

$encoded = [uri]::EscapeDataString($FedExchangeResource)
$imdsUri = "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=$encoded&client_id=$ManagedIdentityClientId"
Write-Host 'Step 1: IMDS token...'
$resp1 = Invoke-RestMethod -Uri $imdsUri -Method Get -Headers @{ Metadata = 'true' }
$assertion = $resp1.access_token

$tokenUri = "https://login.microsoftonline.com/$AzureAdTenantId/oauth2/v2.0/token"
$body = @(
    "client_id=$([uri]::EscapeDataString($AzureAdFederatedApplicationClientId))",
    "scope=$([uri]::EscapeDataString($KvScope))",
    'grant_type=client_credentials',
    "client_assertion_type=$([uri]::EscapeDataString('urn:ietf:params:oauth:client-assertion-type:jwt-bearer'))",
    "client_assertion=$([uri]::EscapeDataString($assertion))"
) -join '&'
Write-Host 'Step 2: Token exchange...'
$resp2 = Invoke-RestMethod -Uri $tokenUri -Method Post -Body $body -ContentType 'application/x-www-form-urlencoded'
$kvToken = $resp2.access_token

$vaultBase = $KeyVaultVaultUri.TrimEnd('/')
$headers = @{ Authorization = "Bearer $kvToken" }
Write-Host 'Step 3: List secrets (all pages)...'
$allItems = [System.Collections.Generic.List[object]]::new()
$next = "$vaultBase/secrets?api-version=$KvApiVersion"
while ($next) {
    $page = Invoke-RestMethod -Uri $next -Headers $headers -Method Get
    foreach ($item in $page.value) { [void]$allItems.Add($item) }
    $next = $page.nextLink
}
if ($allItems.Count -eq 0) { throw 'No secrets.' }

$names = foreach ($item in $allItems) {
    if ($item.id -match '/secrets/([^/?#]+)') { $Matches[1] }
}
$firstName = $null
foreach ($n in $names) {
    if ($null -eq $firstName -or [string]::CompareOrdinal($n, $firstName) -lt 0) { $firstName = $n }
}
Write-Host "Step 4: Get secret '$firstName'..."
$secretUrl = "$vaultBase/secrets/$([uri]::EscapeDataString($firstName))?api-version=$KvApiVersion"
$secret = Invoke-RestMethod -Uri $secretUrl -Headers $headers -Method Get
$secret | ConvertTo-Json -Depth 5
