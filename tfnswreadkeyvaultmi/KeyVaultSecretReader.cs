using Azure.Core;
using Azure.Identity;
using Azure.Security.KeyVault.Secrets;
using Microsoft.Extensions.Configuration;

namespace TfnswReadKeyVaultMi;

/// <summary>
/// Reads secrets from Key Vault.
/// Cross-tenant (Function App tenant A, vault tenant B): use a user-assigned MI in A, a multi-tenant app in A with a federated
/// credential for that MI, and the same app's enterprise principal in B with Key Vault RBAC. This class exchanges the MI token
/// (audience api://AzureADTokenExchange) for an app token in tenant B via ClientAssertionCredential so Key Vault sees issuer sts.windows.net/&lt;vault tenant&gt;.
/// Same-tenant: omit federated application client id and use DefaultAzureCredential only.
/// </summary>
public sealed class KeyVaultSecretReader
{
    private const string AzureAdFedExchangeScope = "api://AzureADTokenExchange/.default";

    private readonly IConfiguration _configuration;

    public KeyVaultSecretReader(IConfiguration configuration)
    {
        _configuration = configuration;
    }

    public async Task<ReadFirstSecretResult> ReadFirstSecretAlphabeticallyAsync(CancellationToken cancellationToken)
    {
        var vaultUri = GetFirstNonEmpty(
            "KeyVault:VaultUri",
            "KeyVault_VaultUri");
        if (string.IsNullOrWhiteSpace(vaultUri))
            return ReadFirstSecretResult.Fail(
                "Missing Key Vault URI. Set KeyVault__VaultUri (double underscore) or KeyVault_VaultUri.");

        if (!Uri.TryCreate(vaultUri.Trim(), UriKind.Absolute, out var uri) || (uri.Scheme != "https" && uri.Scheme != "http"))
            return ReadFirstSecretResult.Fail("KeyVault:VaultUri must be an absolute URI.");

        var credResult = TryCreateCredential();
        if (!credResult.Success)
            return ReadFirstSecretResult.Fail(credResult.Error!);

        var client = new SecretClient(uri, credResult.Credential!);

        string? firstName = null;
        await foreach (var props in client.GetPropertiesOfSecretsAsync(cancellationToken).ConfigureAwait(false))
        {
            if (props.Name is null)
                continue;
            if (firstName is null || string.CompareOrdinal(props.Name, firstName) < 0)
                firstName = props.Name;
        }

        if (firstName is null)
            return ReadFirstSecretResult.Fail("Key Vault contains no secrets.");

        var secret = await client.GetSecretAsync(firstName, cancellationToken: cancellationToken).ConfigureAwait(false);
        return ReadFirstSecretResult.Ok(secret.Value.Name, secret.Value.Value);
    }

    private CreateCredentialResult TryCreateCredential()
    {
        // Azure App Settings must use "__" for nested keys (AzureAd__TenantId → AzureAd:TenantId).
        // Single-underscore names are common mistakes; we accept them as fallbacks.
        var keyVaultTenantId = GetFirstNonEmpty(
            "AzureAd:TenantId",
            "AzureAd_TenantId");
        var federatedAppClientId = GetFirstNonEmpty(
            "AzureAd:FederatedApplicationClientId",
            "AzureAd_FederatedApplicationClientId",
            "AzureAd:ClientId",
            "AzureAd_ClientId");
        var userAssignedMiClientId = GetManagedIdentityClientId();

        var hasFederatedApp = !string.IsNullOrWhiteSpace(federatedAppClientId);
        if (hasFederatedApp)
        {
            if (string.IsNullOrWhiteSpace(keyVaultTenantId) || string.IsNullOrWhiteSpace(userAssignedMiClientId))
            {
                return CreateCredentialResult.Fail(
                    "AzureAd:FederatedApplicationClientId is set: also set AzureAd__TenantId (Key Vault directory) "
                    + "and ManagedIdentity__ClientId or AZURE_CLIENT_ID (user-assigned MI with a federated credential on that app).");
            }

            var miForAssertion = new ManagedIdentityCredential(
                ManagedIdentityId.FromUserAssignedClientId(userAssignedMiClientId));
            var assertionCredential = new ClientAssertionCredential(
                keyVaultTenantId,
                federatedAppClientId,
                async cancellationToken =>
                {
                    var federated = await miForAssertion.GetTokenAsync(
                        new TokenRequestContext(new[] { AzureAdFedExchangeScope }),
                        cancellationToken).ConfigureAwait(false);
                    return federated.Token;
                });
            return CreateCredentialResult.Ok(assertionCredential);
        }

        var dacOptions = new DefaultAzureCredentialOptions
        {
            ExcludeInteractiveBrowserCredential = true,
        };

        if (!string.IsNullOrWhiteSpace(keyVaultTenantId))
            dacOptions.AdditionallyAllowedTenants.Add(keyVaultTenantId);

        if (!string.IsNullOrWhiteSpace(userAssignedMiClientId))
            dacOptions.ManagedIdentityClientId = userAssignedMiClientId;

        return CreateCredentialResult.Ok(new DefaultAzureCredential(dacOptions));
    }

    /// <summary>First non-empty trimmed value among colon keys and legacy single-underscore App Service names.</summary>
    private string? GetFirstNonEmpty(params string[] keys)
    {
        foreach (var key in keys)
        {
            var v = _configuration[key];
            if (!string.IsNullOrWhiteSpace(v))
                return v.Trim();
        }

        return null;
    }

    /// <summary>
    /// Resolves user-assigned MI client id. Ignores AZURE_CLIENT_ID unless it looks like a GUID (avoids bogus values like "TEST").
    /// </summary>
    private string? GetManagedIdentityClientId()
    {
        var fromMi = GetFirstNonEmpty("ManagedIdentity:ClientId", "ManagedIdentity_ClientId");
        if (!string.IsNullOrWhiteSpace(fromMi))
            return fromMi;

        var env = _configuration["AZURE_CLIENT_ID"]?.Trim();
        if (string.IsNullOrWhiteSpace(env))
            return null;

        return Guid.TryParse(env, out _) ? env : null;
    }

    private sealed class CreateCredentialResult
    {
        public bool Success { get; init; }
        public string? Error { get; init; }
        public TokenCredential? Credential { get; init; }

        public static CreateCredentialResult Ok(TokenCredential credential) =>
            new() { Success = true, Credential = credential };

        public static CreateCredentialResult Fail(string error) =>
            new() { Success = false, Error = error };
    }
}

public sealed class ReadFirstSecretResult
{
    public bool Success { get; init; }
    public string? Error { get; init; }
    public string? SecretName { get; init; }
    public string? SecretValue { get; init; }

    public static ReadFirstSecretResult Ok(string name, string value) =>
        new() { Success = true, SecretName = name, SecretValue = value };

    public static ReadFirstSecretResult Fail(string error) =>
        new() { Success = false, Error = error };
}
