using Azure.Identity;
using Azure.Security.KeyVault.Secrets;
using Microsoft.Extensions.Configuration;

namespace TfnswReadKeyVault;

/// <summary>
/// Reads secrets from Key Vault using a service principal. Token authority uses the Key Vault tenant
/// (AzureAd:TenantId), which is required when the app runs in a different tenant than the vault.
/// </summary>
public sealed class KeyVaultSecretReader
{
    private readonly IConfiguration _configuration;

    public KeyVaultSecretReader(IConfiguration configuration)
    {
        _configuration = configuration;
    }

    public async Task<ReadFirstSecretResult> ReadFirstSecretAlphabeticallyAsync(CancellationToken cancellationToken)
    {
        var vaultUri = _configuration["KeyVault:VaultUri"];
        var tenantId = _configuration["AzureAd:TenantId"];
        var clientId = _configuration["AzureAd:ClientId"];
        var clientSecret = _configuration["AzureAd:ClientSecret"];

        if (string.IsNullOrWhiteSpace(vaultUri))
            return ReadFirstSecretResult.Fail("Missing configuration KeyVault:VaultUri.");
        if (string.IsNullOrWhiteSpace(tenantId))
            return ReadFirstSecretResult.Fail("Missing configuration AzureAd:TenantId (Key Vault directory / token authority).");
        if (string.IsNullOrWhiteSpace(clientId))
            return ReadFirstSecretResult.Fail("Missing configuration AzureAd:ClientId.");
        if (string.IsNullOrWhiteSpace(clientSecret))
            return ReadFirstSecretResult.Fail("Missing configuration AzureAd:ClientSecret.");

        if (!Uri.TryCreate(vaultUri.Trim(), UriKind.Absolute, out var uri) || (uri.Scheme != "https" && uri.Scheme != "http"))
            return ReadFirstSecretResult.Fail("KeyVault:VaultUri must be an absolute URI.");

        var credential = new ClientSecretCredential(tenantId.Trim(), clientId.Trim(), clientSecret);
        var client = new SecretClient(uri, credential);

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
