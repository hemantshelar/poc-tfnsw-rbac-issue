using Azure;
using Azure.Core;
using Azure.Identity;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Azure.ResourceManager;
using Azure.ResourceManager.Authorization;
using Azure.ResourceManager.Authorization.Models;

namespace AddKeyVaultAccess;

/// <summary>
/// Assigns the built-in Key Vault Reader role at a Key Vault scope using the caller's Azure credentials (UMI in Azure).
/// </summary>
public sealed class KeyVaultRbacService
{
    /// <summary>Well-known built-in role: Key Vault Reader</summary>
    public const string KeyVaultReaderRoleDefinitionId = "21090545-7ca7-4776-b359-136a9819b1b8";

    private readonly IConfiguration _configuration;
    private readonly ILogger<KeyVaultRbacService> _logger;

    public KeyVaultRbacService(IConfiguration configuration, ILogger<KeyVaultRbacService> logger)
    {
        _configuration = configuration;
        _logger = logger;
    }

    public async Task<KeyVaultRbacResult> EnsureKeyVaultReaderAsync(Guid principalObjectId, CancellationToken cancellationToken)
    {
        var vaultSub = _configuration["KeyVault:SubscriptionId"];
        var vaultRg = _configuration["KeyVault:ResourceGroupName"];
        var vaultName = _configuration["KeyVault:VaultName"];

        if (string.IsNullOrWhiteSpace(vaultSub) || string.IsNullOrWhiteSpace(vaultRg) || string.IsNullOrWhiteSpace(vaultName))
        {
            return KeyVaultRbacResult.Fail(
                "Missing configuration: KeyVault:SubscriptionId, KeyVault:ResourceGroupName, KeyVault:VaultName must be set.");
        }

        var scopeResourceId =
            $"/subscriptions/{vaultSub.Trim()}/resourceGroups/{vaultRg.Trim()}/providers/Microsoft.KeyVault/vaults/{vaultName.Trim()}";

        var credential = CreateCredential();
        var armClient = new ArmClient(credential);

        var scope = ResourceIdentifier.Parse(scopeResourceId);
        var roleDefinitionId = new ResourceIdentifier(
            $"/subscriptions/{vaultSub.Trim()}/providers/Microsoft.Authorization/roleDefinitions/{KeyVaultReaderRoleDefinitionId}");

        var roleAssignments = armClient.GetRoleAssignments(scope);

        await foreach (var existing in roleAssignments.GetAllAsync(null, null, null, cancellationToken))
        {
            var data = existing.Data;
            if (data.PrincipalId == principalObjectId
                && string.Equals(data.RoleDefinitionId?.Name, KeyVaultReaderRoleDefinitionId, StringComparison.OrdinalIgnoreCase))
            {
                _logger.LogInformation(
                    "Key Vault Reader already assigned for principal {PrincipalId} at scope {Scope}.",
                    principalObjectId,
                    scopeResourceId);
                return KeyVaultRbacResult.AlreadyAssigned(existing.Id.Name);
            }
        }

        var assignmentName = Guid.NewGuid().ToString();
        var content = new RoleAssignmentCreateOrUpdateContent(roleDefinitionId, principalObjectId)
        {
            PrincipalType = RoleManagementPrincipalType.ServicePrincipal
        };

        try
        {
            var op = await roleAssignments.CreateOrUpdateAsync(WaitUntil.Completed, assignmentName, content, cancellationToken);
            var created = op.Value;
            _logger.LogInformation(
                "Created Key Vault Reader assignment {Assignment} for principal {PrincipalId} at {Scope}.",
                created.Id.Name,
                principalObjectId,
                scopeResourceId);
            return KeyVaultRbacResult.Created(created.Id.Name ?? assignmentName);
        }
        catch (RequestFailedException ex) when (ex.Status == 409)
        {
            _logger.LogWarning(ex, "Conflict creating role assignment (may already exist). Re-checking assignments.");
            await foreach (var existing in roleAssignments.GetAllAsync(null, null, null, cancellationToken))
            {
                if (existing.Data.PrincipalId == principalObjectId
                    && string.Equals(existing.Data.RoleDefinitionId?.Name, KeyVaultReaderRoleDefinitionId, StringComparison.OrdinalIgnoreCase))
                {
                    return KeyVaultRbacResult.AlreadyAssigned(existing.Id.Name);
                }
            }
            return KeyVaultRbacResult.Fail($"Role assignment conflict: {ex.Message}");
        }
    }

    private TokenCredential CreateCredential()
    {
        var options = new DefaultAzureCredentialOptions();
        var clientId = _configuration["Azure:ManagedIdentityClientId"];
        if (!string.IsNullOrWhiteSpace(clientId))
            options.ManagedIdentityClientId = clientId.Trim();

        return new DefaultAzureCredential(options);
    }
}

public sealed record KeyVaultRbacResult(bool Success, string Message, string? RoleAssignmentName, bool AlreadyExisted)
{
    public static KeyVaultRbacResult Created(string assignmentName) =>
        new(true, "Key Vault Reader role assigned.", assignmentName, false);

    public static KeyVaultRbacResult AlreadyAssigned(string? assignmentName) =>
        new(true, "Key Vault Reader role was already assigned to this principal.", assignmentName, true);

    public static KeyVaultRbacResult Fail(string message) =>
        new(false, message, null, false);
}
