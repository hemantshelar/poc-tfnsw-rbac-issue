using System.Security.Cryptography;
using System.Text;
using Azure;
using Azure.Core;
using Azure.Identity;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Azure.ResourceManager;
using Azure.ResourceManager.Authorization;
using Azure.ResourceManager.Authorization.Models;
using Azure.ResourceManager.Resources;

namespace AddKeyVaultAccess;

/// <summary>Maps optional API strings to ARM principal types. Omitted means let Azure infer from object id.</summary>
public static class PrincipalTypeInput
{
    /// <summary>Returns null when <paramref name="value"/> is null/whitespace (infer).</summary>
    public static bool TryParse(string? value, out RoleManagementPrincipalType? principalType, out string? error)
    {
        principalType = null;
        error = null;
        if (string.IsNullOrWhiteSpace(value))
            return true;

        switch (value.Trim())
        {
            case "User":
                principalType = RoleManagementPrincipalType.User;
                return true;
            case "Group":
                principalType = RoleManagementPrincipalType.Group;
                return true;
            case "ServicePrincipal":
            case "ManagedIdentity":
                principalType = RoleManagementPrincipalType.ServicePrincipal;
                return true;
            default:
                error = "principalType must be User, Group, ServicePrincipal, or ManagedIdentity (or omit to infer).";
                return false;
        }
    }
}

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

    /// <param name="principalHomeTenantId">
    /// Optional Microsoft Entra tenant id where <paramref name="principalObjectId"/> is defined (home tenant for B2B users, or SP tenant).
    /// If set together with <c>KeyVault:DirectoryTenantId</c> and they differ, the call fails fast: Azure RBAC cannot use a foreign-tenant object id; use the guest/SP object id in the resource tenant instead.
    /// </param>
    /// <param name="principalType">
    /// Optional Entra principal kind. When null, ARM infers the type from <paramref name="principalObjectId"/> (supports User, Group, service principal, managed identity).
    /// Use <see cref="RoleManagementPrincipalType.User"/> for a user object id, or <see cref="RoleManagementPrincipalType.ServicePrincipal"/> for SP/MI if inference fails.
    /// </param>
    public async Task<KeyVaultRbacResult> EnsureKeyVaultReaderAsync(
        Guid principalObjectId,
        RoleManagementPrincipalType? principalType,
        Guid? principalHomeTenantId,
        CancellationToken cancellationToken)
    {
        var vaultSub = _configuration["KeyVault:SubscriptionId"];
        var vaultRg = _configuration["KeyVault:ResourceGroupName"];
        var vaultName = _configuration["KeyVault:VaultName"];
        var resourceDirectoryTenantId = _configuration["KeyVault:DirectoryTenantId"];

        if (string.IsNullOrWhiteSpace(vaultSub) || string.IsNullOrWhiteSpace(vaultRg) || string.IsNullOrWhiteSpace(vaultName))
        {
            return KeyVaultRbacResult.Fail(
                "Missing Key Vault target settings. In Azure: add Application settings KeyVault__SubscriptionId, KeyVault__ResourceGroupName, KeyVault__VaultName (double underscore). " +
                "Locally: set the same keys under Values in local.settings.json. Note: local.settings.json is not deployed to Azure.");
        }

        string normalizedSub;
        try
        {
            normalizedSub = Guid.Parse(vaultSub.Trim()).ToString("D");
        }
        catch (FormatException)
        {
            return KeyVaultRbacResult.Fail($"KeyVault:SubscriptionId must be a valid subscription GUID. Value was: {vaultSub}");
        }

        if (principalHomeTenantId.HasValue
            && !string.IsNullOrWhiteSpace(resourceDirectoryTenantId)
            && Guid.TryParse(resourceDirectoryTenantId.Trim(), out var dirTenant)
            && dirTenant != Guid.Empty)
        {
            if (principalHomeTenantId.Value != dirTenant)
            {
                return KeyVaultRbacResult.Fail(
                    "principalHomeTenantId does not match KeyVault:DirectoryTenantId (the Microsoft Entra tenant for this subscription). " +
                    "Azure RBAC only accepts object ids for principals that exist in that tenant. " +
                    "For users from another tenant, invite them as B2B guests to the resource tenant and pass the guest object id from that tenant (not the home-tenant id). " +
                    "For multitenant apps, use the service principal object id in the resource tenant. " +
                    "See https://learn.microsoft.com/azure/role-based-access-control/role-assignments-external-users",
                    400);
            }
        }

        var scopeResourceId =
            $"/subscriptions/{normalizedSub}/resourceGroups/{vaultRg.Trim()}/providers/Microsoft.KeyVault/vaults/{vaultName.Trim()}";

        var credential = CreateCredential();
        var armClient = new ArmClient(credential);

        var scope = ResourceIdentifier.Parse(scopeResourceId);

        var roleDefinitionIdForAssignment = await ResolveKeyVaultReaderRoleDefinitionAsync(armClient, normalizedSub, cancellationToken)
            .ConfigureAwait(false);

        var roleAssignments = armClient.GetRoleAssignments(scope);

        // Stable name so repeated calls are idempotent without calling roleAssignments/read (list).
        var assignmentName = DeterministicRoleAssignmentName(scopeResourceId, principalObjectId, KeyVaultReaderRoleDefinitionId);
        var content = new RoleAssignmentCreateOrUpdateContent(roleDefinitionIdForAssignment, principalObjectId);
        if (principalType.HasValue)
            content.PrincipalType = principalType.Value;

        try
        {
            var op = await roleAssignments.CreateOrUpdateAsync(WaitUntil.Completed, assignmentName, content, cancellationToken);
            var created = op.Value;
            _logger.LogInformation(
                "Ensured Key Vault Reader assignment {Assignment} for principal {PrincipalId} at {Scope}.",
                created.Id.Name,
                principalObjectId,
                scopeResourceId);
            return KeyVaultRbacResult.Created(created.Id.Name ?? assignmentName);
        }
        catch (RequestFailedException ex) when (ex.Status == 409)
        {
            _logger.LogWarning(ex, "Role assignment conflict for principal {PrincipalId} at {Scope}.", principalObjectId, scopeResourceId);
            return KeyVaultRbacResult.AlreadyAssigned(assignmentName);
        }
        catch (RequestFailedException ex) when (ex.Status == 400 && IsPrincipalNotFound(ex))
        {
            return KeyVaultRbacResult.Fail(PrincipalNotFoundHelpMessage, 400);
        }
    }

    private static bool IsPrincipalNotFound(RequestFailedException ex) =>
        string.Equals(ex.ErrorCode, "PrincipalNotFound", StringComparison.OrdinalIgnoreCase)
        || (ex.Message.Contains("does not exist in the directory", StringComparison.OrdinalIgnoreCase));

    private const string PrincipalNotFoundHelpMessage =
        "Principal not found in the subscription's Microsoft Entra tenant. Object ids are tenant-specific. " +
        "If this principal lives in another tenant, invite them as a B2B guest (or create the enterprise app/SP in this tenant) and use the object id from this tenant, " +
        "or set KeyVault:DirectoryTenantId and principalHomeTenantId so mismatches fail fast. " +
        "See https://learn.microsoft.com/azure/role-based-access-control/role-assignments-external-users";

    /// <summary>
    /// Deterministic GUID used as the ARM role assignment resource name (valid GUID string) for idempotent PUTs.
    /// </summary>
    private static string DeterministicRoleAssignmentName(string scopeResourceId, Guid principalId, string roleDefinitionGuid)
    {
        var input = $"{scopeResourceId}|{principalId:N}|{roleDefinitionGuid}";
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(input));
        var bytes = new byte[16];
        Array.Copy(hash, bytes, 16);
        bytes[6] = (byte)((bytes[6] & 0x0F) | 0x40);
        bytes[8] = (byte)((bytes[8] & 0x3F) | 0x80);
        return new Guid(bytes).ToString();
    }

    private TokenCredential CreateCredential()
    {
        var options = new DefaultAzureCredentialOptions();
        var clientId = _configuration["Azure:ManagedIdentityClientId"];
        if (!string.IsNullOrWhiteSpace(clientId))
            options.ManagedIdentityClientId = clientId.Trim();

        return new DefaultAzureCredential(options);
    }

    /// <summary>
    /// Resolves the Key Vault Reader role definition id. GET by well-known id can return 404 in some cases even though
    /// the built-in role exists; we fall back to listing by display name, then to a canonical ARM resource id string.
    /// </summary>
    private async Task<ResourceIdentifier> ResolveKeyVaultReaderRoleDefinitionAsync(
        ArmClient armClient,
        string normalizedSubscriptionId,
        CancellationToken cancellationToken)
    {
        var byIdPath =
            $"/subscriptions/{normalizedSubscriptionId}/providers/Microsoft.Authorization/roleDefinitions/{KeyVaultReaderRoleDefinitionId}";
        var byId = ResourceIdentifier.Parse(byIdPath);

        try
        {
            var roleDef = await armClient.GetAuthorizationRoleDefinitionResource(byId)
                .GetAsync(cancellationToken)
                .ConfigureAwait(false);
            return roleDef.Value.Id;
        }
        catch (RequestFailedException ex) when (ex.Status == 404)
        {
            _logger.LogDebug(ex, "GET role definition by id returned 404; trying list by name.");
        }

        try
        {
            var subscription = armClient.GetSubscriptionResource(SubscriptionResource.CreateResourceIdentifier(normalizedSubscriptionId));
            await foreach (var rd in subscription.GetAuthorizationRoleDefinitions().GetAllAsync(null, cancellationToken).ConfigureAwait(false))
            {
                if (string.Equals(rd.Data.RoleName, "Key Vault Reader", StringComparison.OrdinalIgnoreCase))
                {
                    _logger.LogDebug("Resolved Key Vault Reader by RoleName from subscription list.");
                    return rd.Id;
                }
            }
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Listing role definitions failed; using canonical ARM id for Key Vault Reader.");
        }

        // Canonical id (hyphenated GUID). Role assignment PUT accepts this even when GET by id failed.
        return ResourceIdentifier.Parse(byIdPath);
    }
}

public sealed record KeyVaultRbacResult(bool Success, string Message, string? RoleAssignmentName, bool AlreadyExisted, int? HttpStatusCode = null)
{
    public static KeyVaultRbacResult Created(string assignmentName) =>
        new(true, "Key Vault Reader role assigned.", assignmentName, false, null);

    public static KeyVaultRbacResult AlreadyAssigned(string? assignmentName) =>
        new(true, "Key Vault Reader role was already assigned to this principal.", assignmentName, true, null);

    public static KeyVaultRbacResult Fail(string message, int? httpStatusCode = null) =>
        new(false, message, null, false, httpStatusCode);
}
