using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Azure.Functions.Worker;
using Microsoft.Extensions.Logging;

namespace AddKeyVaultAccess;

public sealed class AddKeyVaultAccessFunction
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);

    private readonly KeyVaultRbacService _rbacService;
    private readonly ILogger<AddKeyVaultAccessFunction> _logger;

    public AddKeyVaultAccessFunction(KeyVaultRbacService rbacService, ILogger<AddKeyVaultAccessFunction> logger)
    {
        _rbacService = rbacService;
        _logger = logger;
    }

    /// <summary>
    /// HTTP POST: optional <c>principalType</c>, <c>principalHomeTenantId</c> (see KeyVault:DirectoryTenantId for cross-tenant checks).
    /// </summary>
    [Function("AddKeyVaultAccess")]
    public async Task<IActionResult> Run(
        [HttpTrigger(AuthorizationLevel.Function, "post", Route = "AddKeyVaultAccess")] HttpRequest req,
        CancellationToken cancellationToken)
    {
        string? rawId = req.Query["miObjectId"].FirstOrDefault();
        string? rawPrincipalType = req.Query["principalType"].FirstOrDefault();
        string? rawPrincipalHomeTenantId = req.Query["principalHomeTenantId"].FirstOrDefault();

        if (string.IsNullOrWhiteSpace(rawId) && req.ContentLength > 0 && RequestParsing.IsJsonContentType(req.ContentType))
        {
            using var reader = new StreamReader(req.Body);
            var body = await reader.ReadToEndAsync(cancellationToken);
            if (!string.IsNullOrWhiteSpace(body))
            {
                try
                {
                    var dto = JsonSerializer.Deserialize<AssignAccessRequest>(body, JsonOptions);
                    rawId = dto?.MiObjectId;
                    if (string.IsNullOrWhiteSpace(rawPrincipalType))
                        rawPrincipalType = dto?.PrincipalType;
                    if (string.IsNullOrWhiteSpace(rawPrincipalHomeTenantId))
                        rawPrincipalHomeTenantId = dto?.PrincipalHomeTenantId;
                }
                catch (JsonException ex)
                {
                    _logger.LogWarning(ex, "Invalid JSON body.");
                    return new BadRequestObjectResult(new { error = "Invalid JSON body.", detail = ex.Message });
                }
            }
        }

        if (string.IsNullOrWhiteSpace(rawId))
        {
            return new BadRequestObjectResult(new
            {
                error = "Missing miObjectId. Provide query miObjectId or JSON body { \"miObjectId\": \"<guid>\" }."
            });
        }

        if (!Guid.TryParse(rawId.Trim(), out var principalId) || principalId == Guid.Empty)
        {
            return new BadRequestObjectResult(new { error = "miObjectId must be a non-empty GUID." });
        }

        if (!PrincipalTypeInput.TryParse(rawPrincipalType, out var principalType, out var ptError))
            return new BadRequestObjectResult(new { error = ptError });

        Guid? principalHomeTenantId = null;
        if (!string.IsNullOrWhiteSpace(rawPrincipalHomeTenantId))
        {
            if (!Guid.TryParse(rawPrincipalHomeTenantId.Trim(), out var ht) || ht == Guid.Empty)
            {
                return new BadRequestObjectResult(new { error = "principalHomeTenantId must be a non-empty GUID when provided." });
            }
            principalHomeTenantId = ht;
        }

        try
        {
            var result = await _rbacService.EnsureKeyVaultReaderAsync(principalId, principalType, principalHomeTenantId, cancellationToken);
            if (!result.Success)
            {
                var status = result.HttpStatusCode ?? StatusCodes.Status500InternalServerError;
                return new ObjectResult(new { error = result.Message }) { StatusCode = status };
            }

            return new OkObjectResult(new
            {
                message = result.Message,
                roleAssignmentName = result.RoleAssignmentName,
                alreadyExisted = result.AlreadyExisted,
                miObjectId = principalId
            });
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to assign Key Vault Reader for principal {PrincipalId}.", principalId);
            return new ObjectResult(new { error = "Failed to assign role.", detail = ex.Message })
            {
                StatusCode = StatusCodes.Status500InternalServerError
            };
        }
    }
}

internal sealed class AssignAccessRequest
{
    public string? MiObjectId { get; set; }

    /// <summary>User | Group | ServicePrincipal | ManagedIdentity — omit to let Azure infer from object id.</summary>
    public string? PrincipalType { get; set; }

    /// <summary>Tenant id where <see cref="MiObjectId"/> is defined; used with KeyVault:DirectoryTenantId to fail fast on cross-tenant object ids.</summary>
    public string? PrincipalHomeTenantId { get; set; }
}

internal static class RequestParsing
{
    public static bool IsJsonContentType(string? contentType) =>
        !string.IsNullOrEmpty(contentType)
        && contentType.Contains("application/json", StringComparison.OrdinalIgnoreCase);
}
