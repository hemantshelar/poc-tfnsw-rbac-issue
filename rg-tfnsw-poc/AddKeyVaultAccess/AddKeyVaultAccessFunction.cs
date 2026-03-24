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
    /// HTTP POST with JSON body <c>{"miObjectId":"&lt;guid&gt;","principalType":"User"}</c> (principalType optional) or query <c>?miObjectId=&lt;guid&gt;&amp;principalType=User</c>.
    /// </summary>
    [Function("AddKeyVaultAccess")]
    public async Task<IActionResult> Run(
        [HttpTrigger(AuthorizationLevel.Function, "post", Route = "AddKeyVaultAccess")] HttpRequest req,
        CancellationToken cancellationToken)
    {
        string? rawId = req.Query["miObjectId"].FirstOrDefault();
        string? rawPrincipalType = req.Query["principalType"].FirstOrDefault();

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

        try
        {
            var result = await _rbacService.EnsureKeyVaultReaderAsync(principalId, principalType, cancellationToken);
            if (!result.Success)
            {
                return new ObjectResult(new { error = result.Message }) { StatusCode = StatusCodes.Status500InternalServerError };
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
}

internal static class RequestParsing
{
    public static bool IsJsonContentType(string? contentType) =>
        !string.IsNullOrEmpty(contentType)
        && contentType.Contains("application/json", StringComparison.OrdinalIgnoreCase);
}
