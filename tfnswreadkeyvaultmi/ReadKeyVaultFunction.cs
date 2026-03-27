using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Azure.Functions.Worker;
using Microsoft.Extensions.Logging;

namespace TfnswReadKeyVaultMi;

public sealed class ReadKeyVaultFunction
{
    private readonly KeyVaultSecretReader _reader;
    private readonly ILogger<ReadKeyVaultFunction> _logger;

    public ReadKeyVaultFunction(KeyVaultSecretReader reader, ILogger<ReadKeyVaultFunction> logger)
    {
        _reader = reader;
        _logger = logger;
    }

    /// <summary>
    /// Returns the alphabetically first secret name and value from the configured vault (for POC verification).
    /// Secret values are not written to logs. Authenticates via managed identity (or DefaultAzureCredential chain locally).
    /// </summary>
    [Function("ReadKeyVault")]
    public async Task<IActionResult> Run(
        [HttpTrigger(AuthorizationLevel.Function, "get", Route = "ReadKeyVault")] HttpRequest req,
        CancellationToken cancellationToken)
    {
        try
        {
            var result = await _reader.ReadFirstSecretAlphabeticallyAsync(cancellationToken).ConfigureAwait(false);
            if (!result.Success)
            {
                _logger.LogWarning("Read first secret failed: {Error}", result.Error);
                return new ObjectResult(new { error = result.Error }) { StatusCode = StatusCodes.Status500InternalServerError };
            }

            _logger.LogInformation("Read secret {SecretName} (value not logged).", result.SecretName);
            return new OkObjectResult(new
            {
                secretName = result.SecretName,
                secretValue = result.SecretValue
            });
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Unexpected error reading Key Vault.");
            return new ObjectResult(new { error = "Failed to read Key Vault.", detail = ex.Message })
            {
                StatusCode = StatusCodes.Status500InternalServerError
            };
        }
    }
}
