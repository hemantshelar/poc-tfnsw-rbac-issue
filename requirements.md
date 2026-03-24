# Requirements: Key Vault RBAC assignment (POC)

## 1. Purpose

Deliver a proof of concept that demonstrates assigning **Azure RBAC** on an **Azure Key Vault** to a principal identified by **Microsoft Entra ID object ID**, and that validates a workable approach for a production issue.

## 2. Scope


| In scope                                                | Out of scope (unless added later)         |
| ------------------------------------------------------- | ----------------------------------------- |
| HTTP-triggered Azure Function that accepts `miObjectId` | Non-HTTP triggers                         |
| Assign built-in **Key Vault Reader** at Key Vault scope | Custom roles, other RBAC roles            |
| Execution via **user-assigned managed identity**        | Interactive user sign-in for the Function |


## 3. Functional requirements

### 3.1 Trigger and API

- **Trigger:** HTTP (method and route to be defined in implementation; e.g. `POST` with JSON body or query string).
- **Input:** Parameter **`miObjectId`** (string, GUID) — **object ID** in Microsoft Entra ID of the assignee (e.g. managed identity or service principal) that should receive access.

### 3.2 Behaviour

1. Validate `miObjectId` is a non-empty GUID.
2. Resolve the **target Key Vault** (subscription, resource group, vault name) per §5.
3. Create an **Azure RBAC role assignment**:
  - **Role:** built-in **Key Vault Reader**.
  - **Scope:** the Key Vault resource (ARM resource ID).
  - **Principal:** Entra object ID = `miObjectId`.
4. Return a clear success or failure response (HTTP status + body with correlation/error detail).

### 3.3 Identity used for Azure operations

- The **Function App** must use a **user-assigned managed identity** for all Azure Resource Manager / RBAC calls.
- **Identity name:** `UMI-TFNSW-POC`
- **Placement:** same subscription and resource group as the Function App (`cffaa289-ca3b-4126-81da-eb8bc9ef39e9` / `rg-tfnsw-poc` per §4).
- The Function App’s code path that assigns roles must run **as this identity** (not the system-assigned identity unless explicitly aligned with this UMI).

## 4. Hosting (Function App and managed identity)


| Property          | Value                                                           |
| ----------------- | --------------------------------------------------------------- |
| Subscription      | `cffaa289-ca3b-4126-81da-eb8bc9ef39e9`                          |
| Resource group    | `rg-tfnsw-poc`                                                  |
| Function App name | `AddKeyValtAccess` *(or align spelling to `AddKeyVaultAccess`)* |
| User-assigned MI  | `UMI-TFNSW-POC` (same subscription and resource group as above) |


**Function name (code):** `AddKeyValtAccess` *(recommend: `AddKeyVaultAccess` for consistency).*

## 5. Target Key Vault


| Property                    | Value                                       |
| --------------------------- | ------------------------------------------- |
| Subscription                | `ff504616-376d-483b-88eb-70d263b11f03`      |
| Resource group              | `rg-keyvaults`                              |
| Vault DNS / URI (reference) | `https://testkeyvalutrbac.vault.azure.net/` |


**Note:** The **ARM resource name** is the vault’s short name (e.g. `testkeyvalutrbac`), not the full `https://...` URL. Requirements and implementation should use the **resource ID**  
`/subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.KeyVault/vaults/{vaultName}`.

**Cross-subscription:** The Function App and `UMI-TFNSW-POC` live in subscription `cffaa289-ca3b-4126-81da-eb8bc9ef39e9` (§4). The Key Vault below is in subscription `ff504616-376d-483b-88eb-70d263b11f03`. Role assignments are created **at the vault’s scope** in the vault’s subscription; `UMI-TFNSW-POC` must be granted permission to assign roles on that scope (e.g. **User Access Administrator** or **Owner** on the vault or a parent scope in the **vault subscription**).

## 6. Non-functional requirements

- **Least privilege:** `UMI-TFNSW-POC` should have only what is needed to create role assignments on the target scope (e.g. **User Access Administrator** or **Owner** on the Key Vault or a containing scope, per org policy).
- **Observability:** Log attempts, success, and structured errors (without logging secrets).
- **Idempotency:** Re-running the same assignment should not fail irrecoverably if the assignment already exists (implementation may use stable role assignment name or catch “already exists”).

## 7. Acceptance criteria

- Calling the HTTP endpoint with a valid `miObjectId` results in that principal having **Key Vault Reader** on the specified vault (verifiable in Azure Portal or via Azure CLI / REST).
- RBAC changes are performed using **`UMI-TFNSW-POC`**, not an interactive user.
- Invalid input returns `4xx` with a clear message; permission or Azure errors return `5xx` or `403`/`404` as appropriate with diagnosable detail.

## 8. Glossary


| Term                 | Meaning                                                                                                                                                                                             |
| -------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Object ID**        | Microsoft Entra ID `id` of a user, group, service principal, or managed identity (used as RBAC `principalId`).                                                                                      |
| **Key Vault Reader** | Built-in role allowing read of Key Vault metadata and secrets/keys/certificates per [Microsoft documentation](https://learn.microsoft.com/azure/role-based-access-control/built-in-roles#security). |
| **UMI**              | User-assigned managed identity.                                                                                                                                                                     |


