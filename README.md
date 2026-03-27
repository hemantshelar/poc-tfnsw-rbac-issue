# Cross-tenant Key Vault access (Federated Identity Credentials)

This repository documents a proof of concept where **workloads in one Microsoft Entra tenant** obtain access to an **Azure Key Vault in another tenant** using a **multitenant application registration**, **federated identity credentials (FIC)**, and **managed identity (MI)**—not by storing Key Vault client secrets on the workload.

---

## Terminology (confirmed)

| Term | Meaning in this POC |
|------|---------------------|
| **Source tenant** | `d9929b71-34f1-4291-8678-9b34695f9c99` — tenant where **workloads** run (Function App, Automation Account, Logic App, VMs, etc.). |
| **Target tenant** | `d71b85a1-bd52-4608-b997-4a1d5cd16f6a` — tenant where the **Key Vault** lives and where **admin consent** and **Key Vault RBAC** are applied for the enterprise application. |

Other names you may see:

- **“Home tenant”** of the app registration is typically the **source** tenant (where the app is defined).
- **“Resource tenant”** for the vault is the **target** tenant.

Spelling used elsewhere: *source* (not “soruce”), *tenant* (not “teanant”).

---

## High-level picture

```text
  SOURCE TENANT (d9929b71-...)                    TARGET TENANT (d71b85a1-...)
  ┌─────────────────────────────┐               ┌──────────────────────────────────┐
  │ Entra ID                     │               │ Entra ID                          │
  │                              │               │                                   │
  │  User-assigned MI            │               │  Enterprise app (multi-tenant     │
  │  (e.g. mi-int-test)          │               │  app shadow) for client id        │
  │       │                      │               │  ea991637-3132-47d7-968a-...      │
  │       │ ① MI token           │               │       │                           │
  │       ▼  aud=api://          │    ② POST      │       ▼                           │
  │  [IMDS / IDENTITY_*]         │──────────────►│  login.microsoftonline.com/      │
  │                              │  oauth2/v2.0/ │  {target}/oauth2/v2.0/token      │
  │  Multitenant app registration│    token       │  client_assertion = MI JWT       │
  │  ea991637-... + FIC ─────────┼── links MI ───┤  scope = https://vault.azure.net │
  │                              │               │       │                           │
  └──────────────┬───────────────┘               │       │ ③ access_token (vault)     │
                 │                               │       ▼                           │
                 │                               │  Key Vault RBAC allows           │
                 │                               │  service principal (object id     │
                 │                               │  in *this* tenant) on vault      │
                 │                               │       │                           │
                 │                               │       ▼                           │
                 │                               │  ┌─────────────────────────┐   │
                 └──────────────────────────────►│  │ Key Vault               │   │
                    ④ HTTPS data plane            │  │ testkeyvalutrbac        │   │
                       Bearer: vault token        │  │ .vault.azure.net        │   │
                                                 │  └─────────────────────────┘   │
                                                 └──────────────────────────────────┘
```

1. **MI token:** workload asks Azure’s identity endpoint / IMDS for an access token whose audience is **`api://AzureADTokenExchange`** (federated credential audience for Entra workload identity).
2. **Exchange:** workload (or SDK) calls the **target tenant’s** token endpoint with **`grant_type=client_credentials`**, **`client_id`** = multitenant app id, **`client_assertion`** = MI JWT, **`scope=https://vault.azure.net/.default`**. Entra validates FIC and issues a **Key Vault token** whose `tid`/`iss` reflect the **target** tenant.
3. **Authorization:** Key Vault checks **Azure RBAC** in the **vault’s subscription/tenant**. The **enterprise application** in the target tenant (object id for `ea991637-...` in `d71b85a1-...`) must have a role such as **Key Vault Secrets User** / **Key Vault Reader** on the vault.
4. **Data plane:** REST calls to `https://<vault-name>.vault.azure.net/...` with `Authorization: Bearer <vault token>`.

---

## 1) Managed identity in the source tenant (`d9929b71-...`)

**Goal:** give each workload a stable Azure identity **without** placing Key Vault app secrets in code.

**Typical steps:**

1. Create a **user-assigned managed identity** in a subscription linked to the **source** tenant (e.g. `mi-int-test` used by Automation in this POC).
2. **Attach** that identity to the workload (Automation Account, Function App, VM, etc.).
3. At runtime the workload receives tokens via **IMDS** (`169.254.169.254`) or the **managed identity endpoint** (`IDENTITY_ENDPOINT` + `IDENTITY_HEADER` on App Service / Functions / Automation sandbox).

**Important:** the **client id** (application id) of that user-assigned MI is what you bind in the **federated identity credential** on the app registration (see §2).

Reference IDs in repo samples: user-assigned MI client id `02d1026a-3b79-4f77-b5cf-921ca3472a29` (align with your real Entra object).

---

## 2) Multitenant app registration and FIC (`ea991637-3132-47d7-968a-b7108777b50b`)

**Goal:** allow Entra to trust **only** your workload’s MI as a “credential” for this application.

**Typical steps:**

1. In the **source** tenant, open **App registrations** → application **`ea991637-3132-47d7-968a-b7108777b50b`**.
2. Set **Supported account types** to **multitenant** (“Accounts in any organizational directory”) so the same app can be **consented** in the **target** tenant.
3. Under **Certificates & secrets** / **Federated credentials** (workload identity federation), add a **federated identity credential**:
   - **Subject** / binding matches how Azure issues the MI token (e.g. `api://AzureADTokenExchange` audience flow used with managed identities).
   - **Issuer** / **audience** align with Microsoft’s **workload identity federation** model for the MI (`api://AzureADTokenExchange` in this POC’s code and HTTP samples).
4. No Key Vault **client secret** is required on the workload if you only use **client assertion** (MI JWT) to obtain tokens.

The app’s **application (client) id** stays **`ea991637-3132-47d7-968a-b7108777b50b`** in every tenant; **object ids differ per tenant** for the **service principal**.

---

## 3) Target tenant (`d71b85a1-...`): admin consent, enterprise app, Key Vault

**Vault:** `https://testkeyvalutrbac.vault.azure.net/` (tenant `d71b85a1-...`).

**Typical steps:**

1. **Admin consent** (in the **target** tenant): grant the multitenant application the permissions it needs so the **enterprise application** exists in `d71b85a1-...`. In your POC you consented app **`ea991637-3132-47d7-968a-b7108777b50b`** in tenant **`d71b85a1-bd52-4608-b997-4a1d5cd16f6a`**.
2. **Enterprise applications:** note the **object id** of the service principal **in the target tenant** (example from your notes: `cea6e0c1-64b6-46ef-8b35-cf2eaa991092`). Key Vault RBAC uses this **object id** in the **vault’s** directory—not the object id from the source tenant.
3. **Key Vault RBAC:** assign a data-plane role to that **object id** on the vault (or a parent scope), e.g. **Key Vault Secrets User** or **Key Vault Reader**, depending on read vs write.

If the vault token’s `oid` / `appid` show **`ea991637-...`** but RBAC says **Assignment: (not found)** (as in `issue.txt`), the fix is an assignment on the vault for the **enterprise app’s object id in the target tenant**, or waiting for RBAC propagation.

---

## 4) How source-tenant workloads reach the target Key Vault via FIC

**Runtime sequence** (matches `tfnswreadkeyvaultautomationaccountumi/runbook-readkv.ps1` and `ms-http/` samples):

| Step | Action |
|------|--------|
| A | Workload obtains **MI access token** for **`api://AzureADTokenExchange`**. |
| B | SDK or HTTP **POST** `https://login.microsoftonline.com/<target-tenant-id>/oauth2/v2.0/token` with **`client_assertion`** = that JWT, **`client_id`** = `ea991637-...`, **`scope`** = `https://vault.azure.net/.default`. |
| C | Use returned **`access_token`** as **Bearer** on Key Vault REST: list secrets, get secret, etc. |
| D | Token endpoint **must** be the **target** tenant (`d71b85a1-...`) so the issued token is valid for the vault’s tenant and passes RBAC checks. |

**Implementations in this repo:**

| Artifact | Description |
|----------|-------------|
| `tfnswreadkeyvaultautomationaccountumi/runbook-readkv.ps1` | PowerShell: IMDS / identity extension → token exchange → Key Vault REST. |
| `tfnswreadkeyvaultmi/` | .NET: `ManagedIdentityCredential` + `ClientAssertionCredential` → `SecretClient`. |
| `ms-http/mi-exchange-keyvault.http`, `ms-http/request.http` | REST Client: same HTTP flow. |
| `ms-http/curl-fic-keyvault.sh` | Bash + `curl` + `jq` (e.g. Cloud Shell **Bash**). |
| `ms-http/curl-fic-keyvault-pwsh.ps1` | PowerShell `Invoke-RestMethod` (avoid `curl` alias in PowerShell). |

**Note:** Azure **Cloud Shell** often does **not** have your Automation user-assigned MI attached; run IMDS-based steps on the same host type as production (Automation worker, VM with UAMI, etc.) or paste the MI JWT into the “manual assertion” HTTP requests.

---

## Quick ID reference (POC)

| Item | Example value |
|------|----------------|
| Source tenant | `d9929b71-34f1-4291-8678-9b34695f9c99` |
| Target tenant | `d71b85a1-bd52-4608-b997-4a1d5cd16f6a` |
| Multitenant app (client id) | `ea991637-3132-47d7-968a-b7108777b50b` |
| Key Vault URI | `https://testkeyvalutrbac.vault.azure.net/` |
| Federated exchange audience (MI token) | `api://AzureADTokenExchange` |

Adjust IDs to match your Entra and Azure resources if they differ.

---

## Related documents

- `requirements.md` — original RBAC / Function scope (related POC).
- `issue.txt` — sample 403 and notes on consent and enterprise app object id.
- `req-read-keyvault.txt` — hosting and identity notes for the read function.
