#!/usr/bin/env bash
# curl-fic-keyvault.sh — same HTTP flow as runbook-readkv.ps1 (IMDS → token exchange → Key Vault).
#
# Intended for: Azure Cloud Shell (Bash) or any Linux/macOS host that can reach IMDS *and* has your
# user-assigned MI attached (e.g. Azure VM with that UAMI).
#
# IMPORTANT — Cloud Shell: the session host usually does NOT have your Automation Account UAMI
# (mi-int-test) attached. IMDS may return no token or a different identity for client_id=....
# For the same identity as the runbook, run this on: a VM/App Service/Automation worker that has
# that UAMI, or keep using the runbook and paste the MI access_token into mi-exchange-keyvault.http.
#
# Usage: bash curl-fic-keyvault.sh
# Requires: curl, jq
#
# To run in Azure Portal: open Cloud Shell → choose Bash → upload this file or paste contents.

set -euo pipefail

# ---- same defaults as tfnswreadkeyvaultautomationaccountumi/runbook-readkv.ps1 ----
VAULT_BASE="${VAULT_BASE:-https://testkeyvalutrbac.vault.azure.net}"
TENANT_ID="${TENANT_ID:-d71b85a1-bd52-4608-b997-4a1d5cd16f6a}"
FEDERATED_APP_ID="${FEDERATED_APP_ID:-ea991637-3132-47d7-968a-b7108777b50b}"
MI_CLIENT_ID="${MI_CLIENT_ID:-02d1026a-3b79-4f77-b5cf-921ca3472a29}"
KV_API_VERSION="${KV_API_VERSION:-7.4}"

FED_RESOURCE_ENCODED="$(printf %s 'api://AzureADTokenExchange' | jq -sRr @uri)"
IMDS_URL="http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=${FED_RESOURCE_ENCODED}&client_id=${MI_CLIENT_ID}"

echo "== Step 1: MI token (assertion for api://AzureADTokenExchange) via IMDS =="
ASSERTION_JSON="$(curl -sS -H 'Metadata: true' "$IMDS_URL")"
ASSERTION="$(echo "$ASSERTION_JSON" | jq -r '.access_token // empty')"
if [[ -z "$ASSERTION" || "$ASSERTION" == "null" ]]; then
  echo "Failed to get access_token from IMDS. Response:" >&2
  echo "$ASSERTION_JSON" >&2
  exit 1
fi
echo "Got MI access_token (${#ASSERTION} chars)."

echo
echo "== Step 2: Exchange assertion for Key Vault token =="
TOKEN_URL="https://login.microsoftonline.com/${TENANT_ID}/oauth2/v2.0/token"
KV_TOKEN_JSON="$(curl -sS -X POST "$TOKEN_URL" \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  --data-urlencode "client_id=${FEDERATED_APP_ID}" \
  --data-urlencode 'scope=https://vault.azure.net/.default' \
  --data-urlencode 'grant_type=client_credentials' \
  --data-urlencode 'client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer' \
  --data-urlencode "client_assertion=${ASSERTION}")"

KV_TOKEN="$(echo "$KV_TOKEN_JSON" | jq -r '.access_token // empty')"
if [[ -z "$KV_TOKEN" || "$KV_TOKEN" == "null" ]]; then
  echo "Token exchange failed. Response:" >&2
  echo "$KV_TOKEN_JSON" | jq . >&2 || echo "$KV_TOKEN_JSON" >&2
  exit 1
fi
echo "Got Key Vault access_token (${#KV_TOKEN} chars)."

echo
echo "== Step 3: List secrets (all pages) =="
NEXT="${VAULT_BASE}/secrets?api-version=${KV_API_VERSION}"
ALL_IDS=()
while [[ -n "$NEXT" ]]; do
  PAGE="$(curl -sS -H "Authorization: Bearer ${KV_TOKEN}" "$NEXT")"
  mapfile -t IDS < <(echo "$PAGE" | jq -r '.value[].id // empty')
  ALL_IDS+=("${IDS[@]}")
  NEXT="$(echo "$PAGE" | jq -r '.nextLink // empty')"
done

if [[ ${#ALL_IDS[@]} -eq 0 ]]; then
  echo "No secrets in vault (or list failed)." >&2
  exit 1
fi

# Parse secret name from id (same pattern as runbook regex)
names=()
for id in "${ALL_IDS[@]}"; do
  if [[ "$id" =~ /secrets/([^/?#]+) ]]; then
    names+=("${BASH_REMATCH[1]}")
  fi
done
IFS=$'\n' sorted=($(printf '%s\n' "${names[@]}" | LC_ALL=C sort))
FIRST="${sorted[0]}"
echo "First secret name (ordinal sort, same idea as runbook): ${FIRST}"

echo
echo "== Step 4: Get secret value =="
SECRET_URL="${VAULT_BASE}/secrets/$(printf %s "$FIRST" | jq -sRr @uri)?api-version=${KV_API_VERSION}"
SECRET_JSON="$(curl -sS -H "Authorization: Bearer ${KV_TOKEN}" "$SECRET_URL")"
echo "$SECRET_JSON" | jq .

echo
echo "Done."
