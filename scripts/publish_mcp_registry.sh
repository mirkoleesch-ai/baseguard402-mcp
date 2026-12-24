#!/usr/bin/env bash
set -euo pipefail

# Publishes server.json to the Official MCP Registry using either GitHub OIDC (io.github.*)
# or custom-domain Ed25519 HTTP proof (/.well-known/mcp-registry-auth on x402.baseguard402.xyz).
SRV_NAME=$(python3 -c 'import json; print(json.load(open("server.json"))["name"])')
if [[ "$SRV_NAME" == io.github.* ]]; then
  ./mcp-publisher login github-oidc
  ./mcp-publisher publish
elif [[ -n "${MCP_REGISTRY_ED25519_KEY:-}" ]]; then
  CLEAN_KEY="${MCP_REGISTRY_ED25519_KEY//[[:space:]]/}"
  ./mcp-publisher login http --domain=x402.baseguard402.xyz --private-key="$CLEAN_KEY"
  ./mcp-publisher publish
else
  echo "::error::Custom domain namespace ($SRV_NAME): set the MCP_REGISTRY_ED25519_KEY secret to publish via domain Ed25519 proof."
  exit 1
fi
