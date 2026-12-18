# AEGIS Flash Agent Guide

Use this guide when operating AEGIS Flash through its CLI or MCP server. See
[README.md](README.md) for complete CLI commands, permissions, and configuration.

## Getting started

- The MCP server uses stdio. Configure the host to run `deno` with arguments
  `task mcp:stdio` and the repository root as its working directory. It starts
  in `bytes` mode; MCP tools are `aegis_flash_generate_identity`,
  `aegis_flash_verify_identity`, `aegis_flash_encrypt`, and
  `aegis_flash_decrypt`.
- For CLI workflows, follow the narrowly scoped `deno run` examples in the
  README. Do not use `--allow-all`.
- Confirm the input, recipient, and output paths with the user. Do not overwrite
  an existing output or pass `--force` without explicit approval.

## Identity and key safety

- Generate an identity only during explicit setup or when the user asks. Keep
  it stable: silently replacing keys can make previously encrypted files
  undecryptable.
- The public identity bundle may be shared. Keep both private-key files private;
  never paste, log, commit, or return private-key bytes to an agent or MCP host.
- Verify a recipient's public bundle against a fingerprint obtained through an
  independent trusted channel. A valid self-signature alone does not establish
  who owns the identity. Use `aegis_flash_verify_identity` before encryption;
  if verification fails, stop. Never invent or assume a trusted fingerprint.
- Decryption produces plaintext. Write it only to the user-approved destination;
  do not include plaintext in responses, logs, or tool context unless the user
  explicitly requests that handling.

## MCP security

- The default `bytes` mode has a 16 MiB limit. Byte-mode content passes through
  the MCP client/agent context; use it for sensitive data only when the user has
  approved that exposure. Plaintext return and private-key return are disabled
  by default; keep them disabled.
- For filesystem workflows, prefer `allowlist` mode with only the required
  working directory. Configure `AEGIS_MCP_FILESYSTEM_MODE=allowlist` and
  `AEGIS_MCP_ALLOWED_DIRS` together with matching narrow Deno read/write
  permissions. The MCP path allowlist does not replace Deno's OS permissions.
- Do not use `unrestricted` filesystem mode, enable private-key return, or grant
  `--allow-all` to an agent-hosted server.

## Cryptographic scope

- ML-KEM-1024 and ML-DSA-44 are the post-quantum public-key algorithms.
  AES-256-GCM and HKDF-SHA-256 are conventional symmetric/hash primitives. See
  the [post-quantum scope](README.md#post-quantum-scope) for limitations.
- AEGIS Flash does not provide a file-signing command. ML-DSA binds the public
  keys in an identity bundle; it does not sign user files.
- Do not describe the product as independently audited, FIPS 140 validated, or
  guaranteed quantum-proof.