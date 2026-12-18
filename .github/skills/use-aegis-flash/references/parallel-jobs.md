# Supported Key Generation and Batch Limits

AEGIS Flash 2.x does not provide `parallel-jobs`, `parallel-flash-keys`, an
agent registry, or an agent-pool API. This reference replaces the obsolete
parallel-job guidance; its filename is retained so existing skill links resolve.
Do not promise concurrency, worker counts, performance, or license tiers.

## Generate Multiple Paired Identities

Run from the checkout with Deno 2.x:

```sh
deno run --allow-read=wasm/gen,./keys --allow-write=./keys src/cli.ts flash-keys \
  --output ./keys --count 3
```

`--count` accepts integers from 1 to 100 and defaults to 1. Generation is
sequential, not parallel. For count 1, files go directly into the chosen output
directory. For count greater than 1, they go into `identity-1`, `identity-2`,
and so on beneath it. Each identity has:

- `identity.public.json` — self-signed paired public bundle and fingerprint.
- `identity.kem.private` — raw ML-KEM-1024 private key.
- `identity.sign.private` — raw ML-DSA-44 private key.

Existing key files are never overwritten. A failure during a multi-identity
batch may leave earlier completed identities; the batch is not one transaction.
Review what succeeded before retrying, and use a fresh destination if needed.

## Application-Owned Automation

For other workflows, call the documented CLI or Deno public API and handle
each operation's result in the calling application. Any scheduler or
concurrency policy belongs to that application, not AEGIS Flash. Prefer a
simple sequential workflow unless the caller has separately designed and
tested isolation, limits, and failure handling.

Give every output a distinct path. Keep permissions narrow, authenticate
recipient fingerprints independently, and never put private keys in job JSON,
agent prompts, or logs. JavaScript/WASM key erasure remains best-effort.
