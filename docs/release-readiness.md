# Release readiness and residual-risk register

Reviewed locally on December 18, 2026. Local tests, editor diagnostics and a
publish dry-run are integration evidence, not independent security review or
authorization to release. No deployment, commit, push or publication is implied
by this document.

## Decisions and owners

| Item                        | Treatment                                                                                                                                                                   | Owner / closure evidence                                                                                  | Status                                           |
| --------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------- | ------------------------------------------------ |
| Unread-body cancellation    | Accept the remaining cleanup limitation only within a controlled beta. Explicit cancellation, preserved rejection responses and incomplete-upload regressions are in place. | Release maintainer: approve the beta restrictions and expiry below.                                       | Mitigated; named-owner acceptance pending.       |
| Deno editor diagnostics     | Fix, rather than suppress diagnostics or weaken types. Use the official Deno extension and project-scoped enablement.                                                       | Developer: editor diagnostics and native Deno checks agree.                                               | Fixed locally; configuration is described below. |
| Remote CI                   | Do not waive. A green run must cover the exact reviewed commit, not an earlier HEAD or an uncommitted worktree.                                                             | Release maintainer: record commit SHA, successful run URL and coverage artifact.                          | Pending for this uncommitted worktree.           |
| Independent security review | Commission the scoped review below. Do not substitute automated tests or an AI review.                                                                                      | Release maintainer and independent reviewer: record report, reviewed SHA and remediation/retest evidence. | Pending; production-readiness gate.              |

The release maintainer must supply a named owner and explicit approval before
beta use. Proposed acceptance expires on **January 17, 2027**, or earlier if the
scope, runtime, deployment, permissions or security-sensitive code changes. This
is a proposed expiry, not a signed acceptance. Reassess rather than
automatically extending it.

## Controlled-beta restrictions

- Use invited participants and non-critical test data; retain recoverable
  backups. Do not rely on the beta as the sole copy of important information.
- Prefer stdio or loopback HTTP. Do not make the raw Deno HTTP listener publicly
  reachable. Default private-key and plaintext return gates remain disabled.
- Use bytes mode or a narrowly scoped filesystem allowlist, matching Deno
  permissions. No unrestricted agent-hosted filesystem access or `--allow-all`.
- Authenticate recipient fingerprints through an independent trusted channel;
  never replace stable identities without explicit approval.
- Disclose that the product is not independently audited or FIPS validated. Beta
  acceptance does not authorize those claims or a production release.
- Record the owner, approved scope, expiry, issue-reporting channel and rollback
  plan. Stop exposure and notify participants if a security defect is suspected.

## HTTP deployment controls

Cancellation is best-effort: custom stream cancellation may fail, and a handler
cannot safely take a caller-owned reader lock. Do not read a rejected upload to
completion or forcibly release another reader's lock. The normal Deno 2.9.9
request path is tested using raw loopback TCP with incomplete uploads; tests
also cover cancellation failures and unchanged rejection responses.

Any future remote HTTP deployment must have a separately validated TLS ingress
and enforce upload, header, idle, connection and request-rate limits. The
loopback-only [Nginx example](mcp-http-nginx.conf) supplies an initial profile:

| Control                                    | Initial profile                                                                                                           |
| ------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------- |
| Request-body limit                         | 24 MiB at ingress; the application's stricter computed limit still applies. Recalculate when changing the MCP byte limit. |
| Header / body inactivity                   | 10 seconds / 15 seconds.                                                                                                  |
| Idle keepalive / response-write inactivity | 30 seconds each.                                                                                                          |
| Concurrent requests per client IP          | 4; excess requests return 429.                                                                                            |
| Request rate per client IP                 | 5/second, with a burst of 10; excess requests return 429.                                                                 |
| MCP response inactivity                    | 300 seconds; validate SSE/session behavior before changing.                                                               |

These are starting limits, not a validated production capacity plan. Nginx
inactivity timeouts are **not absolute upload deadlines**: a slow trickle may
keep resetting them. Require an absolute upload/header-duration limit at the
chosen ingress, or equivalent tested protection, before remote beta exposure.
Per-IP controls also require review for shared NATs and trusted proxy chains.

The example deliberately binds to loopback and does not install TLS or change
the application's binding, authentication or permissions. Preserve the original
Host, Origin and Authorization headers; never rewrite an untrusted Host into an
allowlisted internal hostname. Configure the application's allowed hosts and
origins explicitly for any externally presented hostname.

Deployment owner verification:

1. Validate the complete Nginx configuration with `nginx -t`; the example is
   intended to be included within the `http` context.
2. Verify TLS, application token/host/origin policy and that the upstream cannot
   be accessed directly from outside the host or private network.
3. Confirm invalid Host, Origin and bearer credentials preserve rejection
   behavior. Do not log tokens, bodies, private keys or decrypted plaintext.
4. Test oversized, incomplete, idle and slow-trickle uploads; verify enforced
   ingress deadlines, bounded connections and prompt application rejection.
5. Test valid MCP initialization and SSE responses through the ingress, then
   document tuned limits, monitoring, rollback and the deployment owner.

Do not mark these deployment checks complete merely because loopback application
tests pass. No ingress configuration has been deployed by this local review.

## Deno editor setup

The official `denoland.vscode-deno` extension supplies the Deno language server.
The repository's [.vscode/settings.json](../.vscode/settings.json) configures
standalone checkouts, including test permissions matching `deno task test`
instead of the extension's `--allow-all` / `--no-check` defaults.

For a parent workspace containing this project and Node/Next.js projects, use
`deno.enablePaths` with only `./aegis-flash`, set `deno.config` to
`./aegis-flash/deno.json`, and select the local Deno executable with `deno.path`
if it is not on the editor's PATH. A nested settings directory is not a
subfolder-settings boundary in a single-root VS Code workspace; the parent
workspace needs this explicit enable-path restriction. Do not disable the
built-in TypeScript service for the whole workspace or change sibling projects.

If activation is stale, use **Deno: Restart Language Server** or reload the
window. Confirm the affected tests have no diagnostics and run
`deno task check`. Native checks remain authoritative; do not add fake Deno
declarations or disable type checking to silence a misconfigured editor.

## Exact-revision CI and release checklist

The [CI workflow](../.github/workflows/ci.yml) validates production pushes and
pull requests, and supports manual dispatch once the workflow is available on
the repository's default branch after an authorized commit/push. It rebuilds
from the existing pinned toolchain, requires generated assets to match the
checked-out revision, runs format/lint/types and clean coverage, validates
packaging with a publish **dry-run**, and uploads coverage evidence. The
workflow itself never publishes.

- [ ] Review all tracked and untracked changes and obtain explicit commit/push
      authorization. Never use blanket staging of keys, plaintext or audit data.
- [ ] Commit the reviewed changes only after authorization; record the SHA.
- [ ] Obtain a successful remote `validate` job for that SHA and retain its run
      URL and application-coverage artifact. Require the status check in branch
      protection, without bypasses for publication.
- [ ] Investigate any pinned-rebuild drift. Do not silently replace reviewed
      artifacts or update provenance hashes merely to make CI green.
- [ ] Obtain the independent review and close/retest required findings for the
      same revision. Re-review later security-sensitive changes.
- [ ] Confirm the deployment restrictions and any signed, unexpired beta
      acceptance. Obtain separate explicit publication authorization.

Remote runs against the current HEAD cannot validate the uncommitted changes in
this worktree. No remote CI run or branch-protection change is asserted here.

## Independent-review request

Provide the reviewer the exact source revision, build/source provenance,
third-party notices, protocol/API documentation, public test fixtures and
coverage reports. Do not provide production keys, tokens or confidential
plaintext. The review request should include:

1. Container header/key derivation, nonce/counter rules, chunk authentication,
   authenticated final marker, truncation/replay/reorder behavior and parser
   bounds; account for streamed plaintext before final completion.
2. Identity canonicalization, ML-DSA binding, malformed-key handling and the
   separation between self-signature verification and fingerprint trust.
3. Key-file permissions, stable identities, atomic outputs, rollback/cleanup,
   filesystem allowlists and path/symlink/race boundaries.
4. MCP schemas, modes, byte/file limits, private-key/plaintext return opt-ins,
   Host/Origin/bearer policy, request cancellation and deployment trust
   boundaries.
5. Pinned ML-KEM/ML-DSA sources and toolchain, reproducible WASM/provenance,
   entropy import, ABI/memory handling and limitations of best-effort erasure.
6. Dependency, package-allowlist and CI integrity; confirm test evidence is not
   misrepresented as algorithm certification or an independent audit.

Required deliverables: a report tied to a commit SHA; scope and exclusions;
severity-ranked findings with reproduction evidence; remediation guidance; and
independent retest/closure of required findings. Production approval requires no
open critical/high findings, and explicit owner decisions for lower-severity
residual risks with scope and expiry. The review does not confer FIPS
validation.

Commissioning and signing the review require a qualified independent reviewer, a
named release owner and an agreed engagement. Those external approvals remain
pending; an automated agent cannot honestly supply them.
