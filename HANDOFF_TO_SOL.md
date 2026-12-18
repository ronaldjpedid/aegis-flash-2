# Handoff to Sol — AEGIS Flash finishing touches

## Assignment

Sol: take the current local AEGIS Flash 2.0.0 worktree to a clean, reviewable release candidate. Keep changes conservative, preserve the current cryptographic ABI and pinned sources unless a concrete defect requires changing them, and report any blocker rather than implying the project has been independently audited. Do not commit, push, or publish without explicit authorization.

## Current state

- Starting point before the finishing-pass commit: branch `production`, HEAD `583f83c` (`docs: record WASM provenance lead`). At that point the worktree contained local changes and the remediation had not been committed or pushed.
- Product target: Deno-only runtime, ML-KEM-1024 + ML-DSA-44, versioned authenticated file container, CLI, library, and optional MCP server.
- Replacement WASM is built from `pq-code-package/mlkem-native` v2.1.0 (`4d69d6b0358e678e3a694ea1bb8404a41770f68e`) and `pq-code-package/mldsa-native` v2.1.0 (`c9999d77599a9f0f0281ad745ad59a83f177b22c`) using Emscripten 3.1.74.
- Current artifact SHA-256: `1eea52aca1d02378c315a058f66fb4963694c226878206eb20cb6cf9f9d3b98d`.
- Runtime archive-member inventory, source/artifact provenance, and the complete published license-file list are recorded in [wasm/gen/build-provenance.json](wasm/gen/build-provenance.json). The notice files are packaged beside the WASM artifact.
- The Deno format check, lint, type check, all 17 tests, whitespace check, and `deno publish --dry-run --allow-dirty` passed after the final ABI and license changes. The upstream ML-KEM-1024 and ML-DSA-44 KAT checks also passed earlier in this work.
- GitHub Actions has not been run remotely for these changes. No real publish has occurred. Independent cryptographic/security review remains outstanding.

## Finishing tasks

1. **Correct the integration skill.** Audit [the active AEGIS Flash skill](.github/skills/use-aegis-flash/SKILL.md) and its references. It currently describes the old PQClean WASM, obsolete CLI entry points and commands, unsupported parallel-job/agent-pool features, a file-signing CLI, and guaranteed WASM key erasure. Align all guidance with the actual current CLI in [src/cli.ts](src/cli.ts), public API, and security limitations in [README.md](README.md). Remove unsupported claims rather than translating them into new promises. This skill tree was already untracked before this remediation; the user has authorized including the corrected skill files in this finishing-pass commit.
2. **Do a focused release-doc/package review.** Confirm the README, contribution guide, third-party notices, Deno publish include list, wrapper, and provenance all describe the same supported features and license inventory. Recheck that the new Emscripten, musl, compiler-rt, dlmalloc, ML-KEM, and ML-DSA notices remain included in the publish dry-run. Avoid broad refactors.
3. **Revalidate after any edits.** Run the WASM build using Emscripten 3.1.74, then the Deno format check, lint, type check, full test suite, and publish dry-run. Confirm the artifact hash and runtime import/export assertions match the generated provenance. If source pins, compiler flags, entropy handling, or ABI change, repeat the relevant upstream KAT checks and explain why the change was needed.
4. **Review the worktree intentionally.** Do not use blanket staging. Existing untracked material includes the skill tree, an audit log, and test documentation; preserve it unless the user specifically asks to include it. Check the exact diff and `git diff --check`.
5. **Report the release gate accurately.** A passing local suite is integration evidence, not independent cryptographic review, FIPS/NIST validation, or certification. Remote CI and external security review are still outstanding. Stop before commit, push, or publication unless the user explicitly authorizes those actions.

## Key implementation references

- Build recipe and linked-runtime guard: [wasm/build.sh](wasm/build.sh)
- Build/provenance and license scope: [wasm/BUILDING.md](wasm/BUILDING.md) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)
- WASM ABI/runtime wrapper: [src/vendor/pqclean/wasm/index.ts](src/vendor/pqclean/wasm/index.ts)
- ABI, source-pin, license-file, and artifact-hash tests: [tests/wasm.test.ts](tests/wasm.test.ts)
- CI workflow: [.github/workflows/ci.yml](.github/workflows/ci.yml)

## Existing local changes

The remediation modifies the CI workflow, README, contribution guide, third-party notices, Deno publish configuration, wrapper, and algorithm manifest; removes the old untraceable WASM binary; and adds the replacement binary, build recipe, C shim, build guide, provenance, runtime notices, and WASM tests. Preserve unrelated work and do not infer that the current dirty worktree is ready to publish solely because local checks passed.

## Finishing-pass results — December 18, 2026

- Corrected the integration skill and all three references against the current
	CLI and public API. Removed obsolete commands, modules, install scripts,
	sidecars, file-signing examples, agent-pool promises, and guaranteed-erasure
	claims. The former parallel-jobs reference now explains supported sequential
	key generation and the absence of a built-in scheduler; its filename is
	retained for existing links.
- Fixed README permission examples: key generation needs read/write access to
	its key directory, and encryption needs read/write access to its output
	directory. Identity verification needs no write permission. Documented
	directory preparation and noninteractive permission failure with
	`--no-prompt`.
- Clarified the compiled runtime scope in the notices and added the full local
	release-validation checklist and outstanding gates to the release docs.
- Validated the skill's local links/frontmatter and all six code snippets
	(Deno type checks; Node.js/shell syntax checks, with sample paths and
	fingerprint placeholders resolved for validation). All four README CLI
	examples passed with their exact scoped permissions and `--no-prompt` in
	disposable directories. Sequential generation of three identities passed.
- Rebuilt using Deno 2.9.9 and Emscripten 3.1.74. The 61,063-byte artifact's
- Rebuilt using Deno 2.9.9 and Emscripten 3.1.74. The 61,063-byte artifact's
	SHA-256 remains
	`1eea52aca1d02378c315a058f66fb4963694c226878206eb20cb6cf9f9d3b98d`.
	Generated provenance retains its original hash. The build normalizes only
	trailing whitespace in copied upstream notices. Source pins, compiler flags,
	entropy handling, and cryptographic ABI were not changed in this finishing
	pass, so upstream KAT checks were not repeated; their earlier passing result
	remains the handoff evidence above.
- Deno format check, lint, type check, all 17 tests (including runtime ABI and
	provenance assertions), publish dry-run, and `git diff --check` passed.
	The dry-run includes the WASM, algorithm manifest, provenance, and all six
	ML-KEM, ML-DSA, Emscripten, musl, compiler-rt, and dlmalloc license files.
- Before the requested commit, the worktree was intentionally dirty and unstaged. The corrected skill tree and this handoff were untracked and excluded from the publish dry-run; they are included in this authorized commit. The audit log and test documentation remain excluded, and unrelated material is preserved.

**Release gate:** Local integration/package validation is complete, not an
independent cryptographic audit or FIPS/NIST validation/certification. Remote
GitHub Actions and external security review remain outstanding. The commit is
authorized, but no push or real publication is authorized by this handoff.
