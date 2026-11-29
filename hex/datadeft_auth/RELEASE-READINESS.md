# Elixir 0.8.0 release readiness

**Decision: not release-ready. Do not publish or mark the implementation PR ready
for release yet.** This is a feature-completeness decision, not a CI failure.

## PR and version status

- [PR #45](https://github.com/DataDeft/datadeft-auth/pull/45) is the **draft
  implementation PR** for the entire 0.8 scope, not a generated release PR.
- It includes foundation commits through `211b3e3`, originally pushed to `main`.
  The owner approved moving all 0.8 work into #45 before resetting `main` to the
  pre-0.8 baseline (`ad09ae8`) plus the unrelated URL security fix (`e4ce914`).
  `feat/elixir-0.8` now carries that work rebased onto the 0.7.1 baseline.
- [#44](https://github.com/DataDeft/datadeft-auth/pull/44) merged the 0.7.1
  baseline to main. The owner chose not to publish 0.7.1 to registries; 0.8.0
  is the next intended registry release. Preview package metadata follows
  main's 0.7.1 version until the final release process prepares the bump.
- No 0.8.0 package has been published. The Elixir package has no project-owned
  NIF; there is no precompiled artifact release to coordinate. Prepare the
  0.8.0 release PR only after implementation acceptance.

## Verification evidence

GitHub CI run [46017758099](https://github.com/DataDeft/datadeft-auth/actions/runs/46017758099)
passed for #45 at commit `4dea18f`:

| Check | Result |
| --- | --- |
| Workspace `verify` job, including its configured DynamoDB/release-smoke/package steps | Passed |
| Debian, x86-64, Elixir 1.16.3 / OTP 26 | Passed |
| Debian, AArch64, Elixir 1.19 / OTP 28 | Passed |
| Alpine, x86-64, Elixir 1.19 / OTP 28 | Passed |
| Alpine, AArch64, Elixir 1.16.3 / OTP 26 | Passed |

These historical matrix checks built the former NIF from source. They do not
prove the current compiler-free package, browser login flows or production
readiness. The current matrix uses unmodified BEAM images, checks that Rust
and Cargo are absent, and builds and runs the exact Hex archive in a clean
consumer with no optional dependencies. The Debian Elixir 1.16.3/OTP 26 and
Alpine Elixir 1.19/OTP 28 gates passed locally on ARM64 after removing the NIF.
A separate Debian OTP 26 synthetic load probe
used eight workers on four schedulers for 32,000 cookie and PoW crypto
operations, including rejection of an invalid tag near the session-cookie
limit. Per-operation p99 was below 0.6 ms in that run; these are crypto
measurements, not end-to-end HTTP or production latency.

At `726a145`, [run 46097066607](https://github.com/DataDeft/datadeft-auth/actions/runs/46097066607)
passed all four source-build platform jobs. Local `mise run verify`,
`mise run dynamodb-local-test` and `mise run dynamodb-compatibility-test` passed
for the service changes. The combined DynamoDB suite includes Elixir request
through logout with one concurrent confirmation winner and Rust↔Elixir live
session reads and revocation.

The [Bandit example](../examples/bandit_magic_link/README.md) also passed a
real Chromium smoke for scanner opens, cross-origin form rejection, explicit
confirmation, replay rejection, and logout. The PoW increment exercises the real shared
browser client, including exhausting a proof and solving again. This demo
still uses isolated local storage and delivery, not production AWS.

The documented email/Branca examples were executed successfully. The foundation
also has exact Rust vectors, crypto tamper/canonicality tests, atomic transaction
and mixed-language DynamoDB contention tests. See [USAGE.md](USAGE.md) for what
can actually be used now, and [IMPLEMENTATION.md](IMPLEMENTATION.md) for details.

## Release blockers

| Area | Still required |
| --- | --- |
| Cookie/crypto parity | Confirm/session interop, rotating keyrings, PoW challenge/transcript parity, and bidirectional v1/v2 proof-cookie exchange pass; these low-level checks do not establish admission |
| Authentication services | Request/locale, scanner-safe landing/confirmation, session validation/refresh/revoke, country policy, and independent proof admission are implemented. The mixed DynamoDB gate checks that both languages spend one budget and a reissued proof cannot reset it. |
| Repository/admin behavior | Audited administration, re-enable fencing and revocation after partial failure pass DynamoDB Local checks. Rust and Elixir share one account across distinct-link contention; a racing login cannot leave a usable session after disable. |
| Production AWS | Signed DynamoDB requests pass the shared local suite; SES and Secrets Manager pass injected-transport checks. Live AWS acceptance is still required. |
| HTTP/application delivery | Plug magic-link/session and independent PoW helpers are implemented. Bandit uses the shared browser client. A browser run spanning both Rust and Elixir servers still remains. |
| Hex distribution | The package no longer ships native artifacts. The supported BEAM/Linux matrix must verify the exact archive in a clean consumer without Rust, Plug or SigV4. |
| Acceptance/release | Independent security/API review, full final verification, supported artifact matrix, version/release metadata and release notes |

## Ready means

1. Complete the approved scope and acceptance checklist, or obtain explicit
   owner approval for a reduced release scope. Do not equate a green primitive
   slice with a functionally complete authentication library.
2. Prove Rust/Elixir wire and shared-storage interoperability for the completed
   workflows, including failure, replay, expiry, rotation and race behavior.
3. Exercise a real consuming Plug/Bandit app and clean native distribution paths.
4. Complete independent security/API review and all final release gates.
5. Only then mark #45 ready for review/merge and prepare the 0.8.0 release via the
   repository's release process. Publication is a separate explicit action.

This document is a status assessment, not approval to merge, bump or publish.
