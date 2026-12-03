# Elixir 0.8.0 release readiness

This document records pre-release evidence and deployment checks for
the 0.8.0 implementation in [PR #45](https://github.com/DataDeft/datadeft-auth/pull/45).
It is not a live status page. Check [Hex](https://hex.pm/packages/datadeft_auth)
for published versions. Publication follows the separate
[release process](https://github.com/DataDeft/datadeft-auth/blob/main/docs/releasing.md).

## Verified implementation

- The [contract inventory](../../spec/compatibility/CONTRACTS.md) maps the
  approved workflows to Rust references, Elixir APIs, exact formats and test
  evidence. See [IMPLEMENTATION.md](IMPLEMENTATION.md) for the detailed checklist.
- Storage: cross-language distinct-link account creation converges on one
  identity, and the losing link can be replanned. The mixed suite also covers
  one-winner confirmation, shared session reads/revocation, shared PoW
  budgets and a login racing audited account disable.
- Crypto and services: bidirectional confirm/session/proof cookie exchange,
  HKDF purpose/key-ID binding, active/verify-only keyrings, PoW transcripts
  and v1/v2 proof cookies, framework-neutral login and logout, request locale,
  country policy, and audited administration pass focused and shared tests.
- HTTP: optional Plug parsing, generic refusals, same-origin confirmation and
  logout, cookies and independent PoW admission are implemented. The
  [Bandit Chromium test](../examples/bandit_magic_link/README.md) exercised
  scanner safety, explicit confirmation, replay, logout and PoW exhaustion.
  It used Bandit alone with local demo storage.
- AWS: signed DynamoDB request construction and ordered response decoding were
  exercised against Local through an injected loopback transport. SES v2 and
  Secrets Manager have injected-transport tests, not live acceptance.

## Verified package and CI

[CI run 46695924468](https://github.com/DataDeft/datadeft-auth/actions/runs/46695924468)
passed at `2e8c437`, which includes the merged review stack (#47-#50) and the
AWS transport example:

| Check | Result |
| --- | --- |
| Workspace `verify` job, including the AWS transport example, DynamoDB Local and package/consumer checks | Passed |
| Debian x86-64, Elixir 1.16.3 / OTP 26 | Passed |
| Debian AArch64, Elixir 1.19 / OTP 28 | Passed |
| Alpine x86-64, Elixir 1.19 / OTP 28 | Passed |
| Alpine AArch64, Elixir 1.16.3 / OTP 26 | Passed |

The four jobs run package tests and build a clean Mix release from the exact
Hex archive on unmodified BEAM images with no Rust toolchain. The consumer
does not load Plug or the optional SigV4 dependency. There is **no precompiled
artifact or native source fallback** to release. These results supersede
[run 46225568038](https://github.com/DataDeft/datadeft-auth/actions/runs/46225568038)
at `4c9d5ae`, the commit that removed Rustler.

A separate Debian ARM64/OTP 26 synthetic probe used eight workers on four
schedulers for 32,000 cookie and PoW crypto operations, including rejection
of an invalid tag near the session-cookie limit. Per-operation p99 was below
0.6 ms in that run; this is not end-to-end HTTP or production latency.

## Cross-server browser acceptance

`mise run browser-compatibility-test` exercises both directions in Chromium
behind one origin on DynamoDB Local. It checks scanner safety, confirm replay
refusal, old-key flow and session acceptance during a roll, new active-key
session minting, one shared PoW budget, a PoW challenge minted before the
roll validating on both rotated backends, and rejection of a saved
pre-logout cookie at both backends. CI does not run it. It passed locally on
2026-12-01 (macOS arm64, Docker DynamoDB Local), at `2e8c437` and again with
the PoW rotation check. Rerun this task on the final candidate.

## AWS keep-alive setup

The repository's [AWS transport example](../examples/aws_transports/README.md)
uses app-supervised Finch HTTP/1.1 over the existing signed-client hook.
`mise run aws-transports-verify` is included in workspace `verify` and
checks TLS reuse, hostname verification, and no silent POST replay. The
package's default remains non-pooled OTP HTTPS; the Hex archive must still
build without Finch.

## Deployment validation

These live checks validate a deployment, not registry publication. Local
or synthetic results do not count as live AWS acceptance.

1. **Live AWS sandbox:** follow the [maintainer runbook](../../spec/compatibility/LIVE-AWS.md).
   The opt-in smoke exercises regional HTTPS with temporary credentials,
   DynamoDB, SES and Secrets Manager stages using synthetic data. Confirm
   inbox delivery before recording a successful run.
2. **Finch on ECS:** from a sandbox task matching the intended deployment,
   run the example's `mise run smoke -- finch --preflight --ecs-task-role` and
   then `--live --ecs-task-role` on the exact candidate, so the task role is the
   credential path under test.
   Confirm inbox delivery, not just SES acceptance. Under representative
   concurrency, record handshake/reuse counts, checkout wait, p95/p99 and
   timeouts against the application's latency and error budgets. This does
   not replace the full rotation smoke above. No production data or secrets
   in the evidence.
## Independent security/API review and final validation

Review both implementations and the shared contract, resolve findings,
and rerun the applicable checks at the candidate head. An automated review
of #45 on 2026-12-01 found five issues, fixed in `9685878`; it is input to
this review, not a substitute. The standard release checks and approvals
still apply.

This assessment is not authorization to merge, bump or publish.
