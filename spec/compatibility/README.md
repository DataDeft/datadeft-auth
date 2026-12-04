# Rust / Elixir compatibility contract

Reference: the Rust 0.7 contract, including the approved logout correction in
PR #45. See the [workflow, wire and storage inventory](CONTRACTS.md). All
fixture inputs are synthetic public material, never production data.

Run `mise run compatibility-test` from the repository root. It requires Rust and
Elixir to exercise both reference implementations. The Hex package itself
builds and runs with OTP and BEAM dependencies only.

## Vectors

UTF-8 TSV with a comment header, one case per line. Binary and string inputs use
lowercase hexadecimal so whitespace and NUL cannot be lost in parsing.

- `vectors/storage_hmac.tsv`: 32-byte synthetic key, prefix, UTF-8 input,
  expected prefixed HMAC. Pins the AWS storage domain and exact framing.
- `vectors/email.tsv`: UTF-8 input, normalized UTF-8 output (or `-` for
  rejection), and whether the original input is valid as already-normalized
  storage data. Includes Rust's Unicode White_Space trim set and length edges.

Both implementations must assert these outputs, not just load the fixtures.
The first storage cases reproduce the existing Rust pins. Additional cases are
independently computed fixtures verified against the existing Rust implementation.
The old-style session-id string in one pin tests HMAC framing only; it is not an
accepted current session identifier.

## Parity checklist

- [x] [Public workflows, wire formats and storage shapes in the approved 0.8 scope](CONTRACTS.md).
- [x] Storage HMAC and lifetime-counter keys.
- [x] Email normalization.
- [x] Elixir resolves the same account/profile created by Rust.
- [x] Rust reads Elixir-created accounts and sessions.
- [x] Exact challenge/profile attributes and strict decoding.
- [x] Mixed-language atomic consume/create race on one challenge.
- [x] Distinct-challenge account creation race in Elixir.
- [x] Distinct-challenge cross-language identity contention and shared session ownership.
- [x] Shared session lookup and revocation, with Rust reading Elixir disable/revocation audit events.
- [x] Shared fixed-window limits and lifetime counters, including a cross-language race.
- [x] PoW proof/admission policy over the shared lifetime counter, including reissue without replenishment.
- [x] Previous-key account lookup, conditional migration and paginated email rekeying.
- [x] Keyring rotation, verify-only slots, and previous PoW secret in focused tests.
- [x] Mixed-runtime rolling-key workflow over HTTP: old flow/session/proof still verify; confirmation mints with the active key.
- [x] Magic-link grammar and lookup HMACs.
- [x] Branca/Base62, cookie framing, purpose/key-ID derivation and bidirectional cookie exchange.
- [x] Bidirectional PoW challenge and v1/v2 proof-cookie exchange.
- [x] Shared browser client and PoW admission in the Bandit Chromium smoke.
- [x] Chromium landing on Axum, explicit confirmation on Bandit, shared session and replay refusal (`mise run browser-compatibility-test`).
- [x] Reverse browser handoff, mixed-server PoW challenge/validation and one shared budget, and rejection of the saved pre-logout cookie on both servers.
- [x] Locale and country policy in service tests.
- [x] HTTP parsing, cookie policy, CSRF and refusal behavior in adapter tests and the Bandit smoke.
- [ ] Maintainer-run [live AWS acceptance](LIVE-AWS.md), including SES inbox receipt.
- [ ] Independent security/API review and final candidate validation.

## Browser acceptance

Run `mise run browser-compatibility-test` from the repo root. The task uses
Playwright Chromium, loopback fixtures, and one disposable DynamoDB Local
container (Docker required); neither standalone demo's defaults are used.
It verifies both login handoffs, rotation, replay, the shared PoW budget,
and server-side logout using synthetic data. For each backend it also drops
successful DynamoDB commit replies, checks that all three attempts use the
same transaction and request token, and verifies one stored session and a
no-store `503` that keeps the flow cookie without issuing a session cookie.
Install Playwright's Chromium system dependencies on Linux if the browser
cannot launch.

## Authenticated-request performance baseline

Run this optional comparison on loopback with the same disposable fixture:

```sh
DD_AUTH_SESSION_BASELINE=1 mise run browser-compatibility-test
```

The harness uses one newly minted, active-key session to measure Axum's
`/dev/me` and Bandit's `/me` in turn. It warms each case, then sends 128 GETs
each at concurrency 1 and 8. It reports successful-response latency
(p50/p95/p99), response status counts (including transport errors), and the
observed DynamoDB operation count per request. It never prints cookies, request
bodies or item keys. There is no timing threshold.

One local run on arm64 macOS (debug Rust fixture, Elixir 1.19.5 / OTP 28,
Node 24, DynamoDB Local 3.3.1):

| Fixture | Concurrency | p50 / p95 / p99 (ms) | HTTP 200 / 503 | DynamoDB calls per request |
| --- | ---: | --- | --- | --- |
| Axum | 1 | 8.43 / 10.43 / 12.02 | 128 / 0 | 2 × `GetItem` |
| Axum | 8 | 9.84 / 14.49 / 15.20 | 128 / 0 | 2 × `GetItem` |
| Bandit | 1 | 6.99 / 8.76 / 10.39 | 128 / 0 | 2 × `GetItem` |
| Bandit | 8 | 10.70 / 15.24 / 15.72 | 128 / 0 | 2 × `GetItem` |

These timings include the local proxies. They are not evidence of which
runtime is faster in production: the fixture has no AWS network or TLS
path, representative load, or deployment tuning. The two reads are the
session record and the owner profile; a session stored under a previous key
can also require a current-key miss. Keep the profile read so disable takes
effect across nodes immediately.

For an application dev baseline, use an approved isolated deployment and
synthetic accounts. Record the exact build, selected AWS identity, region,
transport, and steady-state and rotation traffic separately. Use the same
read-only endpoint, session age, workload, concurrency and warm-up for each
run; record p50/p95/p99, request status counts and DynamoDB operations per
request. If the Elixir deployment uses the library AWS client, compare the
supported fresh-connection transport with app-owned Finch while keeping
verified TLS, response caps and the no-replay rule. Record login and logout
separately from steady-state session reads. Do not use local timings as a
release or deployment gate.

## Storage key distinctions

Do not confuse the authoritative `USERID#<user id> / PROFILE` with the email
lookup `USER#emh_<digest> / PROFILE` or the audit index
`USER#<user id> / SESSION#<created timestamp>#sih_<digest>`. Session records live
at `SESSION#sih_<digest> / SESSION`. Session/profile/index rows have no cleanup
TTL. Challenge rows use `ML#mlh_<digest> / CHALLENGE`, contain keyed verifier
material only and retain the Rust expiry-plus-cleanup-grace TTL.

The mixed test calls existing Rust repository/service APIs; it does not carry a
parallel Rust implementation. A shared start barrier races transaction admission
and lifetime counters. Distinct links contend on one account identity and the
losing link can be replanned and consumed under that same identity. Rust also
races login against Elixir disable and reads the resulting audit and session
state.

Unit/vector checks do not establish shared-table transaction correctness. Do not
mark storage interoperability complete until DynamoDB Local race tests pass.
