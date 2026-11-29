# datadeft_auth — Elixir 0.8 implementation in progress

Elixir server implementation of datadeft-auth, compatible with Rust 0.7, using a
tiny Rustler crypto NIF over the existing Rust core. This package is incomplete
and is not ready for authentication or production use. The repository version
stays aligned with the 0.7.x maintenance line until the 0.8 release is prepared.

## Usage

See [USAGE.md](USAGE.md) for local installation, working API examples and the
available services and optional Plug helpers. To try browser sign-in and logout,
see the [standalone Bandit example](../examples/bandit_magic_link/README.md).
See [PORT-CUTOVER.md](PORT-CUTOVER.md) if migrating an old Port consumer.
See [RELEASE-READINESS.md](RELEASE-READINESS.md) for CI evidence and release blockers;
a green draft implementation PR is not a ready 0.8.0 release.

## Development

Requires Elixir >= 1.16, OTP >= 26, and the repository's pinned Rust toolchain:

```sh
mise run elixir-verify
```

The framework-neutral request-to-logout flow runs with injected delivery and
storage. DynamoDB Local covers read-only landing, atomic confirmation, live
session checks and revocation, including Rust↔Elixir interoperability on shared
rows. Plug adds scanner-safe login, live session admission and logout.
[Independent PoW helpers](POW-INTEGRATION.md) share proof cookies and budgets
with Rust and use the existing browser client. See [audited administration](ADMIN-PARITY.md)
and [signed AWS integration](AWS-INTEGRATION.md) for adapter setup. Live AWS
acceptance and native artifact distribution remain release gates.

## Tiny native boundary

Three bounded native operations: production Branca encode/decode and BLAKE3.
The wrapper reuses the existing Rust crypto implementations. It contains no
authentication service, infrastructure, solver or custom cipher. Inputs are bounded in Elixir
and Rust, calls run on dirty CPU schedulers, and encoding uses OS entropy.
Decode alone never establishes freshness, purpose or session validity.

Rustler is build-only; no Rustler application process runs. Optional Plug
integration uses Jason to decode bounded JSON bodies. Tests also use Jason and
OTP HTTP against loopback-only DynamoDB Local. Applications can opt into signed
DynamoDB, SES and Secrets Manager requests using the optional SigV4 dependency.

Use `mise run hex-package` to stage a self-contained native source workspace
and build a local Hex archive. `mise run hex-source-smoke` builds and exercises
a clean Mix release from those archive contents. Precompiled artifacts are
still a release gate. NIF load failure fails closed, without an alternate
algorithm or BEAM fallback.
See [the approved native boundary and safety contract](CRYPTO-DEPENDENCIES.md).

Compatibility fixtures live in `spec/compatibility/`; package-local tests also
work without repository fixtures. Repository checks additionally exercise the
official Rust Branca vectors through the NIF. A native fault can crash BEAM;
Rustler is not process isolation, and BEAM secrets cannot promise zeroization.
