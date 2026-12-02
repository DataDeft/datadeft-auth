# Elixir 0.8 plan

Status: owner-approved, including byte-for-byte Rust parity and minimal
additional Rust code. The native package replaces the former Port binding,
which 0.8 removes.

## Goal

A simple, functionally complete Elixir implementation with the same layering and
byte-for-byte compatibility as Rust 0.7.0. Rust and Elixir must work together in
one system: cookies, magic links, PoW challenges/proofs, keys and DynamoDB records
must be interchangeable. Preserve security behavior, not just successful flows.
No new token formats, storage shapes or compatibility fallbacks.

## Feature justification

1. Problem: Elixir applications need authentication without a subprocess or Rust
   compiler on production hosts, while sharing a system with Rust applications.
2. Existing solution: Rust libraries and the former Elixir Port binding implement
   the workflows and formats; existing tests provide reference behavior.
3. Gap: the binding requires Rust and a transport process. A new incompatible
   format would prevent the required mixed-language deployment.
4. Smallest solution: one Elixir package mirroring the existing layers and exact
   formats, with shared compatibility vectors. Keeping the Port or a NIF would
   retain build and distribution requirements the BEAM providers avoid.
5. Cost: maintaining two security implementations, exact crypto/framing parity,
   AWS dependencies and mixed-language integration tests. No format migration or
   speculative performance work.
6. Proof: fixed-input byte comparisons, bidirectional verification, shared-table
   race tests, browser interoperability and a clean Hex consumer without Rust.

## Decisions

- Rust 0.7.0 is the frozen reference; review any reference change explicitly.
  Additional Rust is limited to compatibility-test glue over the existing
  libraries: no second Rust service, Port, NIF or general bridge layer.
- Crypto: OTP `:crypto` where compatible, OTP-backed JOSE for the Branca AEAD
  and pure-Elixir BLAKE3 (`b3`), with no alternate provider or data format. The
  former crypto-only Rustler bridge was removed after a compiler-free parity and
  performance probe. A native extension or algorithm change needs a separate
  decision. See
  [`CRYPTO-DEPENDENCIES.md`](../hex/datadeft_auth/CRYPTO-DEPENDENCIES.md).
- Do not claim deterministic secret zeroization on BEAM.
- Production storage is AWS only: the same DynamoDB table as Rust, SES delivery
  and Secrets Manager keys. No Postgres/Ecto backend or storage-callback API.
- AWS credentials come only from an SSO profile or the instance role, resolved
  by the library (owner decision 2026-12-01; see
  [`AWS-CREDENTIALS.md`](../hex/datadeft_auth/AWS-CREDENTIALS.md)).
- Deployment targets: Linux glibc (Debian) and musl (Alpine) on x86-64 and
  ARM64, tested natively in CI. No 32-bit x86 or Windows; macOS is for
  development only.
- Runtime baseline: Elixir >= 1.16 and OTP >= 26.
- Hex: public `datadeft_auth` under the personal Hex account `l1x`; no paid
  organization.

## Repository layout

- `crates/`: Rust libraries.
- `hex/datadeft_auth/`: the one publishable Elixir package (`lib/`, `test/`,
  `mix.exs`, `mix.lock`, package-local tasks).
- `hex/examples/`: independent Mix consumers (`bandit_magic_link`,
  `aws_transports`).
- `packages/dd-protect-client/`: one browser client shared by both servers.
- `examples/axum-magic-link/`: the Rust reference example.
- `spec/compatibility/`: language-neutral contract and shared synthetic vectors.
- Root configuration, `.github/`, `scripts/` and `docs/`: repository
  orchestration and cross-language documentation. Elixir code stays in `hex/`;
  root tasks may invoke it. No root Mix umbrella.

`hex/datadeft_auth/lib/datadeft_auth/` mirrors the Rust layers: `token/`,
`magic_link/core/`, `magic_link/service/`, `magic_link/plug/`, `pow/core/`,
`pow/plug/` and `aws/`. Core functions receive time, entropy and loaded keys.
Services use behaviours; adapters own IO. Plug supplies HTTP integration;
Bandit runs the example only. No Phoenix or worker-pool framework.

## Done means

- With identical explicit inputs, deterministic encodings and cryptographic
  outputs match Rust byte for byte; production entropy remains fresh CSPRNG data.
- Rust-issued values work in Elixir and Elixir-issued values work in Rust.
- Both implementations safely share records, account identities, revocations,
  limits and rotation state during rolling deployment. Exact bytes alone never
  prove atomicity: cross-language races run against one DynamoDB Local table.
- Tamper, malformed input, expiry, replay, failure and concurrency tests pass.
- GET never consumes; confirmation creates at most one session; logout revokes
  before cookie clearing; storage/limiter failures fail closed.
- Rust is required for mixed-language repository compatibility checks, not
  for a Hex package build or a bundled Mix release.

The itemized checklist is
[`hex/datadeft_auth/IMPLEMENTATION.md`](../hex/datadeft_auth/IMPLEMENTATION.md);
shared vectors and parity checks are in
[`spec/compatibility/`](../spec/compatibility/README.md); release evidence is
in [`RELEASE-READINESS.md`](../hex/datadeft_auth/RELEASE-READINESS.md).
