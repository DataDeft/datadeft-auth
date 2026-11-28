# Production AWS integration

Scope: the owner-approved [0.8 parity plan](../../docs/elixir-0.8-plan.md) and
the owner's instruction to complete all remaining parity features in draft #45.

1. **Problem.** An Elixir deployment needs the same DynamoDB table, SES v2
   delivery, and Secrets Manager key documents as a Rust deployment.
2. **Existing implementation.** The Rust AWS adapter defines the operations,
   records, and error contract. Elixir already builds DynamoDB requests and
   handles ordered cancellation reasons via an injected client.
3. **Gap.** The loopback fixture intentionally has no TLS, signing or credential
   provider. It cannot authenticate to AWS or load secrets or send mail.
4. **Smallest solution.** Use the maintained optional `aws_signature` package
   for SigV4 and OTP HTTPS for the three AWS protocols. The app injects a fresh
   credential-provider function (including session tokens for role credentials),
   region, and SES rendering. No global credential resolution, unsigned
   fallback, new DynamoDB schema, or silent retries of ambiguous writes.
5. **Cost.** One opt-in signing dependency, OTP TLS/HTTP applications, and a
   rotation-aware credential provider supplied by the consuming app. Secret and
   signed-request data must not escape in inspection or errors. Keep calls out of
   framework-neutral cores.
6. **Proof.** Pin a TLS request and SigV4 golden, exercise typed provider failures,
   prove ordered cancellation codes preserve operation positions, and test SES
   payloads and current/previous secret documents against the Rust contract.
   Run the shared DynamoDB suite. Real account SES/Secrets Manager acceptance
   requires a maintainer-owned AWS environment; never use production data in tests.

## Setup

Add `{:aws_signature, "~> 0.4.3"}` to the application's dependencies. Use
`DatadeftAuth.AWS.Client.new/2` with the AWS region and a zero-argument
provider returning `DatadeftAuth.AWS.Credentials.new/3`. The app owns
refreshing role credentials. Never log credential values or wire traffic.

The built-in OTP HTTPS transport requires inets 9.6.1 or later (OTP 28.4.1
includes it). Older inets can silently replay authenticated POSTs on
`503 Retry-After`; the built-in transport refuses to run there. On an older
runtime, supply an application-managed `transport:` that verifies TLS peer
and hostname and does not retry or follow redirects. This requirement applies
only to the signed AWS client, not to the rest of the library.

- Pass `{DatadeftAuth.AWS.DynamoDB.SignedClient, client}` to
  `DatadeftAuth.AWS.DynamoDB.new/3`.
- Use `DatadeftAuth.AWS.SES.new/4` with the app's sender and renderer.
- Resolve the active secret reference and optional same-secret
  `AWSPREVIOUS` at setup with `DatadeftAuth.AWS.SecretsManager`. Pass
  the loaded previous storage key to `DynamoDB.with_previous_storage_key/2`
  and the previous lookup key to the magic-link flow configuration when
  present. Pass the loaded previous PoW challenge secret as
  `previous_secret:` to `DatadeftAuth.PoW.Plug.new/6`. Challenge freshness
  and the shared per-solve budget do not change when the keys rotate.
  Run email lookup rekeying before retiring a previous storage key.

The shared local gate exercises the signed request builder and production
DynamoDB response decoder, using a loopback-only test transport. It does not
prove AWS IAM, deployed TLS, SES identity registration, or Secrets Manager
access in an AWS account.
