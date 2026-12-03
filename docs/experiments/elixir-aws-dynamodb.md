# Experiment: generated Elixir DynamoDB client

Status: draft experiment, not a proposal to ship an additional AWS client.

- **Problem:** the Hex package maintains direct AWS service-call plumbing. We want to know whether the generated `aws` client can reduce maintenance without changing auth storage semantics.
- **Existing solution:** `DatadeftAuth.AWS.DynamoDB.Client` already separates DynamoDB operations from IO. Its reference implementation uses `aws_signature`, a named credential source and an injected transport.
- **Gap:** we have not measured whether generated DynamoDB calls remove enough in-repo code after preserving safe attempt handling, response limits and result classification. No production defect is claimed.
- **Smallest solution:** implement the existing behaviour in test support, keep the named credential source and bounded application transport, compare with the existing client through the same boundary. Do not touch live AWS, credential selection, the schema, SES, or Secrets Manager.
- **Cost:** one test-only dependency in both test projects (the candidate SDK). The transport example reuses its existing Finch dependency. No runtime dependency, new API, migration, or decision to ship. Count production-equivalent adapter code separately from the harness.
- **Proof:** run the same mixed Rust/Elixir DynamoDB Local suite against both. Compare ordered cancellation codes and `ClientRequestToken` at the transport boundary. Use the existing loopback TLS fixture to prove exactly one request is received on a lost response, including after reconnect; enforce the same response cap before decoding with the existing streaming Finch transport. Compare normalized LOC and report any differences rather than weakening existing semantics.

Scope approved for an isolated worktree/branch/draft PR by the operator request. Keeping the existing client is the default if the generated adapter is not a net improvement.

## Result: keep the current adapter

| DynamoDB implementation | Code LOC | Physical lines |
| --- | ---: | ---: |
| Current `SignedClient` | 41 | 60 |
| Generated-client adapter (`aws` 1.0.16) | 116 | 152 |
| Difference | **+75** | **+92** |

Code LOC is Tokei 14's Elixir count minus module docs (5 lines in `SignedClient`, 1 in the candidate). The count includes ordered cancellation mapping, the callback that applies the response cap, and the explicit credential-expiry resend rule. It excludes tests, lockfiles, and upstream source. The existing shared signing and transport code still serves SES and Secrets Manager; a DynamoDB-only replacement would remove its one-line DynamoDB endpoint clause and add a dependency declaration. A future shared-policy extraction might reduce duplication, but this tested replacement did not delete code or remove an existing runtime dependency. It also uses the SDK's wall clock for signing rather than the reference client's injectable clock.

Both clients passed the same four mixed DynamoDB Local tests, including identical ordered reasons from a real two-action cancellation. The shared synthetic error matrix checks that raw cancellation strings and items do not escape. An explicit AWS expiry response permits one resend with identical transaction bytes and token; lost replies and 503-with-`Retry-After` do not. With the existing Finch transport and loopback TLS fixture, both accepted 25 MiB and refused one byte more. The adapter also independently rejects an over-cap result before decoding if a custom transport buffers the response. This is not a claim that buffered `:httpc` bounds network receive memory.

```sh
mise -C hex/datadeft_auth run test -- test/aws/aws_client_test.exs
mise -C hex/examples/aws_transports run verify
DD_AUTH_TEST_DYNAMO_CLIENT=reference mise run dynamodb-compatibility-test
DD_AUTH_TEST_DYNAMO_CLIENT=aws-sdk mise run dynamodb-compatibility-test
mise run verify
```

No live AWS validation was attempted. Do not merge this draft as a dependency change; the candidate and extra dependencies are for reproducing the comparison.
