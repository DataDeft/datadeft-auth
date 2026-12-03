# AWS transport example: OTP HTTPS or Finch

The same `DatadeftAuth.AWS.Client` signs requests for Secrets Manager,
DynamoDB and SES. Change only the transport, once at app startup:

| Mode | Use it for | Connection behavior |
| --- | --- | --- |
| `httpc` | Starting without another HTTP dependency; needs OTP `inets >= 9.6.1`. | Uses the package default, one TLS connection per request. |
| `finch` | Production connection reuse, or a runtime below the built-in HTTPS floor. | One app-supervised Finch instance per BEAM node, with a lazily started HTTP/1.1 pool per AWS origin. |

Finch is a dependency of this example, not of the Hex package. A consumer
that chooses only `httpc` need not add Finch.

## Wire it into an application

Put a credential source and `AwsTransports.Transport.finch_child(MyApp.AwsFinch)`
in your application's supervision tree. Then load the stack once at setup, not
once per request:

```elixir
alias AwsTransports.{Stack, Transport}

# In the supervision tree, before the stack's users:
#   {DatadeftAuth.AWS.CredentialSource, name: MyApp.AwsCredentials, source: :ecs_task_role}
# renderer is the app's SES renderer.
{:ok, client} = Transport.client({:finch, MyApp.AwsFinch}, region, MyApp.AwsCredentials)
# For the built-in transport instead:
# {:ok, client} = Transport.client(:httpc, region, MyApp.AwsCredentials)

{:ok, stack} = Stack.load(client, secret_name, table_name, sender, renderer)
{:ok, request_service} = Stack.magic_link_request(stack, {terms_version, privacy_version})
```

[Stack](lib/aws_transports/stack.ex) shows three uses of the same client:

1. **Secrets Manager** — resolves `AWSCURRENT` and optional same-secret
   `AWSPREVIOUS` into typed auth keys. Access denied is not an absent stage.
2. **DynamoDB** — builds the signed repository/limiter, using the previous storage
   key when configured. The smoke performs one synthetic counter increment and
   one strongly consistent read-back.
3. **SES** — builds the outbox reused by the magic-link request service. The smoke
   sends a synthetic message directly through that outbox, without a link or a
   stored login challenge. The application provides the real renderer.

The client still signs each request with fresh credentials. The pool forwards the
signed URL, headers, and body unchanged, requires verified HTTPS, caps bytes
while reading, and does not follow redirects or replay POSTs. Don't log raw
Finch request metadata: it includes signed headers and can include request data.

## Verify locally

From this directory:

```sh
mise run deps
mise run verify
```

The tests use only synthetic signed requests and a loopback TLS server. They
check that Finch reuses the socket and built-in `httpc` doesn't, that a TLS hostname
mismatch is refused, and that neither transport follows a redirect or sends a
second POST on `503 Retry-After` or a lost response. On older OTP, the test instead
checks that the built-in client refuses configuration.

## Opt-in live smoke

Follow the [maintainer sandbox runbook](../../../spec/compatibility/LIVE-AWS.md)
for the disposable table, secret, verified sender, controlled inbox, and
sandbox role. This smoke allows the same secret to have no `AWSPREVIOUS`; it
does not replace the runbook's rotation smoke (`mise run aws-acceptance`),
which lives here too. Both commands share `AwsTransports.Sandbox` for the
sandbox acknowledgement, resource-name prefix, credential choice and step
reporting, and keep their own checks. `mix test` covers both without AWS.

Credentials come from a `DatadeftAuth.AWS.CredentialSource`, never from keys
or credential environment variables. Select one source: `--sso-profile NAME`
on a laptop (an IAM Identity Center profile with an active sign-in),
`--ecs-task-role` on ECS, or `--ec2-instance-profile` when running directly
on EC2.

```sh
mise run smoke -- httpc --preflight --sso-profile sandbox
mise run smoke -- finch --preflight --ecs-task-role
# Run a mode only from an acknowledged isolated sandbox:
mise run smoke -- finch --live --ecs-task-role
# Or run the identical operations with the built-in transport:
mise run smoke -- httpc --live --sso-profile sandbox
```

The preflight does not call AWS and does not start the credential source. The
live smoke first waits for temporary credentials, then issues real writes and
submits one message per invocation. Check the matching subject in the
controlled inbox: SES acceptance alone is not delivery. If the send fails
ambiguously, check for that run before deciding to retry. On ECS,
`--ecs-task-role` uses the task role and never tries the EC2 host's role.

## Connection reuse on ECS

Start the Finch child once per task. The example uses one pool shard per origin,
up to four HTTP/1.1 connections per origin, a 250 ms checkout ceiling, and a
60-second idle reuse limit (checked on checkout). Those are starting values, not
production limits sized for your traffic. Keep a bounded application admission
limit ahead of the pool: checkout timeout is not a bound on the number of callers.
Finch's HTTP/1.1 request timeout is best effort; account for pool, connect and
receive time when setting the application's deadline.

Use the normal regional AWS hostnames even when the task's VPC routes them
through private endpoints. Start with existing approved VPC routes. Run the same
signed smoke from the sandbox task, then measure TLS handshakes, pool checkout
wait and p95/p99 under concurrent DynamoDB traffic before changing pool size.

**Do not enable persistent `:httpc` for the shared AWS client just by moving
`socket_opts` onto its profile.** That enables keep-alive, but on the tested OTP
it can also silently replay an already-sent POST after a dropped reply;
`autoretry: 0` only disables the separate `Retry-After` behavior. Keep the
built-in fallback non-pooled and use Finch for reuse. The auth service still owns
the exact-token confirmation retry; neither transport adds a retry policy.
