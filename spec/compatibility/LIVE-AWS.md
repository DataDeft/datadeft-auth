# Live AWS acceptance (maintainer runbook)

Run on the exact 0.8 candidate commit from a maintainer-owned, isolated AWS
sandbox. Do not use a production AWS account, role, key, table, sender, inbox,
or data. Local and injected-transport tests do not count as live acceptance.
This task does not create or delete infrastructure or publish anything.
It validates a deployment; it is not a registry publication prerequisite.

## Prepare the sandbox

- Use one standard commercial AWS region for all three services. Use an Elixir
  runtime with OTP `inets` **9.6.1 or later**, a working OS CA store and a correct
  clock. The script deliberately uses the production HTTPS transport without
  endpoint, TLS, signer, clock or retry overrides.
- Create a disposable DynamoDB table named `dd-auth-acceptance-<suffix>` with
  string keys `pk` (partition) and `sk` (sort); use on-demand billing. Enable TTL
  on `ttl` if retaining the table during acceptance. The probe writes one
  uniquely keyed counter with a five-minute logical expiry plus cleanup grace.
- Create a Secrets Manager secret named `dd-auth-acceptance-<suffix>`. Store two
  synthetic documents under `AWSPREVIOUS` and `AWSCURRENT` in the [auth secret
  document format](../../docs/security.md#auth-secret-document). Use distinct
  short key IDs, independent random roots and peppers per field and version
  (never reuse demo/production material), and have different storage HMAC keys
  in the two versions. Keep both fixture mint windows open for the duration of
  this test so the script can mint its own synthetic old cookie before checking
  it against the rotated ring. Each `verify_until_unix` must be at least 31 days
  after its corresponding `mint_until_unix`.
- Configure a verified SES sender and a maintainer-controlled test inbox in that
  region. In the SES sandbox the recipient also needs verification. Use actual
  delivery to that dedicated inbox, not the SES simulator or a customer inbox.
- Use a sandbox role: an IAM Identity Center permission set reached through an
  SSO profile on a laptop, or the task role on ECS. Scope `dynamodb:UpdateItem` and
  `dynamodb:GetItem` to the exact test table, `secretsmanager:GetSecretValue` to
  the exact test secret (allow the two stages), and `ses:SendEmail` to the
  verified sandbox sender identity and dedicated recipient. Allow `kms:Decrypt`
  on the sandbox key only if the test secret uses a customer-managed key.
  Confirm the active account and role before proceeding. Names and the
  acknowledgement below guard against mistakes, not against incorrect IAM.

## Run

The smoke lives in the unpublished
[AWS transport example](../../hex/examples/aws_transports/README.md), which
shares its sandbox checks with the transport smoke. Install its dependencies
with `mise -C hex/examples/aws_transports run deps`.
Credentials come from the library's credential source, never from keys or
`AWS_*` credential variables. Pass `--sso-profile NAME` for a sandbox IAM
Identity Center profile in `~/.aws/config` with an active sign-in (the token
cache in `~/.aws/sso/cache`), `--ecs-task-role` on ECS, or
`--ec2-instance-profile` when running directly on EC2. Choose exactly one;
there is no fallback. Do not use shell tracing or HTTP debug logs. Supply
these local settings:

| Variable | Value |
| --- | --- |
| `AWS_REGION` | The sandbox region |
| `DD_AUTH_AWS_SANDBOX` | `isolated-sandbox-only` |
| `DD_AUTH_AWS_TABLE` | Sandbox table name with the required prefix |
| `DD_AUTH_AWS_SECRET` | Sandbox secret **name** with the required prefix (not an ARN) |
| `DD_AUTH_AWS_FROM` | Verified sender address (one plain address) |
| `DD_AUTH_AWS_INBOX` | Controlled inbox address (one plain address) |

1. `mise run aws-acceptance -- --preflight --sso-profile NAME` checks
   configuration and the built-in HTTPS requirement; it makes no AWS requests.
2. `mise run aws-acceptance -- --live --sso-profile NAME` waits for temporary
   credentials, then signs real Secrets Manager, DynamoDB and SES requests with
   them. It checks both secret
   stages and session-cookie key rotation, spends from one counter across the
   rotation and strongly reads its final count, then submits one synthetic
   message through the SES adapter. The message contains no token or login URL.
3. Find the printed subject in the test inbox and confirm delivery. The script
   only proves SES accepted the message, not that it arrived. On an ambiguous
   send failure, inspect the inbox for the run ID before deciding whether to run
   again; the test does not retry sends.

Record the candidate commit, date, region, public run ID, redacted pass/fail
lines, and whether the matching message reached the controlled inbox. Do not
attach account IDs, IAM ARNs, addresses, inbox screenshots, provider payloads,
or credential/key material. Remove the disposable resources and clear the
session credentials afterwards. Record live AWS acceptance only after a
successful run with confirmed receipt.
