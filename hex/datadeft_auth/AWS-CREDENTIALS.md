# AWS credentials: SSO profile, ECS task role, or EC2 instance profile

Approval: project owner, 2026-12-01, option A ("implement A") for #45. Scope:
the library resolves temporary credentials itself from an IAM Identity Center
(SSO) profile or the instance role (ECS task role, EC2 instance profile). It
offers no way to pass keys, reads no credential environment variables, and runs
no external command. No new dependencies.

1. **Problem.** Production Elixir services run on ECS or EC2 and must sign AWS
   requests with their task role or instance profile; developers and maintainers
   use SSO profiles. The owner does not allow static keys, credential
   environment variables, or helper commands such as the AWS CLI.
2. **What exists.** Rust applications build AWS SDK clients with `aws-config`,
   whose credential chain already covers SSO, ECS and IMDSv2. The Elixir client
   only accepted an application-supplied function returning keys. Of the Elixir
   libraries, aws-elixir accepts only keys or environment variables;
   aws_credentials has no SSO; ex_aws covers both, but runs `credential_process`
   commands, needs global config and an HTTP client, and requires Elixir 1.17.
3. **Gap.** Every application had to write its own fetch, cache and refresh code
   for security-sensitive credentials, and could still pass static keys. The
   initial native provider also inferred EC2 when the ECS URI was missing.
   On ECS-on-EC2 that could use the host role if IMDS was reachable. Blocking
   host IMDS is useful, but the credential source should also fail closed.
4. **Smallest solution.** `DatadeftAuth.AWS.CredentialSource`, a supervised
   process per source, and `Client.new(region, source_name)`. Sources:
   `:ecs_task_role` (requires the ECS agent's
   `AWS_CONTAINER_CREDENTIALS_RELATIVE_URI`), `:ec2_instance_profile` (IMDSv2
   only), and `{:sso_profile, name}` (reads `~/.aws/config` and the SSO token
   cache, calls the SSO portal, refreshes `sso_session` tokens through SSO OIDC
   and writes the cache back). There is no detection or fallback between
   sources. Calls use HTTP(S) and JSON on an isolated `httpc` profile: no
   application proxy settings, no redirects, 64 KiB response acceptance cap.
   Non-goals: static keys, `~/.aws/credentials`, `credential_process`,
   assume-role and web identity profiles, EKS Pod Identity and IRSA, an SSO login
   command (an SSO session starts with the usual browser sign-in that writes the
   token cache, for example `aws sso login`).
5. **Cost.** A breaking change to `Client.new/3` before the first 0.8 release;
   a process and an ETS table per source. Replace the pre-release
   `:instance_role` setting with the explicit deployment source. Refresh
   failures become `503`s once cached credentials are unusable. Health checks
   should watch
   `CredentialSource.status/1`. On EC2 with containers in bridge mode, IMDSv2
   needs a hop limit of 2. Size: about 630 lines of library code including
   documentation, and 580 lines of tests.
6. **Proof.** Tests against fake metadata, portal and OIDC endpoints: IMDSv2
   order and headers, no IMDSv1 request after a failed token, no network request
   for missing or invalid ECS configuration or when a container marker
   conflicts with the direct-EC2 source, no EC2 request after an ECS failure,
   malformed responses, cache without I/O, refresh inside
   the 60-second margin, failing closed after expiry, one refresh for many
   callers, an expired-token rejection resent once with new credentials, SSO
   cache file names (SHA-1 vectors), legacy and `sso_session` profiles, token
   refresh with a private atomic cache write, portal `401` retry, refusal of
   key-bearing profiles, and real-world config syntax. Live: the maintainer
   deployment smokes with `--sso-profile` and with Finch on ECS
   (`--ecs-task-role`).

## Behavior

- **Startup.** `start_link/1` takes only `:name` and `:source`. It fails for a
  bad name or source, a missing or invalid ECS URI, a direct-EC2 source with
  a container marker present, or an unreadable or unsupported SSO profile.
  An unreachable endpoint does not fail startup;
  the source keeps retrying that endpoint with backoff (1 s doubling to 30 s).
  The SSO profile in `~/.aws/config` is read once at start;
  the token cache is read at every refresh, so a new SSO login is picked up
  without a restart.
- **Requests.** `Client` reads cached credentials from ETS with no I/O. It
  never uses credentials expiring within 60 seconds. When none are usable, the
  caller waits for one refresh (up to 20 seconds). After a failed refresh,
  callers get `{:error, :unavailable}` at once; only the backoff retries, so
  traffic does not add requests during an outage. Recovery after an outage, or
  after a new SSO login, can therefore take up to 30 seconds (the longest backoff).
- **Refresh.** 5 minutes before expiry and at least hourly. A failed refresh
  keeps serving credentials that are still usable. Each credential refresh
  from an SSO profile refreshes the SSO token at most once, including after a
  portal `401`.
- **Status.** `status/1` reports why the last refresh failed. The source keeps
  retrying in every case.

  | `last_error` | Meaning |
  | --- | --- |
  | `nil` | The last refresh succeeded. |
  | `:sso_login_required` | No usable cached SSO token, or AWS rejected the token or its refresh. Sign in again. |
  | `:sso_access_denied` | The SSO portal answered `403`: the signed-in user has no access to the profile's account and role. |
  | `:unreachable` | No usable HTTP response: network, DNS, TLS, a timeout, or a credential reply over 64 KiB (on EC2, check the IMDS hop limit). |
  | `:rejected` | The endpoint answered with an error status, for example a wrong ECS path, IMDS `401`, throttling or `5xx`. |
  | `:invalid_response` | The endpoint answered `200` with a body that is not valid credentials or a token. |
  | `:expired` | The source returned credentials that expire within 60 seconds. |
  | `:unavailable` | Any other failure. |
  | `:not_running` | The source process is not running. |
- **SSO token refresh needs inets 9.6.1 or later.** Older OTP `inets` can
  resend a POST after `503` with `Retry-After`, and the OIDC refresh may rotate
  the refresh token. On those versions the SSO source never sends that POST:
  it uses the cached SSO token while more than 60 seconds remain, then reports
  `:sso_login_required` until the next SSO login.
- **Expired-token rejection.** If AWS answers `ExpiredTokenException`, the
  client refreshes once and resends the request once with new credentials. AWS
  checks the token before running the operation, so the rejected request did
  not execute. Unchanged credentials are not resent.
- **Deployment.** Choose one source in application configuration. On ECS, use
  `:ecs_task_role` and block task access to EC2 IMDS as a second layer
  (on ECS-on-EC2 with `awsvpc`, set `ECS_AWSVPC_BLOCK_IMDS=true` on the agent).
  Use `:ec2_instance_profile` only for workloads running directly on EC2, not
  on ECS or EKS: it requests the instance's role. To catch misconfiguration,
  it rejects startup before contacting IMDS if any of
  `AWS_CONTAINER_CREDENTIALS_RELATIVE_URI`, `ECS_CONTAINER_METADATA_URI_V4`,
  `AWS_CONTAINER_CREDENTIALS_FULL_URI`, or `AWS_WEB_IDENTITY_TOKEN_FILE` is set,
  even to an empty value. It does not switch sources. Not all containers
  have these markers, so block their access to host IMDS independently.
  No credential values are read from the environment. The SSO source uses
  `~/.aws` under the user's home directory.
