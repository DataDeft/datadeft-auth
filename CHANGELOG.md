# Changelog

All notable changes to this workspace are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the crates follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Unreleased

## 0.8.1 (2026-12-03)

<!-- Release notes generated using configuration in .github/release.yml at main -->

## What's Changed
* test(elixir): run Dialyzer in report-only mode by @l1x in https://github.com/DataDeft/datadeft-auth/pull/53
* fix(elixir): resolve Dialyzer and Credo findings; gate Elixir checks; move scripts to TypeScript by @l1x in https://github.com/DataDeft/datadeft-auth/pull/55
* refactor(elixir): make the SSO profile key check explicit by @l1x in https://github.com/DataDeft/datadeft-auth/pull/56
* fix(elixir): give [profile default] priority over [default] by @l1x in https://github.com/DataDeft/datadeft-auth/pull/59
* refactor(elixir): clarify auth validation, retries, and storage checks by @l1x in https://github.com/DataDeft/datadeft-auth/pull/57


**Full Changelog**: https://github.com/DataDeft/datadeft-auth/compare/v0.8.0...v0.8.1

## [0.8.0](https://github.com/DataDeft/datadeft-auth/compare/v0.7.1...v0.8.0) (2026-12-03)

### ⚠ BREAKING CHANGES

* The Hex package is a native Elixir implementation. It needs no Rust
  toolchain or child process and shares tables, cookies and keys with the Rust
  crates. The Port-based `DatadeftAuth` process is removed and the API is new;
  see the [Port cutover guide](hex/datadeft_auth/PORT-CUTOVER.md).
* Elixir AWS credentials come only from a supervised
  `DatadeftAuth.AWS.CredentialSource` with one explicitly configured source:
  `{:sso_profile, name}`, `:ecs_task_role` or `:ec2_instance_profile`
  (IMDSv2). `Client.new/3` takes the source name; keys cannot be passed. See
  [AWS-CREDENTIALS.md](hex/datadeft_auth/AWS-CREDENTIALS.md).
* Logout revocation is idempotent in Rust and Elixir. A repository's
  `ConditionalWriteFailed` (session missing or already revoked) means the
  session has ended. Custom `SessionRepository` implementations must return it
  only in that case.
* `datadeft-magic-link-aws` reports a failed condition only for the typed
  exception or the exact `ConditionalCheckFailed` code; every other failure is
  `DependencyUnavailable`.

See [Upgrading from 0.7](docs/integration.md#upgrading-from-07).

### Deployment validation

The live AWS sandbox smoke and the Finch-on-ECS check were not run for this
release. They validate a deployment, not publication; see
[deployment validation](hex/datadeft_auth/RELEASE-READINESS.md#deployment-validation).

### Pull requests

* chore(ts): format and verify every TypeScript file by @l1x in https://github.com/DataDeft/datadeft-auth/pull/43
* test: cover Axum-to-Bandit login in Chromium by @l1x in https://github.com/DataDeft/datadeft-auth/pull/47
* feat(elixir)!: complete native 0.8.0 authentication by @l1x in https://github.com/DataDeft/datadeft-auth/pull/45
* docs(release): separate AWS deployment acceptance from publication by @l1x in https://github.com/DataDeft/datadeft-auth/pull/52

## 0.7.1 (2026-11-27)

<!-- Release notes generated using configuration in .github/release.yml at main -->



**Full Changelog**: https://github.com/DataDeft/datadeft-auth/compare/v0.7.0...v0.7.1

## [0.7.0](https://github.com/DataDeft/datadeft-auth/compare/v0.6.3...v0.7.0) (2026-11-17)

### ⚠ BREAKING CHANGES

* Rust 1.99.1 is the minimum supported version.
* Logout validates with `validate_session_for_logout`, which skips the country
  lock and cookie idle deadline; `authenticate_session` in
  `datadeft-magic-link-axum` is generic over the session type. See
  [Upgrading from 0.6](docs/integration.md#upgrading-from-06).

### Pull requests

* ci: Debian/Alpine image matrix and one pinned Rust (1.99.1) via mise by @l1x in https://github.com/DataDeft/datadeft-auth/pull/32
* deps: move to the RustCrypto generation the AWS SDK uses by @l1x in https://github.com/DataDeft/datadeft-auth/pull/33
* fix(elixir): separate startup deadlines and remove unused dependencies by @l1x in https://github.com/DataDeft/datadeft-auth/pull/34
* fix(session)!: revoke sessions on logout across country and idle changes by @l1x in https://github.com/DataDeft/datadeft-auth/pull/35
* fix(release): generate changelog entries once per pull request by @l1x in https://github.com/DataDeft/datadeft-auth/pull/36
* fix(elixir): land separate startup deadlines and post-merge review fixes by @l1x in https://github.com/DataDeft/datadeft-auth/pull/39
* fix(deps): drop chrono (RUSTSEC-2026-0543) and sync docs with 0.7.0 by @l1x in https://github.com/DataDeft/datadeft-auth/pull/40
* Elixir adds `DatadeftAuth.get_user/2` to read a user's email and disabled
  status by ID. The calling application must authorize access before calling it.
  [#41](https://github.com/DataDeft/datadeft-auth/pull/41)

## [0.6.3](https://github.com/DataDeft/datadeft-auth/compare/v0.6.2...v0.6.3) (2026-11-16)


### Features

* **elixir:** validate_session returns the session's email ([2fcf642](https://github.com/DataDeft/datadeft-auth/commit/2fcf642b166ffc81b278c7f95ecc743b91874414))

## [0.6.2](https://github.com/DataDeft/datadeft-auth/compare/v0.6.1...v0.6.2) (2026-11-15)


### Features

* **elixir:** one magic-link email per configured locale ([747ff67](https://github.com/DataDeft/datadeft-auth/commit/747ff6776e578aab1677befddccd5b58b5e9e9f8))


### Bug Fixes

* **elixir:** keep configs without locale_emails working ([ef8218e](https://github.com/DataDeft/datadeft-auth/commit/ef8218e3015fc7bc791f29b5934aeee0a46d8f02))
* **elixir:** list locale_emails in the config typespec ([012e1b3](https://github.com/DataDeft/datadeft-auth/commit/012e1b3c6acc149e93c2ea842ac27032b8d6c38e))

## [0.6.1](https://github.com/DataDeft/datadeft-auth/compare/v0.6.0...v0.6.1) (2026-11-12)


### ⚠ BREAKING CHANGES

* **release:** publish from a maintainer's machine, never from CI

### Bug Fixes

* **elixir:** address independent review of refresh, initialization and AWS calls ([9c12b81](https://github.com/DataDeft/datadeft-auth/commit/9c12b81b2e6a30d8db5e2f30c3c0740208e4dcc6))
* **elixir:** preserve verified Rust dependency versions in source archives ([92c5a98](https://github.com/DataDeft/datadeft-auth/commit/92c5a987627696067114521afc7215510c049c45))


### Miscellaneous Chores

* release 0.6.1 ([196b077](https://github.com/DataDeft/datadeft-auth/commit/196b077289b80226c6bb49532b3c23bfee627972))
* **release:** publish from a maintainer's machine, never from CI ([b505236](https://github.com/DataDeft/datadeft-auth/commit/b50523648414442a74af15224d520170da9bee00))

## [0.6.0](https://github.com/DataDeft/datadeft-auth/compare/v0.5.0...v0.6.0) (2026-11-12)

### Upgrade summary (0.5.0 -> 0.6.0, consumer actions)

0.6.0 is a breaking release at the API and deployment layers; no token,
storage, cookie-format or secret-document changes. Sessions and secret
documents carry over unchanged. Actions, in order:

1. **Toolchain:** build with Rust 1.94.1 or newer (MSRV raise).
2. **Routes and edge rules:** adopt the 0.6.0 route contract
   ("Route contract (0.6.0)" in docs/integration.md): `/auth/magic-link/*`,
   `/auth/pow/*`, `/auth/logout`, `/dev/*` never mounted in production.
   Update the application router, the `link_base_url` email configuration
   and every edge path allowlist (Terraform WAF/ALB/gateway/CDN rules) in
   one rollout. Emailed links minted before the switch die at the old
   landing path, bounded by the 10-minute token TTL.
3. **Service construction:** `MagicLinkRequestService` and
   `MagicLinkFlowService` now borrow their config; change
   `config: config.clone()` to `config: &config` at each construction site.
4. **Removed API:** `DynamoDbAuthStore::remove_legacy_session_ttl` is gone
   (the 0.4->0.5 one-time migration; 0.5.0 already requires a fresh table).
   Delete any caller; there is no replacement.
5. **Error matching:** `CookieConfigError` is now `#[non_exhaustive]`; add a
   wildcard arm to exhaustive matches.
6. **Optional, recommended where sibling subdomains exist:** adopt
   `__Host-` session cookie names without logging anyone out, using the
   three-phase migration in "Adopting `__Host-` cookie names" in
   docs/integration.md (opt-in config, temporary value-copy middleware,
   sunset after one session-absolute lifetime). Defaults are unchanged if
   you skip this.

### Added

- Opt-in `__Host-` session cookie names with Secure, Path=/, host-only
  set/clear parity, total name-length validation and typed setup errors.
  Default cookie names are unchanged; local plain HTTP rejects prefixed
  names. The `__Host-` rules are one shared cookie-policy validation for
  session and confirm configs; a root-path Secure confirm cookie may opt
  in, the default narrow-path one fails typed.

### Changed

- **Breaking:** `CookieConfigError` adds `HostPrefixRequiresSecure` and
  `HostPrefixRequiresRootPath` and is now `#[non_exhaustive]`, so
  downstream matches keep a wildcard arm and future variants stop being
  breaking.
- **Breaking:** `MagicLinkRequestService` and `MagicLinkFlowService` borrow
  their configuration (`config: &MagicLinkServiceConfig`) instead of owning a
  per-request copy. Consumers change `config: config.clone()` to
  `config: &config` when constructing the service values.
- **Breaking (deployment):** the reference route layout moved to one prefix
  rule — `/auth/magic-link/*` (request, landing, open, flow-state, consume,
  confirm, complete), `/auth/pow/*`, `/auth/logout`, and `/dev/*` for
  development tooling that production never mounts. The library's APIs are
  unchanged, but edge infrastructure that allowlists auth paths (WAF, ALB,
  API-gateway or CDN rules, e.g. Terraform) must be updated together with
  the application router and `link_base_url`. Emailed links minted before
  the switch die at the old landing path, bounded by the 10-minute token
  TTL. See "Route contract (0.6.0)" in docs/integration.md.
- Raise the minimum supported Rust version from 1.88 to 1.94.1 to use maintained
  AWS SDK/Smithy releases. All workspace crates inherit this requirement.

### Removed

- **Breaking:** `DynamoDbAuthStore::remove_legacy_session_ttl` is removed. It
  was the one-time 0.4-to-0.5 session-TTL migration; 0.5.0 already requires a
  fresh table, so no supported deployment has rows for it to touch. There is
  no replacement.

### Fixed

- Remove the unused DynamoDB update-item error import left after the TTL
  helper removal, restoring warning-free builds.
- Isolate Elixir test fixture directories across BEAM processes so source
  package checks cannot remove another test run's worker.

### Security

- Upgrade rustls to 0.23.46, rustls-webpki to 0.103.16 and Tokio to 1.53.3.
- Upgrade the DynamoDB, SES and Secrets Manager SDK dependency chain to remove
  the unmaintained `pin-utils` crate. No advisory exceptions are added.

## [0.5.0](https://github.com/DataDeft/datadeft-auth/compare/v0.4.1...v0.5.0) (2026-10-11)

### Upgrade summary

0.5.0 is a breaking release. To upgrade, you need a **fresh auth table and a
fresh secret document**, and **every 0.4 session ends**. The ids changed form,
and the session cookie body carries the session id. The project gives no
migration tools (pre-1.0).

Consumer actions:

- Ids are `usr-`, `sid-`, `aid-`, `evt-`, `sess-` plus lowercase hex. Update
  validators, fixtures, and API schemas.
- Secret document:
  - Add `pow_challenge_secret_b64` and `pow_proof_cookie_root_b64`.
  - Rename `aws_storage_hmac_b64` to `storage_hmac_b64`.
  - Use a distinct value in every key field.
  - Keep `kid` at 12 bytes or fewer.
  - Make `AWSPREVIOUS` 0.5-shaped, or unset it.
- Cookie configs: use `secure(..)` or `insecure_local(..)`. The getter is
  `is_secure()`.
- Email: remove app-side normalization. The library normalizes with
  `NormalizedEmail::normalize`. Use `from_normalized` where you used `parse`.
- `RateLimiter` implementations: add `check_lifetime_limit`.
- The confirm page and the flow-state route now show a masked account
  (`i•••••@datadeft.eu`) by default. Set
  `MagicLinkServiceConfig::account_display = AccountDisplay::Full` to keep the
  full address.
- `MagicLinkServiceError` and `MagicLinkHttpError`: add the new
  `OutboxUnavailable` value to exhaustive matches. It answers the same
  constant `503`, with the reason `magic_link_outbox_unavailable`.
- New: `fetch_auth_secret_documents` and `AuthSecretDocuments` fetch the
  secret once for apps that keep their own fields in it. `AWSPREVIOUS` of the
  active secret is optional before the first rotation. `PowFlowError` has
  `reason()`.
- `AuthAdminRepository::set_user_disabled_audited` takes
  `expected_version: Option<u64>`:
  - Pass `None` for a disable. A disable is unconditional and bumps
    `admin_version`.
  - Pass `Some(version)` for an enable. The enable is fenced on that version.
  - Handle `AdminError::Conflict` from `enable_user`.
- `CountryPolicy::pin` returns `Option<&str>`:
  - It returns `None` (fail closed) under any policy when the request country
    is `EU` or an ISO user-assigned code.
  - Such a code is an edge pseudo-code, never the country of a viewer.
  - Make sure that each group tag is `EU` or a user-assigned code other than
    `XX` and `XK`.
  - Make sure that group tags are unique (`DuplicateTag`).
- `RequestMagicLinkOutcome` is `Sent` or `Throttled(..)`. Count it.
- `MagicLinkEmail` and `MagicLinkRequestJson` gain `locale`.
  `MagicLinkServiceConfig` gains `country_policy` and `locales`.
  `MagicLinkConfigError` gains `InvalidCountryPolicy`.
- 0.5.0 removes `MagicLinkHttpError::Forbidden`. `MagicLinkUnavailable`
  answers with the generic `400` body. The `reason()` labels have namespaces
  (`magic_link_*`, `session_*`, `pow_*`).
- Adopt the HTTP status contract (`docs/security.md`):
  - `401` with `WWW-Authenticate: DD-PoW` for a missing proof or a used-up
    per-solve budget.
  - `401` with `WWW-Authenticate: DD-Session`.
  - `400` for shape errors.
  - One constant `503`.
  - No library `403` or `500`.
- Alert on reason counts, not on raw `5xx`.
- Add a load-balancer health endpoint.
- Optional: adopt these features when you need them:
  - the redirect landing mode for static confirm pages
  - country groups (`CountryPolicy::eu27()`)
  - the locale allowlist
  - Reply-To
  - the per-solve budget for PoW (`admit_proof`)
  - `protectedFetch` in the browser

### Security fixes

These bugs affect 0.4.0 and 0.4.1. Upgrade before you rotate storage keys or
use disable/enable in production.

- **Duplicate accounts during storage-key rotation.** First, a sign-up ran on a
  node with the new key. Then a login ran on a node that still used the old
  key. This created a second account for the same email. Sign-up now claims
  the email row under both keys. (`spec/tla/KeyRotation.tla`, finding ROT-F1.)
- **A re-enabled user could get an old session back** when host clocks
  disagree. `enable_user` now revokes every live session before it re-enables.
  (`spec/tla/Session.tla`, finding SES-F1.)
- **Concurrent admin actions were last-write-wins.** A delayed enable could
  undo a later disable and revive a session whose revocation failed. A disable
  now always writes and bumps the profile version. An enable is conditional on
  the version it read. An enable that loses a race returns
  `AdminError::Conflict`. (`spec/tla/AdminRace.tla`, finding ADM-F1.)
- **Keyed-lookup framing:** a NUL byte in a domain or prefix could make two
  distinct inputs frame identically. The library now refuses a NUL byte there.
- **A previous storage key equal to the current one** made every sign-up fail
  against DynamoDB. The cause was two writes to one item in a transaction. The
  library now ignores such a key. (0.5.0 development introduced and fixed this
  bug. 0.4 does not have it.)

### ⚠ BREAKING CHANGES

* **service:** landing outcomes and flow-state answers carry the masked account by default.
* MagicLinkServiceError and MagicLinkHttpError gain an OutboxUnavailable variant.
* **admin:** AuthAdminRepository::set_user_disabled_audited takes expected_version: Option<u64> (None for a disable, Some for an enable), UserSummary has admin_version, and AdminError has a Conflict variant.
* CountryPolicy::pin returns Option<&str>.
* **pow:** ProofRejection::BudgetExhausted renders 401 + DD-PoW instead of 503.
* **admin:** disable_user on an already-disabled user writes an audit event and bumps admin_version; DisableUser no longer requires the user to be enabled at the storage layer.
* MagicLinkUnavailable now renders the generic 400 body, and reason() labels changed to namespaced values.
* **service:** RequestMagicLinkOutcome is an enum, not a unit struct.
* **axum:** Internal and Unavailable are 503, 415/413 shape errors are 400, MagicLinkHttpError::Forbidden is gone, and session rejections carry WWW-Authenticate: DD-Session.
* **pow:** PoW rejections are 401 + DD-PoW instead of the app's 403, and faults 503 instead of 500.
* **service:** RateLimiter implementations must add check_lifetime_limit.
* **service:** `MagicLinkEmail` has a new `locale` field and `MagicLinkRequestJson` a new `locale` field.
* **core:** `NormalizedEmail::parse` is now `from_normalized` and refuses non-normalized input; requests are normalized, so addresses that differed only by case are one identity. Start from an empty table.
* **service:** ids changed form. Stored 0.4 users, sessions and audit events, and every live session cookie (its body carries the session id), no longer parse: start from an empty table; all sessions end.
* cookie config constructors and the `secure()` getter are renamed, and the secret document field `aws_storage_hmac_b64` is now `storage_hmac_b64`; documents with the old name no longer load.
* **aws:** a secret document with the same value in two key fields no longer loads.
* **token-core:** every KeyPurpose implementation declares LARGEST_BODY_BYTES (0 disables the check).
* **aws:** the auth secret document requires pow_challenge_secret_b64 and pow_proof_cookie_root_b64, and its kid must be at most 12 bytes. LoadedAuthSecrets has new fields. Existing secret documents must be rewritten; there is no migration (pre-1.0, no migration tooling).

### Features

* **admin:** conditional admin writes; a lost race is AdminError::Conflict ([edfb88d](https://github.com/DataDeft/datadeft-auth/commit/edfb88d6034343ee9a9ef719f4cea32bae8de17c))
* **aws:** inclusive re-enable cutoff, so an immediate re-login works ([6c8bfe7](https://github.com/DataDeft/datadeft-auth/commit/6c8bfe71896712723cec2320d7854f4629779b3a))
* **aws:** PoW keys in the auth secret document ([b23ffff](https://github.com/DataDeft/datadeft-auth/commit/b23ffff962659c7c9f2d8c67052e073b4cd78678))
* **aws:** refuse one value in two secret-document key fields ([b6e78f7](https://github.com/DataDeft/datadeft-auth/commit/b6e78f78646543b041ee9a6fd34ed1e9d0a4dbe6))
* **axum:** flow state refuses a request without Sec-Fetch-Site ([624767f](https://github.com/DataDeft/datadeft-auth/commit/624767f49bec535e7e5339bf79285344b985a139))
* **axum:** one response contract: 400 shape, 401 DD-Session, constant 503 ([e7f48fa](https://github.com/DataDeft/datadeft-auth/commit/e7f48fa1bd87c0c08d1fd4327dd2bbba36cf284c))
* **axum:** redirect landing mode with a read-only flow-state route ([03de3b6](https://github.com/DataDeft/datadeft-auth/commit/03de3b6d9365842ee4e9bd4e252340a5e62d0e7b))
* **axum:** SessionAuthRejection exposes its kind and clear-cookie header ([bfd967f](https://github.com/DataDeft/datadeft-auth/commit/bfd967fb707b85db09de42b78091884a4348c944))
* CeleraTax validation feedback for 0.5.0 ([eba5088](https://github.com/DataDeft/datadeft-auth/commit/eba5088df84a14e62134f46940b7f807a0c980d5))
* cookie constructors say Secure, storage_hmac_b64, disable_user docs ([82f0a31](https://github.com/DataDeft/datadeft-auth/commit/82f0a315f46da8540e1662cbf0b4d7d320459a4a))
* **core:** the library normalizes email (trim + ASCII lowercase) ([ffec234](https://github.com/DataDeft/datadeft-auth/commit/ffec23422638fddbb3baa0664fea2b81c76130bc))
* **example:** redirect landing mode end to end; quickstart shows both modes ([02c9d7a](https://github.com/DataDeft/datadeft-auth/commit/02c9d7adb7c9b46b27fb3bc16f74158c35f6f392))
* **pow:** per-solve PoW budget and the 401 DD-PoW / 503 response contract ([33990aa](https://github.com/DataDeft/datadeft-auth/commit/33990aabe343d8ec1fd74dcad0c4cd235ef91ac9))
* **protect-client:** protectedFetch follows the response contract ([03ceccb](https://github.com/DataDeft/datadeft-auth/commit/03ceccb9b0a2d5c9da654cb109f320dcc6934298))
* **service:** country groups for session pinning (EU-27 built in) ([a974dd0](https://github.com/DataDeft/datadeft-auth/commit/a974dd07dcd69e6686f7773312fd88d49630e97a))
* **service:** email locale from an allowlist, Reply-To in the SES config ([653beb1](https://github.com/DataDeft/datadeft-auth/commit/653beb1816215c69a1ab71f51b65f8aef0399c50))
* **service:** hyphen ids (usr-, sid-, aid-, evt-, sess-) ([950e338](https://github.com/DataDeft/datadeft-auth/commit/950e33811ac20c9f0c39e540a510964addfda2fd))
* **service:** mask the account on confirm pages and flow state ([bb940ad](https://github.com/DataDeft/datadeft-auth/commit/bb940ad9de77d92e7d492dacaffed47b09a7e668))
* **service:** RateLimiter::check_lifetime_limit, a budget that never refills ([f73b868](https://github.com/DataDeft/datadeft-auth/commit/f73b868adadf7fcbd72df11dd39bebdefa22fdfb))
* **service:** request outcome says Sent or Throttled(bucket), internally ([8cea62b](https://github.com/DataDeft/datadeft-auth/commit/8cea62bd1919c38b1dbf20b6fa69b4243a6d7548))
* **token-core:** KeyPurpose::LARGEST_BODY_BYTES is required ([66c57bc](https://github.com/DataDeft/datadeft-auth/commit/66c57bcd672c9201af4f360dd6c7d13582a321d9))
* **token-core:** public strict cookie selector shared by both Axum crates ([229f526](https://github.com/DataDeft/datadeft-auth/commit/229f5264a457d8b16577c70bb7821ab2783172ed))


### Bug Fixes

* **admin:** disables are unconditional and fence concurrent enables; only enables are version-fenced ([9778517](https://github.com/DataDeft/datadeft-auth/commit/977851740a5958d142ec5267a22573b06a8f12bd), [a5aca66](https://github.com/DataDeft/datadeft-auth/commit/a5aca66e837e1a07a6529dde1fb1b0e3497d086f))
* **admin:** enable_user revokes live sessions before re-enabling ([df18d26](https://github.com/DataDeft/datadeft-auth/commit/df18d260262a069ea5b7d367dacc0e20b513586c))
* **aws:** claim the previous-key email row when creating a user ([6e95cb3](https://github.com/DataDeft/datadeft-auth/commit/6e95cb3a960a7f7892d71dd7313ba52ad0ca5437))
* **magic-link-core:** reject NUL in lookup HMAC domain and prefix ([afb4685](https://github.com/DataDeft/datadeft-auth/commit/afb46854dcecc3c9591dde781bd6e542792c9bcd))
* **pow:** a used-up per-solve budget answers 401 + DD-PoW, not 503 ([543ce8d](https://github.com/DataDeft/datadeft-auth/commit/543ce8d97e619b6d77a3df019d7efacec17e8cbb))
* pre-release review findings on budgets, country pinning and limits ([b09ce85](https://github.com/DataDeft/datadeft-auth/commit/b09ce8504a53e0e3973f93d3db289b91499a0320))
* pre-release review findings on landing cookie, client and hygiene ([d4114b5](https://github.com/DataDeft/datadeft-auth/commit/d4114b5f58cffbd98d58a83c01d4a0419f5e6e15))
* review findings on the 0.5.0 rework ([b2ebbc6](https://github.com/DataDeft/datadeft-auth/commit/b2ebbc62342da8ba7477d14fe273f2a0252d3a27))
* second-pass review findings on country tags, paths and spec coverage ([5561948](https://github.com/DataDeft/datadeft-auth/commit/55619489bd87dab19d676e63bb891f31464b0924))

## [0.4.1](https://github.com/DataDeft/datadeft-auth/compare/v0.4.0...v0.4.1) (2026-10-09)


### Bug Fixes

* **pow-axum:** resolve MAX_CLOCK_SKEW_SECS doc link; fail docs on warnings ([3de3104](https://github.com/DataDeft/datadeft-auth/commit/3de3104d27d5d8b21da1cb68ac01702c82fb018c))

## [0.4.0](https://github.com/DataDeft/datadeft-auth/compare/v0.3.0...v0.4.0) (2026-10-09)


### ⚠ BREAKING CHANGES

* **admin:** SessionRepository::is_user_active is replaced by is_session_owner_active(user_id, session_created_at_unix).
* **service:** SessionRepository implementors must add is_user_active.
* **pow:** PowError::MaxAgeTooLarge is renamed InvalidMaxAge and also covers zero.
* max ages above these ceilings are now errors.
* PowPolicy::with_clock_skew_secs now returns Result<PowPolicy, PowPolicyError>; PowError and PowPolicyError gain a variant.
* **magic-link:** these six types no longer implement PartialEq/Eq.
* **token-core:** read Verified fields through the new getters.
* **aws:** MagicLinkFlowService has a new field, previous_lookup_hmac_key (use None when not rotating), and LoadedAuthSecrets has two new public fields.

### Features

* **aws:** DynamoDB admin API with an append-only audit trail ([f4cdf79](https://github.com/DataDeft/datadeft-auth/commit/f4cdf79b9a0e35b3a77337380f246da48c519cb1))
* **service:** admin API for users, sessions, and an audit trail ([9a74f2c](https://github.com/DataDeft/datadeft-auth/commit/9a74f2cfeda0e95e03339e5809c2d2cef0e85862))
* **service:** explicit sliding session refresh ([72b4d8d](https://github.com/DataDeft/datadeft-auth/commit/72b4d8d10d94ccadb4d3756e048dea94e1be3d32))
* **service:** reject sessions of disabled users on every request ([6513289](https://github.com/DataDeft/datadeft-auth/commit/651328942ea9d4fcb9df90e7123385645fbe3b29))


### Bug Fixes

* **admin:** make disable retry-safe and enable never restore old sessions ([7fcdc09](https://github.com/DataDeft/datadeft-auth/commit/7fcdc09f88245b2a73e1afb5474c4082f84c0260))
* **admin:** revoke only active sessions; strict re-enable watermark ([6b77300](https://github.com/DataDeft/datadeft-auth/commit/6b77300196da32f94499601a0bc3e9def5d10d70))
* **aws:** keep session rows for the audit trail ([f31e11b](https://github.com/DataDeft/datadeft-auth/commit/f31e11b745a23fff4c8dba2c140987d2edcfd7d0))
* **aws:** support rotating the storage and lookup HMAC keys ([dce7fbd](https://github.com/DataDeft/datadeft-auth/commit/dce7fbd47297b1fcfda98ac31a73caa8100b6543))
* **axum:** skip malformed foreign cookies instead of failing auth ([fa07c39](https://github.com/DataDeft/datadeft-auth/commit/fa07c397513cc141a9433ca53e35c2ea4884a80d))
* **axum:** use strict-origin referrer so confirmation POSTs carry Origin ([460b39d](https://github.com/DataDeft/datadeft-auth/commit/460b39d748f0f111e0d59ea47d5f6c4d02e09485))
* cap configurable clock skew at 300 seconds ([24101bb](https://github.com/DataDeft/datadeft-auth/commit/24101bb2e3f326e652f423621435296d6fc58d35))
* cap cookie and PoW challenge max age ([425f71b](https://github.com/DataDeft/datadeft-auth/commit/425f71b463de0cf7aac06584f277c34274fdc030))
* **magic-link:** remove non-constant-time equality from secret types ([c7cd501](https://github.com/DataDeft/datadeft-auth/commit/c7cd501573442c7e1102366de488f0d3e79f8d66))
* **pow:** reject a zero challenge max age in the core verifier ([86fe461](https://github.com/DataDeft/datadeft-auth/commit/86fe4617532ed2ed7f22958f1672198111e4d963))
* **protect-client:** typed errors for non-JSON challenges; no body echo ([225caa3](https://github.com/DataDeft/datadeft-auth/commit/225caa336c098a8d0387a2462999b70f9a7dc87b))
* **protect-client:** validate challenges; clamp workerCount to 1..=8 ([ce25eae](https://github.com/DataDeft/datadeft-auth/commit/ce25eae6e3b61badc200a8f1fe89452b8ee421bb))
* **service:** refresh only a fresh validation; harden example ([27fbe0a](https://github.com/DataDeft/datadeft-auth/commit/27fbe0a7636896a4e9dad3ce17213c77b5ffce00))
* **token-core:** make branca::Verified fields private ([7110f7c](https://github.com/DataDeft/datadeft-auth/commit/7110f7c73c79621e70b1c0da807c543e912e212b))

## [0.3.0](https://github.com/DataDeft/datadeft-auth/compare/v0.2.0...v0.3.0) (2026-10-08)

First registry release (crates.io and npm). Breaking for PoW callers that read
the solve-timing value.

### Changed

- **Solve-timing delta is `Option<u64>`** (breaking).
  `Verified::mint_to_verify_ms` and `PowAdmission::mint_to_verify_ms` are now
  `Option<u64>`, and `verify_pow_solution`'s `classify_solve` closure takes
  `Option<u64>`. The value is `None` when the challenge `tim` is ahead of the
  verifying clock (accepted within the configured clock-skew tolerance).
  Previously it was clamped to `0`, which reads as the fastest possible solve
  and could falsely flag honest clients when instance clocks disagree.
  Existing `|_| None` classifiers compile unchanged; classifiers that read the
  value must handle `None` and never treat it as fast.
- The solve-timing trust argument (`docs/security.md`) now states the
  cross-instance clock assumption behind fast-floor gating, and
  `docs/migration-v0.2.0.md` documents the rolling-upgrade constraint for v2
  proof cookies (return a class byte only once every node runs v0.2.0+).
- Rename the seven Rust crates from `dd-*` to `datadeft-*`, including Rust
  import paths and source directories. Registry installs use version `0.3`.
- Prepare crates.io metadata, versioned path dependencies, READMEs, and MIT
  license texts.
- Declare and verify Rust 1.88, matching the `time` dependency requirement.
- Package the browser client as `@datadeft/protect-client` with ESM and `.d.ts`
  exports for the main module and `./worker`. Workers now start as ES modules.
  No runtime dependencies or install scripts; Bun workspace and packed-consumer
  checks replace TypeScript source distribution.

### Added

- Explicit clock-skew variants for PoW and cookie verification/minting plus
  `PowPolicy::with_clock_skew_secs`. Existing calls keep the 60-second default;
  deployments can select a stricter bound such as 30 seconds, or zero.
- Release-please PRs and tagged releases using crates.io/npm OIDC publishing,
  with verification, an opt-in repository variable, and an approval environment.
- Consumer upgrade notes in [integration.md](docs/integration.md) and a
  [maintainer release runbook](docs/releasing.md), including first-publish
  bootstrap and npm provenance prerequisites.

Wire formats, cookie names, cryptographic domains, and expiry bounds are unchanged.

## [0.2.0] - 2026-08-03

Solve-timing release. Breaking for `dd-pow-core` / `dd-pow-axum` callers;
wire-compatible with deployed challenges, proof cookies, and the shipped
browser client.

### Changed

- **PoW clock is milliseconds** (breaking). `mint_challenge`,
  `verify_solution`, `mint_pow_challenge`, and `verify_pow_solution` now take
  a `UnixMillis` newtype instead of seconds/RFC3339 strings; the unit change
  is a compile error, never a silent ×1000. Mint formats `tim` itself,
  RFC3339 with millisecond precision (whole seconds still format
  fraction-free, so previously minted challenges and all goldens are
  unchanged). Freshness checks are now millisecond-exact.
- **Proof-cookie body budget** (`PowProofCookie::MAX_BODY_BYTES`) is 65, up
  from 64, so the one-byte-larger v2 body keeps the established 12-byte kid
  budget.

### Added

- **Solve-timing signal.** `Verified::mint_to_verify_ms` and
  `PowAdmission::mint_to_verify_ms` (the new return type of
  `verify_pow_solution`, carrying the `Set-Cookie` header) expose the
  server-derived mint→verify delta. `tim` is HMAC-bound, so the delta is
  inflatable but not deflatable: an implausibly fast solve is definitive
  native-solver evidence. Soft signal only — for risk tagging, histograms, and
  difficulty tuning, never hard blocking. Documented in `docs/security.md`,
  "Solve-timing signal".
- **Proof-cookie v2 body with an opaque solve-class byte.**
  `mint_pow_proof_cookie` takes `Option<u8>`: `None` mints the v1 body
  (byte-identical to 0.1.x cookies), `Some` mints the versioned v2 body
  carrying one app-defined byte inside the encrypted payload.
  `VerifiedPowProof::solve_class()` returns it; v1 cookies verify unchanged
  and report `None`. `verify_pow_solution` exposes this as a
  `classify_solve: FnOnce(u64) -> Option<u8>` hook mapping the delta to the
  stamped byte. The library assigns the byte no meaning: quantization and
  policy stay in the app.

## [0.1.1] - 2026-08-02

Housekeeping patch. No behavioral change to any crate: the two source edits are
lint-driven refactors that preserve behavior.

### Changed

- **CI is one mise-driven job.** `ci.yml` collapses to checkout, toolchain,
  cache, and `mise run verify`, so local and CI run the same gate. The root
  config now lives at `mise.toml`, and `scripts/api-guard.ts` fails the build if
  a hidden `.mise.toml` reappears. Shell guards and the awk API checks are gone.
- Behavior-preserving clippy refactors in `dd-pow-core` (`ops.rs`) and
  `dd-magic-link-aws` (`window.rs`) to satisfy stable 1.97.

### Documentation

- Add `docs/integration.md`, a consumer entry point for implementation agents.
- Mark modeled claims as covered in `docs/formal-methods.md`, and freeze the
  MVP status at the release in `docs/onboarding.md`.

## [0.1.0] - 2026-08-02

First tagged release.

### Added

- **Magic-link passwordless authentication.** Scanner-safe flow: a
  side-effect-free landing `GET` mints a short-lived confirm cookie, and a
  same-origin confirmation `POST` consumes a single-use token and issues the
  session. Atomic authentication commit for the DynamoDB adapter.
- **Encrypted cookies** (`dd-auth-token-core`): Branca / XChaCha20-Poly1305 with
  an HKDF-SHA256 keyring, purpose separation, base62 codec, and two-clock
  session freshness (idle plus absolute). Cookies: `dd_session` (session) and
  `dd_auth_confirm` (confirmation flow).
- **Proof-of-work admission.** `dd-pow-core` provides pure challenge
  mint/verify and the `dd_pow` proof-cookie codec. `dd-pow-axum` provides
  headless `pow/create` and `pow/validate` glue. Proof-cookie lifetime is
  configurable (3 h default, 24 h ceiling) and stateless (reusable within its
  lifetime).
- **`dd-protect-client`**: a zero-dependency TypeScript browser client that
  solves challenges in Web Workers, matching the `dd-pow-core` wire contract
  byte for byte. Shipped as TypeScript source.
- **Axum integration** (`dd-magic-link-axum`): headless landing/confirmation
  handlers, validated cookie configuration, and scanner-safe security headers.
- **AWS adapters** (`dd-magic-link-aws`, `aws` feature): DynamoDB single-table
  store and an SES outbox, plus in-memory fakes for tests.
- **Session country pinning**: an opportunistic lock derived from a configurable
  trusted-edge header, fail-closed on a locked session with no signal.
- A runnable example at `examples/axum-magic-link`.

### Security

- Raw magic-link tokens, selectors, and verifiers are never stored. Storage
  keeps keyed HMAC lookup material and verifier hashes only.
- The normalized email is stored at rest in readable form, protected by
  DynamoDB encryption at rest (KMS) and least-privilege IAM. No application-layer
  field encryption.
- Purpose-separated keys per cookie kind. A value minted for one purpose cannot
  validate as another, even under the same root secret.
- No refresh token by design. A session lives within its idle and absolute TTLs.
  Re-authentication is a fresh magic link.

### Notes

- **Distribution:** crates are `publish = false`. Consume them by a pinned path
  or Git revision (or the `v0.1.0` tag).
- **Deployment defaults:** inline SES delivery is accepted (MVP-006), and the
  normalized email is stored readable under KMS/IAM (MVP-007). Both seams remain
  configurable per deployment.
- **Dependency traits** require `Send` futures and use static dispatch only. The
  library does not support `dyn` trait objects.
- **Not yet included:** published crates on a registry (MVP-004) and
  country-aware PoW difficulty policy (MVP-013).
