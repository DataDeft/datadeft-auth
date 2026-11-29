# Rust / Elixir 0.8 contract inventory

This is an index of the public workflows and shared formats in the
[approved scope](../../docs/elixir-0.8-plan.md), not a second protocol spec.
Rust 0.7 is the reference, including the explicitly approved logout change in
PR #45. Follow the linked code for exact validation and the
[security rules](../../docs/security.md) for deployment policy. A mapped
workflow is not, by itself, evidence of end-to-end parity.

## Workflows and evidence

| Workflow | Rust reference → Elixir surface | Evidence and boundary |
| --- | --- | --- |
| Identity, request and delivery | [`NormalizedEmail`](../../crates/datadeft-magic-link-core/src/email.rs), [`MagicLinkRequestService`](../../crates/datadeft-magic-link-service/src/service/request.rs) → [`Email` and `Request`](../../hex/datadeft_auth/REQUEST-SERVICE.md) | Shared identity vectors; request unit tests cover consent, keyed email/window quotas, allowlisted locale and persistence before delivery. Locale is not stored. Sent and suppressed requests have one public response. |
| Scanner-safe landing and state | [`MagicLinkFlowService`](../../crates/datadeft-magic-link-service/src/service/flow.rs), [`redirect_mode`](../../crates/datadeft-magic-link-axum/src/redirect_mode.rs) → [`Flow.land/2` and `read_state/2`](../../hex/datadeft_auth/FLOW-SERVICE.md) | Keyed selector limit and dummy work on miss; landing issues temporary state but no session. State reads are same-origin and do not consume. Service/DynamoDB tests and standalone Chromium cover this; cross-server browser handoff remains. |
| Confirmation and identity claim | [`service/commit`](../../crates/datadeft-magic-link-service/src/service/commit.rs), [`DynamoDB authentication`](../../crates/datadeft-magic-link-aws/src/dynamodb/authentication.rs) → [`Flow.confirm/4` and `commit_magic_link_authentication/2`](../../hex/datadeft_auth/FLOW-SERVICE.md) | One transaction binds unexpired challenge, consent/identity, session and index. Mixed tests cover a single winner on one link; distinct links competing for the same email converge on one identity and the losing link remains re-plannable. |
| Session issue, read, refresh and logout | [`session`](../../crates/datadeft-magic-link-service/src/session.rs), [`DynamoDB sessions`](../../crates/datadeft-magic-link-aws/src/dynamodb/sessions.rs) → [`SessionCookie` and `Session`](../../hex/datadeft_auth/SESSION-SERVICE.md) | Both runtimes open each other's cookies and read/revoke the same stored sessions. Protected reads require a live enabled owner and valid watermark. [Country policy](../../crates/datadeft-magic-link-service/src/country.rs) pins exact/EU27/custom groups from a trusted edge. Refresh keeps original issue time, ID and country. Logout ignores idle/country only, and clears after revoke; repository-confirmed missing/already revoked is success, not an outage. |
| Administration | [`AuthAdminService`](../../crates/datadeft-magic-link-service/src/admin/service.rs), [`DynamoDB admin`](../../crates/datadeft-magic-link-aws/src/dynamodb/admin.rs) → [`Admin` service and repository](../../hex/datadeft_auth/ADMIN-PARITY.md) | Authoritative account queries, session/audit pagination, single/bulk revoke, disable and re-enable. DynamoDB Local covers atomic state+audit, partial revocation failure, stale-enable fencing and login racing disable. App authorizes operators; no library admin routes. |
| Rotation and rekey | [`KeyRing`](../../crates/datadeft-auth-token-core/src/keyring.rs), [`DynamoDB rotation`](../../crates/datadeft-magic-link-aws/src/dynamodb/rotation.rs) → [`Token.Keyring` and storage-key rotation](../../hex/datadeft_auth/USAGE.md) | Active/verify-only keys, previous lookup/session storage keys, previous PoW secret, and email migration/rekey have focused tests. Pending: a full mixed-runtime browser/rolling-rotation scenario. |
| PoW challenge, solve and admission | [`pow-core ops`](../../crates/datadeft-pow-core/src/ops.rs), [`admit_proof`](../../crates/datadeft-pow-axum/src/admission.rs) → [`PoW.Challenge`, `Flow`, `ProofCookie` and `Plug`](../../hex/datadeft_auth/POW-INTEGRATION.md) | Bidirectional challenge/solution and v1/v2 proof exchange. DynamoDB verifies one budget across nodes, exhausted proofs fail closed, and reissuing a solve or rotating the storage key does not refill it. A proof does not authorize a session. Chromium currently proves the shared browser client on Bandit only. |
| HTTP policy and cookies | [`magic-link-axum`](../../crates/datadeft-magic-link-axum/src/lib.rs), [`pow-axum`](../../crates/datadeft-pow-axum/src/lib.rs) → [optional Plug helpers](../../hex/datadeft_auth/PLUG-INTEGRATION.md) | App mounts routes and sets canonical origin, trusted edge inputs and its own protected-page CSP. Bounded/duplicate-safe parsing, exact-origin POST, clean redirects, cookie clearing and generic refusals are covered locally. The shared [response contract](../../docs/security.md#http-response-contract) is `400` shape errors, `401` with `DD-PoW` or `DD-Session`, and a single no-store `503`. |
| AWS and external IO | [`datadeft-magic-link-aws`](../../crates/datadeft-magic-link-aws/src/lib.rs) → [`AWS.DynamoDB`, `SES` and `SecretsManager`](../../hex/datadeft_auth/AWS-INTEGRATION.md) | Signed DynamoDB wire builder/decoder run against Local over injected transport; SES v2 and secret resolution have injected-transport coverage. Those are not live IAM, TLS or delivery acceptance. The application supplies refreshable credentials and rendering. |

## Wire and key contracts

- **Magic link and identity:** `mlv1.<32 lowercase hex>.<64 lowercase hex>`;
  selector and verifier use independent draws. Identity is an exact match of
  validated, trimmed, ASCII-lowercased email, not provider alias folding. The
  [lookup HMAC contract](../../crates/datadeft-magic-link-core/src/hmac_lookup.rs)
  separates selector (`mlh_`), verifier (`mlv_`) and email binding (`emh_`)
  under the flow lookup key, separate from the
  [adapter storage key domain](../../crates/datadeft-magic-link-aws/src/hmac_key.rs).
- **Branca and keyrings:** canonical integer Base62 alphabet `0-9A-Za-z`;
  reject leading `0` in a token. A Branca frame authenticates `0xBA`, a
  big-endian `u32` timestamp and a 24-byte nonce as its header with
  XChaCha20-Poly1305. Bound value is `v1.<kid>.<branca>`; plaintext carries
  version, original issue time, length-prefixed purpose and exact key ID,
  then the purpose body. HKDF-SHA256 uses purpose domain plus a zero byte and
  key ID as info. See the [Rust frame](../../crates/datadeft-auth-token-core/src/cookie/payload.rs),
  [Branca vectors](../../crates/datadeft-auth-token-core/tests/fixtures/branca_test.json)
  and [bidirectional cookie gate](../../hex/datadeft_auth/test/compatibility/cookie_test.exs).
- **Bodies:** [confirm](../../crates/datadeft-magic-link-core/src/confirm_cookie.rs)
  binds selector, verifier proof, exact account, independent confirmation nonce
  and expiry. [Session](../../crates/datadeft-magic-link-service/src/session_body.rs)
  carries the canonical session ID and optional pinned country.
  [PoW proof](../../crates/datadeft-pow-core/src/proof_cookie.rs) carries
  the 32-byte solve ID; body v2 adds one app-defined class byte. Cookie body
  versions do not change the outer envelope. Default cookie names are
  `dd_auth_confirm`, `dd_session` and `dd_pow`; the Plug helpers use those
  names, not Rust Axum's optional custom auth-cookie names. Apps may build a
  custom adapter using the lower-level service APIs.
- **PoW wire:** challenge `chg`, `dif`, `tim`, `tag`; answer adds `sol`, `non`.
  `chg` is lowercase hex BLAKE3 over `Time=<RFC3339>:Nonce=<lowerhex>`;
  HMAC-SHA256 authenticates the framed challenge under `pow-tag-v1`. Work
  is SHA-256 of `chg || non` with the required leading hex zeroes. The public
  solve identity is lowercase hex BLAKE3 of `chg`, independent of the proof
  cookie nonce. See the [reference operations](../../crates/datadeft-pow-core/src/ops.rs)
  and [bidirectional PoW gate](../../hex/datadeft_auth/test/compatibility/pow_test.exs).
- **AWS configuration:** [auth secret document and rotation](../../docs/security.md#auth-secret-document)
  define purpose-separated roots, `kid`, mint/verify windows and same-secret
  `AWSCURRENT` / optional `AWSPREVIOUS` handling. SES transport uses the app's
  sender, templates and optional Reply-To, never request-supplied Reply-To.

## Shared DynamoDB table

Both sides use string `pk` and `sk`, existing attribute names and conditional
operations, not a second table or GSI. Epochs are integer Unix seconds.

| `pk` | `sk` | Shape and lifetime |
| --- | --- | --- |
| `ML#mlh_<digest>` | `CHALLENGE` | `magic_link`: normalized email, verifier hash, consent/version snapshot, absolute expiry, optional consumed time. TTL is expiry plus cleanup grace, not a validity check. |
| `USERID#<id>` | `PROFILE` | Authoritative `user_profile`: normalized email, ID, consent/version snapshot, disabled state, optional admin version, disable metadata and session watermark. No TTL. |
| `USER#emh_<digest>` | `PROFILE` | `user_email_lookup`: maps to the authoritative ID and exact normalized email. Previous-key fallback is on absence, not on corrupt rows. No TTL. |
| `SESSION#sih_<digest>` | `SESSION` | Authoritative `session`: owner, normalized email, creation/expiry, optional revocation time and actor. No TTL; reads enforce expiry and revocation. |
| `USER#<id>` | `SESSION#<created>#sih_<digest>` | Permanent `user_session_index`, not a session authorization record. No TTL. |
| `RL#rlh_<digest>` | `COUNTER` | Keyed fixed window, counted atomically; window end plus cleanup grace TTL. Key input contains the window index. |
| `RL#lt_<digest>` | `COUNTER` | Rotation-independent lifetime counter; first admission fixes expiry, TTL adds cleanup grace. For PoW, input is `pow:budget:<tid>` and contains no personal data. |
| `AUDIT#<id>` | `EVENT#<20-digit epoch>#evt-<32 lowercase hex>` | Append-only `admin_event`: action, user, actor, time, optional reason/session handle. No TTL. |

[Authentication transaction](../../crates/datadeft-magic-link-aws/src/dynamodb/authentication.rs)
order is challenge, session, index, then user checks/claims; the attempt ID is
only a request idempotency token. The
[admin transaction](../../crates/datadeft-magic-link-aws/src/dynamodb/admin.rs)
order is state update then audit insert. Cancellation reasons are positional;
an audit collision is not a successful revoke. Re-enable completes revocation
before applying the watermark under the original admin-version fence. See the
[mixed race harness](../../crates/datadeft-magic-link-aws/tests/support/elixir_races.rs)
and [Elixir mixed suite](../../hex/datadeft_auth/test/compatibility/dynamodb_test.exs).

## Acceptance still open

- A real browser handoff across Axum and Bandit in both directions, including
  scanner-safe state, shared PoW admission, rolling keys, refusal behavior and
  revocation observed by both backends. Per-layer tests are not this proof.
- Maintainer-owned live AWS validation with synthetic data, including regional
  endpoints, IAM/TLS/session credentials, SES delivery and Secrets Manager
  rotation. DynamoDB Local is not a substitute.
- Independent security/API review and final verification of the candidate to
  be marked ready. See [release readiness](../../hex/datadeft_auth/RELEASE-READINESS.md).
