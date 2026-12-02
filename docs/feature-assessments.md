# Feature assessments

This applies the [feature-justification lens](feature-justification.md) to
proposed work that is not yet approved. Recommendations are not approvals,
implementation claims, or promises to ship. Unverified deployment assumptions
and product decisions remain open. Shipped and retired proposals are removed;
git history keeps them.

## Localized confirmation pages (V06-003)

- **Problem:** The existing Axum example resolves English/Hungarian email
  language, but its static confirmation page was English-only. The confirmation
  instructions should be understandable in the selected language.
- **Existing support:** `LocaleAllowlist`, `MagicLinkEmail::locale`, renderer-owned
  URLs and per-route `with_redirect_landing` already supply the necessary pieces.
- **Gap:** Example wiring and translated page/status text, not an absent library
  capability. Confirm the consuming application's actual language requirements.
- **Smallest solution:** Fixed localized routes and pages in the example, using
  existing APIs. No locale persistence, authenticated claim or new library API.
- **Cost:** Maintaining translations, route mappings and example tests. No storage
  migration or authentication-policy change.
- **Proof:** English, Hungarian, default and unknown-locale router flows; identical
  valid/invalid-link redirect status and Location; no token exposure; unchanged
  same-origin POST, no-store and frame protections. Consumer validates wording.

**Recommendation:** Keep the narrow example/docs integration, subject to consumer
UX approval. Do not expand it into a new locale mechanism.

## Account erasure (V06-001)

- **Problem:** Disabling an account retains identifying data and prevents the
  same email from signing up again. The draft cites a consuming-app erasure need;
  the required deletion/retention contract still needs owner confirmation.
- **Existing support:** Disable/revoke/admin transactions and an erasure formal
  model exist. Disabling is not erasure; a model is not an implementation.
- **Gap:** No approved end-to-end erasure workflow with explicit retention rules.
- **Smallest solution:** Define those rules, then add one audited erasure workflow
  using existing transactions and a retry-safe revocation step.
- **Cost:** Irreversible data changes, concurrency handling, adapter/service APIs,
  audit/privacy tradeoffs and updates to retention documentation.
- **Proof:** Repeated erasure, concurrent login, stale links, anonymized listings,
  re-signup as a new user, DynamoDB Local and model replay. Legal compliance is
  not established by tests alone.

**Recommendation:** Conditional priority; approve the product/retention contract
before implementation. A roadmap's "Must" label is not that approval.

## Finer internal failure reasons (V06-004)

- **Problem:** Operators may need to distinguish failure causes without exposing
  them publicly. No specific unanswered operational question is documented yet.
- **Existing support:** Typed errors, `reason()` labels and request throttle
  outcomes already provide diagnostics; sensitive failures share public responses.
- **Gap:** Must identify the exact missing diagnostic before adding more variants.
- **Smallest solution:** First use current labels; add only a demonstrated missing
  internal reason, not a new public failure taxonomy.
- **Cost:** Propagation and matching changes, more metrics labels, possible API
  compatibility impact and accidental information-disclosure risk.
- **Proof:** Tests distinguish the intended internal cause while public status,
  headers and body remain byte-identical and labels contain no sensitive values.

**Recommendation:** Defer until an operational gap is demonstrated.

## Token-safe logging probe (V06-006)

- **Problem:** A future tracing change could disclose bearer material even while
  functional auth tests pass. This is a concrete preventive security test need.
- **Existing support:** Redacted types, fixed reason labels and router tests exist;
  they do not establish that every captured logging path remains token-safe.
- **Gap:** End-to-end assertions over actual emitted logs.
- **Smallest solution:** An isolated test process capturing the example's tracing
  output during success and refusal flows, using synthetic data. Reuse a supplied
  consuming-app probe only after inspecting it.
- **Cost:** Test/fixture maintenance and capture isolation; no production telemetry
  subsystem or new runtime logging requirement.
- **Proof:** Assert no fixture tokens, cookies or other sensitive fields appear;
  demonstrate that a deliberately leaking test fixture makes the probe fail.

**Recommendation:** Keep as narrowly scoped test hardening, not a runtime feature.

## Fuzzing in CI (part of V06-007)

- **Problem:** Manual fuzz targets can stop building or stop being exercised.
- **Existing support:** `mise run fuzz` already runs each target for a bounded
  manual campaign. Ordinary verification does not run that campaign.
- **Gap:** Automated harness health and a recurring, affordable campaign.
- **Smallest solution:** First add a build/smoke gate; propose a bounded scheduled
  campaign separately if its cost and ownership are accepted.
- **Cost:** Nightly/toolchain maintenance, compute, corpus storage and triage.
- **Proof:** A broken harness fails the gate; seeded regressions reproduce; time
  and artifact bounds are enforced.

**Recommendation:** Approve an explicit CI budget before implementation; no long
campaign on every PR by default.

## Branch protection (part of V06-008)

- **Problem:** Merging without required review/checks can bypass the agreed process.
- **Existing support:** CI and PR review exist; the draft's proposed protection
  settings are not evidence of the currently configured GitHub rules.
- **Gap:** Inspect actual repository rules first. There may be nothing to add.
- **Smallest solution:** Configure only missing required checks/review rules that
  the owner approves. Do not invent a new release service.
- **Cost:** Administrative access, reviewer availability and an emergency procedure.
- **Proof:** Inspect effective rules and demonstrate an unreviewed/failing PR cannot
  merge through the normal contributor path.

**Recommendation:** Inspect first; any repository-setting change needs approval.

## Automatic registry publishing (part of V06-008)

- **Problem:** Automating publication may reduce manual release work. No current
  release bottleneck establishes that this is necessary now.
- **Existing support:** Release-please, release tasks, registry checks and a release
  runbook already exist.
- **Gap:** A demonstrated operational problem and explicit publication authorization.
- **Smallest solution:** Keep the existing release path unless that gap is confirmed.
- **Cost:** Registry permissions, environment/trust configuration, supply-chain risk
  and failure/partial-publication recovery.
- **Proof:** Approved dry run, correct artifact ordering/versioning and refusal
  without the required release/environment approval.

**Recommendation:** Defer. No publishing or credential/configuration changes are
implied by an implementation PR.
