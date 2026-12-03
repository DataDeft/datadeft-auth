---
description: Refactor Elixir source in a folder for clarity and auditability while preserving behavior.
argument-hint: "<folder>"
---

Review and refactor Elixir source recursively in `${1:-<missing>}`.
Resolve the folder against the working directory and confirm it is the
repository root or a directory beneath it. If the argument is missing, invalid,
inaccessible, or resolves outside the repository, report the blocker and stop.
Never fall back to the whole repository or follow paths outside it. Skip
generated files, dependencies, and build artifacts.

## Scope and workflow

- Read applicable repository instructions and project configuration. Inspect
  the working tree and preserve existing user changes. Read the relevant modules,
  callers, dependencies, tests, and documented contracts before editing.
- Identify interfaces, module boundaries, invariants, and failure paths.
  Establish a baseline with relevant tests and checks where practical. Record
  existing failures.
- Choose a cohesive set of changes that makes code easier to read, change, or
  audit. Inspect relevant files elsewhere in the repository for compatibility.
  Limit edits outside the requested folder to necessary compatibility changes
  and associated tests. Keep the diff focused and avoid unrelated formatting,
  dependency changes, and function moves.
- Apply the changes directly when editing tools are available. If editing is
  unavailable, report the limitation and provide an actionable patch. Leave
  clear code alone. Report defects, vulnerabilities, and architectural concerns
  separately.

## Readability decisions

- Let callers show the sequence of operations and the rules that matter.
  Extract a private helper when its name explains a cohesive rule and keeps its
  enforcement and failure handling easy to trace. In a booking flow, a call to
  `reject_overlapping_bookings/1` can name a rule hidden in an inline condition.
  Keep simple checks inline and use domain terms already familiar to callers.
- Choose straightforward Elixir control flow and consistent internal return
  conventions where they clarify the code. Keep public error and diagnostic
  contracts. Preserve meaningful typespecs, enforced keys, and explicit struct
  construction where they make field mappings and guarantees easier to audit.
  Add abstraction or move code only when it makes a concrete improvement.
- Name literals that express a protocol or domain rule. Search for equivalent
  spellings of the value. Use a consistent name for in-scope occurrences of the
  same rule. Keep independent limits independent and report matching policy
  definitions outside the edit scope. Explain non-obvious decisions in comments
  and preserve documentation of existing contracts.

## Behavior and security

Preserve public signatures, return values and types, accepted and rejected
inputs, error contracts and failure propagation, relevant operation order,
side effects, compatibility, and significant performance characteristics.
Leave a change unapplied when equivalence cannot be established with reasonable
confidence.

Preserve applicable security properties:

- Constant-time comparisons of secret material, strict and canonical encoding
  validation, duplicate-field policy, input size limits, and key length and
  format checks.
- Cryptographic purpose separation, key uniqueness, active and verify-only key
  roles, rotation and expiry semantics, and restrictions on previous-key fallback.
- Fail-closed behavior, existing authentication and authorization boundaries,
  public error normalization, redaction, and disclosure and logging limits.

Keep security-sensitive primitives unless their replacements preserve their
security guarantees. Preserve validation and trust boundaries. Do not introduce
fallback behavior or expose secrets in diagnostics, test output, or reports.

## Verification and completion

- Run the relevant project formatter, compilation, tests, and configured
  static checks. Review affected callers, edge cases, failure paths, and
  security invariants. Compare results with the baseline when available.
- For each rule a change moves, extracts, or renames, temporarily break only
  that rule in an isolated copy, recompile from source (for example
  `mix test --force`), and confirm a test that covers the rule fails. If none
  fails, add a characterization test. If no input can expose the break, report
  the check as unobservable or redundant instead of adding a test.
- Confirm each characterization test passes against the pre-refactor code,
  fails when the rule it pins is broken, and passes on the final code after the
  temporary change is discarded. Treat setup or compilation failures as missing
  evidence.
- Finish when every retained change has a concrete readability benefit,
  behavior preservation is supported by the review and relevant checks, and
  the final diff is within scope. Leave changes with uncertain behavior
  unapplied and describe the missing evidence. If nothing warrants a change,
  report that outcome.

Give a concise final report with the changes and why they help, affected files
and callers, significant trade-offs and out-of-scope edits, and any unresolved
behavior or security concerns. Report unrelated findings separately. List the
checks actually run, their results, baseline failures, and verification gaps.
For any characterization test added, report what made it fail and whether it
passed on the final code. List checks found unobservable or redundant. If the
work lands as a PR, use the final report as the
PR description and refresh it after adding commits.
