---
description: Review a folder for clearer names and simpler call sites
argument-hint: "<folder>"
---

Review the source code in this folder recursively: `${1:-<missing>}`.

If the folder is missing, invalid, or outside the repository, ask for an
in-repository folder. Do not fall back to reviewing the whole repository.
Skip generated files, dependencies, and build artifacts. Do not edit files.

- Read the caller first. Can a reader tell what each step does without
  decoding a compound condition, collection operation, or error mapping?
- Prefer a private helper when its name can state the rule more clearly
  than the expression. Keep the rule and its failure reason together.
  For example, prefer `:ok <- reject_unsupported_keys(profile)` at the
  call site and keep the key check and `:unsupported_profile` in the helper.
- Leave simple checks inline. Do not extract a helper with a vague name
  such as `validate` or `process` just to move code. Do not add pipelines,
  wrappers, or indirection to save lines. A few more lines are fine if the
  caller is easier to follow and the helper has one clear purpose.
- Preserve behavior: check order, return values, error reasons, side
  effects, and security checks. If equivalence is uncertain, say what
  needs to be checked instead of presenting it as a safe refactor.

Report the strongest findings first. For each, give `path:line`, explain
what makes the current code hard to read, and show the smallest useful
rewrite. Mention any test that should pin the unchanged behavior. If nothing
would read better after a change, say so.
