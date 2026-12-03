# Registry releases

All seven Rust crates, the npm client and the Elixir package share one version
and one release PR. The project publishes no release-candidate or other
pre-release versions; consumers test an unpublished version through a git ref.
Never move a release tag, and never overwrite or skip a published version.

Releases publish from a maintainer's machine. CI holds no registry
credentials: on a `vX.Y.Z` tag, `release.yml` validates the tag, checks its
ancestry on main and runs the full verification and archive builds. It never
uploads.

## Account requirements

- Two maintainers approve every release PR before the merge.
- The publishing maintainer keeps 2FA enabled on npm (account and the
  `datadeft` organization), on crates.io and on hex.pm, and is an owner of the
  `datadeft_auth` Hex package. Hex 2.4 or newer asks for the 2FA code when it
  publishes.
- Do not put a PAT, an npm token, a crates.io token, or a Hex API key in
  repository secrets.
- A local npm publish carries no provenance.

## Release flow

1. Merge reviewed PRs with conventional-commit titles.
2. `release-please.yml` opens or updates a single release PR with
   `GITHUB_TOKEN`. It updates `version.txt`, the workspace Cargo version and
   dependency versions, `Cargo.lock`, the npm `package.json`, Bun's lockfile,
   `mix.exs` and `CHANGELOG.md`. Keep these versions synchronized. When you
   change JS dependencies, use `mise run js-lock`; it normalizes Bun's JSONC
   output for release-please's strict JSON updater.
3. Approve any pending CI runs that a bot created. Review the full release PR,
   including the notes (below), and get two maintainer approvals.
4. Merging creates the `vX.Y.Z` tag and the release. Release-please then
   dispatches `release.yml` on the tag, because a tag that `GITHUB_TOKEN`
   creates does not trigger a push workflow
   ([GitHub's event behavior](https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/trigger-a-workflow)).
   Release tags that a human creates also trigger it.
5. When `release.yml` is green on the tag, a maintainer publishes from the tag
   ([Publishing](#publishing)).
6. Before you tell consumers to update, confirm all registry versions. The
   release tooling changes no consumer repository.

### Release notes

Release-please uses its built-in `github` provider: each `CHANGELOG.md`
section is GitHub's notes under the version heading, with its own
`## What's Changed`, one entry per merged PR (including `chore`, `ci` and
`docs`), PR links and contributors. `.github/release.yml` drops release
automation PRs. Conventional commits still determine the version.

The generated notes omit `BREAKING CHANGE:` footers. A breaking PR says so in
its title (`feat!:` or `fix!:`), and the release PR gets one extra commit with
a `### ⚠ BREAKING CHANGES` list above the generated notes, as 0.7.0 did. Do
not hand-deduplicate generated entries or change merge history to repair note
formatting.

## Before publishing

Make sure that:

1. The provenance audit and the public API review passed.
2. The docs exist and the examples compile.
3. `release.yml` is green on the tag. It runs `mise run verify` (see
   [the task runner](operating.md#task-runner)), including the dependency and
   license audits (`cargo deny check`).
4. Archive verification (`package-crates`) passed for every crate, and the
   exact Elixir archive builds and runs in a clean Mix release without Rust.
5. `mise run browser-compatibility-test` passed on the release candidate. CI
   does not run it.
6. Two maintainers approved the release PR.

The [live AWS and Finch-on-ECS checks](../hex/datadeft_auth/RELEASE-READINESS.md#deployment-validation)
validate a deployment; they are not prerequisites for registry publication.
If they were not run, say so in the release notes. Do not intentionally
publish to only some registries.

Notes on the checks:

- Rust is one pinned version (`rust` in `mise.toml`), which is also the
  declared `rust-version`, so `verify` is the minimum-version check.
- `package-crates` uses the workspace staging registry of the pinned Cargo.
  Before any public upload, it packages and builds all seven archives with
  all features.
- `crates-dry-run` tries every crate and reports each failure. A single
  `cargo publish --dry-run` cannot resolve unpublished renamed dependencies
  from crates.io. Do not bypass archive verification or remove dependency
  versions to hide this bootstrap limitation.

## Publishing

Paste each block separately and check it before the next.

```fish
# 1. Prepare and check the tagged release.
git fetch --tags origin
git checkout vX.Y.Z
rm -rf target/package
mise run verify; and mise run package-crates
mise run crates-dry-run
```

```fish
# 2. Publish the crates in dependency order. The task checks the release
# metadata, the clean checkout, and the exact tag, then stops at a failure.
cargo login
mise run publish-crates
```

```fish
# 3. Publish the npm client.
npm login
mise run ts-verify
mise run publish-npm
```

```fish
# 4. Publish the Hex package. The task first builds the archive and a clean
# Mix release from it, then checks the release metadata, the clean checkout,
# the exact tag, and that no untracked or ignored file is in the package paths.
# Hex lists the files and asks for confirmation and the 2FA code.
mix hex.user auth
mise run publish-hex
```

The Hex package needs no Rust toolchain or platform-specific artifacts. Do not
publish preview metadata, and never pass `--replace` or `--revert` to Hex: a
published version is final. To build and smoke-test the Hex archive without
publishing, run `mise run hex-source-smoke` (a clean consumer from the
archive) or `mise run hex-package` (writes
`target/hex/datadeft_auth-<version>.tar`).

After the release, return to `main`, log out of the registries
(`mix hex.user deauth` for Hex) and revoke the crates.io token.

### Partial publication

If a crate fails, do not publish the earlier crates again. Fix the cause and
continue from the crate that failed with `cargo publish --locked -p <crate>`,
following the order in `scripts/registry-release.ts`.

For any other partial publication:

1. Stop the release.
2. Identify the last successful package.
3. Inspect the uploaded artifact.
4. Get an approved recovery plan for the remaining packages.

## Public-source review

Rust tarballs allow only sources, tests (including deterministic vectors),
README, and license texts, plus Cargo-generated metadata and lockfiles. npm
packing asserts the exact seven-file distribution: two JS files, two
declaration files, README, `package.json`, and the license. The Hex package
ships `lib/`, `mix.exs`, the package's `*.md` files and `LICENSE`; the publish
task refuses untracked or ignored files in those paths. Crate READMEs link to
`docs/security.md` and do not bundle it.
