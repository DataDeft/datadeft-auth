# Elixir implementation

- [`datadeft_auth/`](datadeft_auth/): one native Elixir Hex package.
- [`examples/bandit_magic_link/`](examples/bandit_magic_link/README.md): runnable loopback-only Plug/Bandit consumer.
- [`examples/aws_transports/`](examples/aws_transports/README.md): signed AWS setup and smoke for pooled Finch or built-in OTP HTTPS.

All Elixir code, tests, examples and package-specific scripts live here. There is
no Mix umbrella, Port or project-owned NIF. The Hex package builds without
Rust; OTP and BEAM dependencies implement the existing crypto. Root mise tasks
orchestrate the package and mixed-language compatibility suite.

The shared browser client stays in `packages/dd-protect-client/`; Rust libraries
stay in `crates/`. Shared contracts and vectors live in `spec/compatibility/`.

See [the approved plan](../docs/elixir-0.8-plan.md) and
[the implementation checklist](datadeft_auth/IMPLEMENTATION.md).
