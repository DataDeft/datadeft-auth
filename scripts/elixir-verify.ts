#!/usr/bin/env bun
// Check formatting, compilation, Credo and tests for the Elixir library.
import { Runner } from "./runner";

export async function elixirVerify(runner: Runner): Promise<void> {
  // mix test reuses this test-env build instead of compiling a second env.
  const test = { env: { MIX_ENV: "test" } };
  await runner.run(["mix", "format", "--check-formatted"]);
  await runner.run(["mix", "compile", "--warnings-as-errors"], test);
  await runner.run(["mix", "credo"], test);
  await runner.run(["mix", "test", "--warnings-as-errors"], test);
}

if (import.meta.main) await elixirVerify(Runner.local());
