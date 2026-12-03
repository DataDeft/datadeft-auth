#!/usr/bin/env bun
// Run OTP Dialyzer on the Elixir library; any warning fails the run.
import { Runner } from "./runner";

const apps = [
  "erts",
  "kernel",
  "stdlib",
  "compiler",
  "crypto",
  "public_key",
  "ssl",
  "inets",
  "asn1",
  "runtime_tools",
  "syntax_tools",
];

export async function dialyzer(runner: Runner): Promise<void> {
  // A separate Mix build and incremental PLT for each Elixir/ERTS pair.
  // Incremental PLTs require OTP 26+.
  const [elixirLib, beam] = (
    await runner.read([
      "elixir",
      "-e",
      'IO.puts(Path.dirname(:code.lib_dir(:elixir))); IO.puts(System.version() <> "-" <> List.to_string(:erlang.system_info(:version)))',
    ])
  ).split("\n");
  if (!elixirLib || !beam) throw new Error("could not read the Elixir installation");
  const build = `${runner.dir}/_build/dialyzer/${beam}`;
  await runner.run(["mix", "compile", "--warnings-as-errors"], { env: { MIX_ENV: "dev", MIX_BUILD_PATH: build } });

  const ebins = (
    await runner.read([
      "elixir",
      "-e",
      "for pattern <- System.argv(), path <- Path.wildcard(pattern), do: IO.puts(path)",
      "--",
      `${elixirLib}/*/ebin`,
      `${build}/lib/*/ebin`,
    ])
  ).split("\n");

  // Analyze dependencies for context, but report warnings only in this package.
  // Ignore user-specific Dialyzer settings so CI and local runs use the same flags.
  await runner.run(
    [
      "dialyzer",
      ...ebins.flatMap((ebin) => ["-pa", ebin]),
      "--incremental",
      "--plt",
      `${build}/analysis.plt`,
      "--fullpath",
      "-Wmissing_return",
      "--apps",
      ...apps,
      ...ebins,
      "--warning_apps",
      `${build}/lib/datadeft_auth/ebin`,
    ],
    { env: { DIALYZER_CONFIG: "/dev/null" } },
  );
}

if (import.meta.main) await dialyzer(Runner.local());
