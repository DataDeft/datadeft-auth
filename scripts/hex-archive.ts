#!/usr/bin/env bun
// Build the local Hex source archive, or prove that a clean Mix release can use it.
// usage: hex-archive.ts build [output] | hex-archive.ts smoke
import { dirname, join, resolve } from "node:path";
import { Runner } from "./runner";

// A separate Mix release with the exact Hex contents and without Plug, SigV4 or
// Finch. The platform CI runs this with neither Rust nor Cargo on PATH.
const consumerProject = `defmodule ArchiveConsumer.MixProject do
  use Mix.Project

  def project do
    [app: :archive_consumer, version: "0.0.0", deps: [{:datadeft_auth, path: "datadeft_auth"}]]
  end
end
`;

const releaseCheck = `
absent = [Plug.Conn, :aws_signature, Finch, Rustler, DatadeftAuth.Native]
if Enum.any?(absent, &Code.ensure_loaded?/1), do: System.halt(1)
Code.require_file(System.fetch_env!("DD_CRYPTO_SMOKE"))
`;

// Build only; there is no publish or native build step. `runner.dir` is hex/datadeft_auth.
export async function build(runner: Runner, output?: string): Promise<string> {
  const root = join(runner.dir, "../..");
  const version = await runner.read(["cat", `${root}/version.txt`]);
  const archive = output ?? `${root}/target/hex/datadeft_auth-${version}.tar`;
  await runner.run(["mkdir", "-p", dirname(archive)]);
  await runner.run(["mix", "hex.build", "--output", archive]);
  return archive;
}

export async function smoke(runner: Runner): Promise<void> {
  const consumer = await runner.read(["mktemp", "-d"]);
  try {
    await build(runner, `${consumer}/datadeft_auth.tar`);
    const here = { cwd: consumer };
    await runner.run(["mkdir", "datadeft_auth"], here);
    await runner.run(["tar", "-xf", "datadeft_auth.tar", "contents.tar.gz"], here);
    await runner.run(["tar", "-xzf", "contents.tar.gz", "-C", "datadeft_auth"], here);
    for (const path of ["native", "priv", "Cargo.toml", "lib/datadeft_auth/native.ex"]) {
      if (await runner.succeeds(["test", "-e", `datadeft_auth/${path}`], here)) {
        throw new Error(`the Hex archive must not contain ${path}`);
      }
    }

    await runner.write(`${consumer}/mix.exs`, consumerProject);
    const env = { MIX_ENV: "prod", DD_CRYPTO_SMOKE: `${runner.dir}/scripts/crypto_smoke.exs` };
    await runner.run(["mix", "deps.get"], { ...here, env });
    await runner.run(["mix", "release", "--overwrite"], { ...here, env });
    await runner.run([`${consumer}/_build/prod/rel/archive_consumer/bin/archive_consumer`, "eval", releaseCheck], {
      ...here,
      env,
    });
  } finally {
    await runner.run(["rm", "-rf", consumer]);
  }
}

if (import.meta.main) {
  const [command, output] = Bun.argv.slice(2);
  if (command === "build") await build(Runner.local(), output ? resolve(output) : undefined);
  else if (command === "smoke") await smoke(Runner.local());
  else throw new Error("usage: hex-archive.ts build [output] | hex-archive.ts smoke");
}
