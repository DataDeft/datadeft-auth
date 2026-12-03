#!/usr/bin/env bun
// Verify the Elixir package and exact Hex archive on an unmodified BEAM image.
import { readdir } from "node:fs/promises";
import { join } from "node:path";

async function run(args: string[]): Promise<void> {
  const code = await Bun.spawn(args, { stdout: "inherit", stderr: "inherit" }).exited;
  if (code !== 0) throw new Error(`command failed (${code}): ${args.join(" ")}`);
}

const image = Bun.argv[2];
if (!image) throw new Error("usage: ci-image-verify.ts <elixir image>");
const container = `ci-image-verify-${process.pid}`;
const packagePath = "hex/datadeft_auth";
const target = `/work/${packagePath}`;
const exec = (args: string[]) => run(["docker", "exec", container, ...args]);
const copy = (path: string, dest: string) => run(["docker", "cp", path, `${container}:${dest}`]);

try {
  await run(["docker", "run", "-d", "--init", "--name", container, "-w", target, image, "sleep", "infinity"]);
  // Copy sources only; do not mount the checkout, dependencies, credentials or tools.
  await copy("version.txt", "/work/");
  const docs = (await readdir(packagePath)).filter((name) => name.endsWith(".md"));
  for (const name of ["lib", "scripts", "test", "mix.exs", "mix.lock", ".formatter.exs", "LICENSE", ...docs]) {
    await copy(join(packagePath, name), `${target}/`);
  }
  await exec([
    "sh",
    "-ec",
    "if command -v cargo || command -v rustc; then echo 'unexpected Rust toolchain' >&2; exit 1; fi",
  ]);
  await exec(["mix", "local.hex", "--force"]);
  await exec(["mix", "local.rebar", "--force"]);
  await exec(["mix", "deps.get", "--check-locked"]);
  await exec(["sh", "scripts/verify.sh"]);
  await exec(["sh", "scripts/verify-source-archive.sh"]);
  if (process.env.DD_AUTH_ELIXIR_DIALYZER === "true") {
    await exec(["sh", "scripts/dialyzer.sh"]);
  }
} finally {
  await run(["docker", "rm", "-f", container]).catch(() => {});
}
