#!/usr/bin/env bun
// Verify the Elixir package and exact Hex archive on an unmodified BEAM image.
// The image has no Bun: every step runs from here through `docker exec`.
import { readdir } from "node:fs/promises";
import { join } from "node:path";
import { dialyzer } from "./elixir-dialyzer";
import { elixirVerify } from "./elixir-verify";
import { smoke } from "./hex-archive";
import { Runner } from "./runner";

const image = Bun.argv[2];
if (!image) throw new Error("usage: ci-image-verify.ts <elixir image>");
const container = `ci-image-verify-${process.pid}`;
const packagePath = "hex/datadeft_auth";
const target = `/work/${packagePath}`;
const host = new Runner(process.cwd());
const inImage = new Runner(target, container);
const copy = (path: string, dest: string) => host.run(["docker", "cp", path, `${container}:${dest}`]);

try {
  await host.run(["docker", "run", "-d", "--init", "--name", container, "-w", target, image, "sleep", "infinity"]);
  // Copy sources only; do not mount the checkout, dependencies, credentials or tools.
  await copy("version.txt", "/work/");
  const docs = (await readdir(packagePath)).filter((name) => name.endsWith(".md"));
  for (const name of [
    "lib",
    "scripts",
    "test",
    "mix.exs",
    "mix.lock",
    ".formatter.exs",
    ".credo.exs",
    "LICENSE",
    ...docs,
  ]) {
    await copy(join(packagePath, name), `${target}/`);
  }
  await inImage.run([
    "elixir",
    "-e",
    'if System.find_executable("cargo") || System.find_executable("rustc"), do: raise("unexpected Rust toolchain")',
  ]);
  await inImage.run(["mix", "local.hex", "--force"]);
  await inImage.run(["mix", "local.rebar", "--force"]);
  await inImage.run(["mix", "deps.get", "--check-locked"]);
  await elixirVerify(inImage);
  await smoke(inImage);
  if (process.env.DD_AUTH_ELIXIR_DIALYZER === "true") await dialyzer(inImage);
} finally {
  await host.run(["docker", "rm", "-f", container]).catch(() => {});
}
