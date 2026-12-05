#!/usr/bin/env bun
// Run a suite against a disposable DynamoDB Local container: the mixed
// Rust/Elixir tests (default), the Rust tests, or the cross-server browser run,
// optionally followed by the authenticated-request baseline.
// usage: dynamodb-compatibility.ts [mixed|rust|browser|browser-baseline]
import { join } from "node:path";
import { Runner } from "./runner";

const mode = Bun.argv[2] ?? "mixed";
const host = new Runner(join(import.meta.dir, ".."));
const rustTests = ["cargo", "test", "-p", "datadeft-magic-link-aws", "--features", "aws", "--test", "dynamodb_local"];

// Build before starting the container, so its lifetime covers only the tests.
if (mode === "mixed" || mode === "rust") {
  await host.run([...rustTests, "--no-run"]);
} else if (mode === "browser" || mode === "browser-baseline") {
  await host.run([
    "cargo",
    "build",
    "-p",
    "axum-magic-link",
    "--features",
    "browser-fixture",
    "--example",
    "browser-fixture",
  ]);
  await host.run(["mise", "-C", "hex/examples/bandit_magic_link", "run", "browser-compatibility-setup"]);
} else {
  throw new Error("usage: dynamodb-compatibility.ts [mixed|rust|browser|browser-baseline]");
}

async function ready(endpoint: string): Promise<void> {
  for (let attempt = 0; attempt < 60; attempt++) {
    try {
      await fetch(endpoint, { signal: AbortSignal.timeout(1_000) });
      return;
    } catch {
      await Bun.sleep(1_000);
    }
  }
  throw new Error("DynamoDB Local did not become ready");
}

const container = await host.read([
  "docker",
  "run",
  "--rm",
  "-d",
  "-p",
  "127.0.0.1::8000",
  "amazon/dynamodb-local:3.3.1",
  "-jar",
  "DynamoDBLocal.jar",
  "-inMemory",
  "-sharedDb",
]);
// Own only this container, and stop it on every exit path.
const stop = () => Bun.spawnSync(["docker", "stop", container], { stdout: "ignore" });
for (const signal of ["SIGINT", "SIGTERM"] as const) {
  process.on(signal, () => {
    stop();
    process.exit(1);
  });
}

try {
  const [address] = (await host.read(["docker", "port", container, "8000/tcp"])).split("\n");
  const endpoint = `http://${address}`;
  await ready(endpoint);
  const env = { DYNAMODB_LOCAL_ENDPOINT: endpoint };
  if (mode === "mixed") {
    await host.run(["mise", "-C", "hex/datadeft_auth", "run", "dynamodb-compatibility-test"], { env });
  } else if (mode === "browser" || mode === "browser-baseline") {
    const flags = mode === "browser-baseline" ? ["--", "--session-baseline"] : [];
    await host.run(["mise", "-C", "hex/examples/bandit_magic_link", "run", "browser-compatibility", ...flags], { env });
  } else {
    await host.run([...rustTests, "--", "--ignored", "--skip", "shared_elixir_counters", "--test-threads", "1"], {
      env,
    });
  }
} finally {
  stop();
}
