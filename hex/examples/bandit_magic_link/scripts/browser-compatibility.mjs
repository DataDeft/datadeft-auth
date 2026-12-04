import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { createServer, request } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";
import { isDeepStrictEqual } from "node:util";
import { chromium } from "playwright";

const repo = fileURLToPath(new URL("../../../../", import.meta.url));
const loopback = "127.0.0.1";
const endpoint = process.env.DYNAMODB_LOCAL_ENDPOINT;
const table = `dd-browser-${randomBytes(8).toString("hex")}`;
const openPath = "/auth/magic-link/open";
const confirmPath = "/auth/magic-link/confirm";
const requestPath = "/auth/magic-link/request";
const statePath = "/auth/magic-link/flow-state";
const consumePath = "/auth/magic-link/consume";
const completePath = "/auth/magic-link/complete";
const children = [];
const fixtures = {};
const axum = "axum";
const bandit = "bandit";
const rollingAxum = "rotated Axum";
const rollingBandit = "rotated Bandit";
const routes = new Map();
const timeout = 15_000;
let origin;
let scratch;
let browser;
let lostCommitAttempts;
let baselineOps;
let phase = "initialize the harness";

class CheckFailed extends Error {}
function check(condition, message) {
  if (!condition) throw new CheckFailed(message);
}

// Dispatch is controlled by the runner, not by an HTTP header, URL parameter,
// browser cookie, or endpoint. Forward the browser's Host/Origin/Cookie as-is.
const proxy = createServer((incoming, outgoing) => {
  if (!incoming.url?.startsWith("/") || incoming.headers.host !== new URL(origin).host) {
    outgoing.writeHead(400).end();
    return;
  }
  const path = incoming.url.split("?", 1)[0];
  const backend = routes.get(path) ?? bandit;
  if (!fixtures[backend]) {
    outgoing.writeHead(503).end();
    return;
  }
  const upstream = request(
    {
      host: loopback,
      port: fixtures[backend],
      method: incoming.method,
      path: incoming.url,
      headers: incoming.headers,
    },
    (reply) => {
      outgoing.writeHead(reply.statusCode, reply.headers);
      reply.on("error", () => outgoing.destroy());
      reply.pipe(outgoing);
    },
  );
  upstream.setTimeout(timeout, () => upstream.destroy());
  upstream.on("error", () => {
    if (outgoing.headersSent) outgoing.destroy();
    else outgoing.writeHead(502).end();
  });
  outgoing.on("close", () => upstream.destroy());
  incoming.pipe(upstream);
});

// Only the fixture servers use this loopback proxy. Setup and storage
// assertions talk directly to the disposable DynamoDB Local container.
const dynamoProxy = createServer((incoming, outgoing) => {
  const target = incoming.headers["x-amz-target"];
  if (baselineOps && target?.startsWith("DynamoDB_20120810.")) {
    const operation = target.slice("DynamoDB_20120810.".length);
    baselineOps.set(operation, (baselineOps.get(operation) ?? 0) + 1);
  }
  const attempts = target === "DynamoDB_20120810.TransactWriteItems" ? lostCommitAttempts : undefined;
  const chunks = [];
  if (attempts) incoming.on("data", (chunk) => chunks.push(chunk));
  const upstream = request(endpoint, { method: incoming.method, headers: incoming.headers }, (reply) => {
    reply.on("error", () => outgoing.destroy());
    if (attempts) {
      attempts.push({ status: reply.statusCode, body: Buffer.concat(chunks) });
      if (reply.statusCode === 200) {
        // Drop the reply only after DynamoDB confirms the transaction.
        reply.once("end", () => outgoing.destroy());
        reply.resume();
        return;
      }
    }
    outgoing.writeHead(reply.statusCode, reply.headers);
    reply.pipe(outgoing);
  });
  upstream.setTimeout(timeout, () => upstream.destroy());
  upstream.on("error", () => outgoing.destroy());
  incoming.on("error", () => upstream.destroy());
  outgoing.on("close", () => upstream.destroy());
  incoming.pipe(upstream);
});

function fixture(name, program, args, options) {
  const child = spawn(program, args, { ...options, detached: true, stdio: ["ignore", "pipe", "ignore"] });
  children.push(child);
  const lines = createInterface({ input: child.stdout });
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("fixture startup timeout")), 45_000);
    child.once("error", reject);
    child.once("exit", () => {
      clearTimeout(timer);
      reject(new Error("fixture exited"));
    });
    lines.on("line", (line) => {
      const port = /^ready (\d+)$/.exec(line)?.[1];
      if (port) {
        fixtures[name] = Number(port);
        clearTimeout(timer);
        resolve();
      }
    });
  });
}

function stop(child, signal) {
  if (!child.pid) return;
  try {
    process.kill(-child.pid, signal);
  } catch (error) {
    if (error.code !== "ESRCH") throw error;
  }
}

async function cleanup() {
  children.forEach((child) => stop(child, "SIGTERM"));
  try {
    await browser?.close();
  } finally {
    children.forEach((child) => stop(child, "SIGKILL"));
    for (const server of [proxy, dynamoProxy]) {
      server.closeAllConnections();
      if (server.listening) await new Promise((resolve) => server.close(resolve));
    }
    if (scratch) await rm(scratch, { recursive: true, force: true });
  }
}

for (const signal of ["SIGTERM", "SIGINT"]) {
  process.once(signal, async () => {
    await cleanup();
    process.exit(signal === "SIGINT" ? 130 : 143);
  });
}

async function ddb(operation, input) {
  const response = await fetch(endpoint, {
    method: "POST",
    redirect: "error",
    signal: AbortSignal.timeout(timeout),
    headers: {
      "content-type": "application/x-amz-json-1.0",
      "x-amz-target": `DynamoDB_20120810.${operation}`,
      // The disposable loopback server requires the syntax, not real credentials.
      authorization:
        "AWS4-HMAC-SHA256 Credential=local/19700101/local/dynamodb/aws4_request, SignedHeaders=host, Signature=" +
        "0".repeat(64),
    },
    body: JSON.stringify({ TableName: table, ...input }),
  });
  check(response.ok, `DynamoDB Local ${operation} failed`);
  return response.json();
}

async function countRows(prefix) {
  const { Count } = await ddb("Scan", {
    ConsistentRead: true,
    Select: "COUNT",
    FilterExpression: "begins_with(pk, :prefix)",
    ExpressionAttributeValues: { ":prefix": { S: prefix } },
  });
  return Count;
}

async function secretDocument(kid) {
  const mint = Math.floor(Date.now() / 1000) + 3600;
  const document = { kid, mint_until_unix: mint, verify_until_unix: mint + 31 * 86_400 };
  for (const field of [
    "magic_link_lookup_hmac_b64",
    "storage_hmac_b64",
    "session_cookie_root_b64",
    "magic_link_confirm_cookie_root_b64",
    "pow_challenge_secret_b64",
    "pow_proof_cookie_root_b64",
  ]) {
    document[field] = randomBytes(32).toString("base64");
  }
  const file = join(scratch, `${kid}.json`);
  await writeFile(file, JSON.stringify(document), { mode: 0o600 });
  return file;
}

async function cookie(context, name) {
  return (await context.cookies()).find((entry) => entry.name === name);
}

async function requestLink(page, backend) {
  const response = await page.goto(origin + "/");
  check(response.status() === 200, "request form did not load");
  await page.getByLabel("Accept the demo terms").check();
  await page.getByLabel("Accept the demo privacy policy").check();
  await page.getByRole("button", { name: "Request sign-in link" }).click();
  await page.getByText("Request accepted.", { exact: false }).waitFor();
  return latestLink(backend);
}

async function latestLink(backend) {
  if (backend === bandit) {
    const link = (await readFile(join(scratch, "inbox.txt"), "utf8")).trim();
    const parsed = new URL(link);
    check(
      parsed.origin === origin && parsed.pathname === openPath && parsed.searchParams.has("token"),
      "Bandit did not deliver a synthetic link",
    );
    return link;
  }
  const inbox = await fetch(`http://${loopback}:${fixtures[backend]}/dev/latest-magic-link`, {
    redirect: "error",
    signal: AbortSignal.timeout(timeout),
  });
  const link = /href="(\/auth\/magic-link\/open\?token=[A-Za-z0-9._-]+)"/.exec(await inbox.text())?.[1];
  check(inbox.ok && link, "Axum did not deliver a synthetic link");
  return origin + link;
}

async function checkSession(page, expected = 200) {
  for (const protectedPath of ["/dev/me", "/me"]) {
    const response = await page.goto(origin + protectedPath);
    check(response.status() === expected, `Unexpected session decision at ${protectedPath}`);
    if (expected === 401) {
      check((await response.headerValue("www-authenticate")) === "DD-Session", "wrong session scheme");
    } else {
      check((await page.locator("body").textContent()).includes("alice@example.test"), "wrong session account");
    }
  }
}

async function startPair(env, rust, elixir) {
  await Promise.all([
    fixture(
      rust,
      "cargo",
      ["run", "--quiet", "-p", "axum-magic-link", "--features", "browser-fixture", "--example", "browser-fixture"],
      { cwd: repo, env },
    ),
    fixture(elixir, "mix", ["run", "--no-start", "--no-halt", "scripts/browser_fixture.exs"], { env }),
  ]);
}

async function newContext() {
  const context = await browser.newContext();
  context.setDefaultTimeout(timeout);
  return context;
}

async function confirm(page, human, link, flowKid, sessionKid, alsoReadOn) {
  await page.goto(link);
  const button = page.getByRole("button", { name: "Continue sign in" });
  await button.waitFor();
  check((await page.locator("#account").textContent()) === "a•••••@example.test", "wrong confirmation account");
  const confirmation = await page.locator('[name="confirmation"]').inputValue();
  const flow = await cookie(human, "dd_auth_confirm");
  check(flow?.httpOnly && flow.path === "/auth", "missing or invalid flow cookie");
  check(flow.value.startsWith(`v1.${flowKid}.`), "flow used the wrong key");
  check(!(await cookie(human, "dd_session")), "browser landing minted a session before confirmation");
  if (alsoReadOn) {
    const originally = routes.get(statePath);
    routes.set(statePath, alsoReadOn);
    try {
      const usable = await page.evaluate(async (path) => {
        const response = await fetch(path, { cache: "no-store" });
        return response.ok && (await response.json()).usable === true;
      }, statePath);
      check(usable, "rotated Bandit could not read the old account binding");
    } finally {
      routes.set(statePath, originally);
    }
  }
  const [confirmed] = await Promise.all([
    page.waitForResponse(
      (response) => response.url() === origin + consumePath && response.request().method() === "POST",
    ),
    page.waitForURL(origin + completePath),
    button.click(),
  ]);
  check(confirmed.status() === 303, "explicit confirmation did not redirect");
  const session = await cookie(human, "dd_session");
  check(session?.httpOnly && session.path === "/" && session.sameSite === "Lax", "missing or invalid session cookie");
  check(!(await cookie(human, "dd_auth_confirm")), "confirmation did not clear the flow cookie");
  await checkSession(page);
  check((await cookie(human, "dd_session"))?.value === session.value, "protected pages did not use the same cookie");
  check(session.value.startsWith(`v1.${sessionKid}.`), "confirmation did not mint with the active key");
  return { flow, confirmation, session };
}

// Mint on a pre-roll node, which knows only the old challenge secret, and
// validate on a rotated node, which must still accept it as the previous one.
async function admitAcrossRoll(page, context, minter, validator) {
  routes.set("/auth/pow/create", minter);
  routes.set("/auth/pow/validate", validator);
  const failure = await page.evaluate(async () => {
    const { protect } = await import("/dd-protect/protect.js");
    try {
      await protect({
        createUrl: "/auth/pow/create",
        validateUrl: "/auth/pow/validate",
        workerUrl: "/dd-protect/protect-worker.js",
        workerCount: 1,
      });
      return null;
    } catch (error) {
      return String(error.status ?? error.code);
    }
  });
  check(failure === null, `${validator} refused a pre-roll ${minter} challenge (${failure})`);
  const proof = await cookie(context, "dd_pow");
  check(proof?.value.startsWith("v1.browser-new."), `${validator} did not mint the proof with the active key`);
}

async function measureSessionBaseline(session) {
  const samples = 128;
  for (const [backend, path] of [
    [rollingAxum, "/dev/me"],
    [rollingBandit, "/me"],
  ]) {
    phase = `measure authenticated requests on ${backend}`;
    const probe = async () => {
      try {
        const response = await fetch(origin + path, {
          headers: { cookie: `dd_session=${session.value}` },
          redirect: "manual",
          signal: AbortSignal.timeout(timeout),
        });
        await response.arrayBuffer();
        return response.status;
      } catch {
        return "transport_error";
      }
    };
    for (const concurrency of [1, 8]) {
      // One warm-up request per worker; do not count it or its reads.
      const warmup = await Promise.all(Array.from({ length: concurrency }, probe));
      check(
        warmup.every((status) => status === 200),
        `${backend}: session baseline warm-up failed`,
      );
      const durations = [];
      const statuses = new Map();
      const operations = new Map();
      baselineOps = operations;
      try {
        await Promise.all(
          Array.from({ length: concurrency }, async (_, lane) => {
            for (let sample = lane; sample < samples; sample += concurrency) {
              const start = performance.now();
              const status = await probe();
              statuses.set(status, (statuses.get(status) ?? 0) + 1);
              if (status === 200) durations.push(performance.now() - start);
            }
          }),
        );
      } finally {
        baselineOps = undefined;
      }
      durations.sort((left, right) => left - right);
      const percentile = (p) => durations[Math.ceil(p * durations.length) - 1]?.toFixed(2) ?? null;
      console.log(
        "Local session baseline:",
        JSON.stringify({
          backend,
          concurrency,
          samples,
          p50_ms: percentile(0.5),
          p95_ms: percentile(0.95),
          p99_ms: percentile(0.99),
          statuses: Object.fromEntries(statuses),
          dynamodb_calls_per_request: Object.fromEntries(
            [...operations].map(([operation, count]) => [operation, count / samples]),
          ),
        }),
      );
      check(statuses.get(200) === samples, `${backend}: session baseline had unsuccessful requests`);
    }
  }
}

async function checkLostCommitReply(backend, email) {
  const context = await newContext();
  try {
    const page = await context.newPage();
    phase = `request the synthetic lost-reply link for ${backend}`;
    // The Bandit mailbox only delivers the demo account. Use the Axum fake
    // outbox for these distinct accounts so the earlier tests' limits don't apply.
    routes.set(requestPath, rollingAxum);
    routes.set(openPath, backend);
    routes.set(confirmPath, backend);
    routes.set(confirmPath + ".js", backend);
    routes.set(statePath, backend);
    routes.set(consumePath, backend);

    check((await page.goto(origin + "/")).status() === 200, "request page did not load");
    await admitAcrossRoll(page, context, axum, rollingBandit);
    const requested = await page.evaluate(
      async ({ path, email }) => {
        const response = await fetch(path, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ email, terms_accepted: true, privacy_accepted: true }),
        });
        return response.status;
      },
      { path: requestPath, email },
    );
    check(requested === 200, "lost-reply fixture could not request a link");

    phase = `land the lost-reply link on ${backend}`;
    await page.goto(await latestLink(rollingAxum));
    check(page.url() === origin + confirmPath, "lost-reply fixture could not land");
    const button = page.getByRole("button", { name: "Continue sign in" });
    await button.waitFor();
    const flow = await cookie(context, "dd_auth_confirm");
    check(flow && !(await cookie(context, "dd_session")), "expected only a flow cookie before confirmation");
    const before = await countRows("SESSION#");
    const attempts = [];
    lostCommitAttempts = attempts;
    phase = `submit the confirmation and drop the commit replies on ${backend}`;
    const [response] = await Promise.all([
      page.waitForResponse((reply) => reply.url() === origin + consumePath && reply.request().method() === "POST"),
      button.click(),
    ]);
    lostCommitAttempts = undefined;

    phase = `verify the unconfirmed transaction on ${backend}`;
    const statuses = attempts.map(({ status }) => status);
    check(
      statuses.length === 3 && statuses.every((status) => status === 200),
      `${backend}: expected three successful commit requests, got [${statuses.join(", ")}]; HTTP ${response.status()}`,
    );
    const [first, ...retries] = attempts.map(({ body }) => JSON.parse(body.toString("utf8")));
    check(typeof first.ClientRequestToken === "string" && first.ClientRequestToken.length > 0, "missing request token");
    check(
      retries.every((retry) => isDeepStrictEqual(retry, first)),
      "commit retry changed the transaction or token",
    );
    check((await countRows("SESSION#")) === before + 1, "lost replies did not leave exactly one new session");

    check(response.status() === 503, "unconfirmed login did not fail closed");
    check((await response.headerValue("cache-control")) === "no-store", "unconfirmed login was cacheable");
    const setCookies = await response.headerValues("set-cookie");
    check(!setCookies.some((header) => header.startsWith("dd_session=")), "unconfirmed login sent a session cookie");
    check(!(await cookie(context, "dd_session")), "unconfirmed login minted a session cookie");
    check(
      (await cookie(context, "dd_auth_confirm"))?.value === flow.value,
      "unconfirmed login changed the flow cookie",
    );
    if (backend === rollingAxum) {
      await page
        .getByText("Sign-in could not be confirmed. If this link no longer works, request a new one.", {
          exact: true,
        })
        .waitFor();
    }
  } finally {
    lostCommitAttempts = undefined;
    await context.close();
  }
}

async function rejectReplay({ flow, confirmation }, backends) {
  for (const backend of backends) {
    routes.set(consumePath, backend);
    const replay = await fetch(origin + consumePath, {
      method: "POST",
      redirect: "manual",
      signal: AbortSignal.timeout(timeout),
      headers: { origin, cookie: `dd_auth_confirm=${flow.value}`, "content-type": "application/json" },
      body: JSON.stringify({ confirmation }),
    });
    check(replay.status === 400, `Confirmation replay was not refused on ${backend}`);
    check(!replay.headers.getSetCookie().some((c) => c.startsWith("dd_session=")), "replay minted a session cookie");
  }
}

try {
  check(/^http:\/\/127\.0\.0\.1:[1-9]\d{0,4}$/.test(endpoint), "DynamoDB Local loopback endpoint required");
  await new Promise((resolve, reject) => {
    proxy.once("error", reject);
    proxy.listen(0, loopback, resolve);
  });
  origin = `http://${loopback}:${proxy.address().port}`;
  await new Promise((resolve, reject) => {
    dynamoProxy.once("error", reject);
    dynamoProxy.listen(0, loopback, resolve);
  });
  scratch = await mkdtemp(join(tmpdir(), "dd-auth-browser-"));
  const active = await secretDocument("browser-old");
  await ddb("CreateTable", {
    BillingMode: "PAY_PER_REQUEST",
    AttributeDefinitions: ["pk", "sk"].map((AttributeName) => ({ AttributeName, AttributeType: "S" })),
    KeySchema: [
      { AttributeName: "pk", KeyType: "HASH" },
      { AttributeName: "sk", KeyType: "RANGE" },
    ],
  });

  phase = "start the Axum and Bandit fixtures";
  const env = {
    ...process.env,
    MIX_ENV: "test",
    DYNAMODB_LOCAL_ENDPOINT: `http://${loopback}:${dynamoProxy.address().port}`,
    DD_BROWSER_ORIGIN: origin,
    DD_BROWSER_TABLE: table,
    DD_BROWSER_TMP: scratch,
    DD_BROWSER_ACTIVE: active,
  };
  await startPair(env, axum, bandit);
  for (const path of ["/auth/pow/create", "/auth/pow/validate", requestPath, openPath, "/dev/me"]) {
    routes.set(path, axum);
  }

  phase = "request a link on Axum with the shared Chromium worker";
  browser = await chromium.launch();
  const human = await newContext();
  const scanner = await newContext();
  const page = await human.newPage();
  const link = await requestLink(page, axum);

  phase = "Axum landing is scanner-safe and leaves the link usable";
  const preview = await scanner.newPage();
  await preview.goto(link);
  check(preview.url() === origin + confirmPath, "landing retained the link URL");
  await preview.getByRole("button", { name: "Continue sign in" }).waitFor();
  check(!(await cookie(scanner, "dd_session")), "scanner GET minted a session cookie");
  await checkSession(preview, 401);
  check((await countRows("SESSION#")) === 0, "scanner GET wrote a session");
  await scanner.close();

  phase = "Axum landing transfers the flow to Bandit for explicit confirmation";
  const first = await confirm(page, human, link, "browser-old", "browser-old");
  check((await countRows("SESSION#")) === 1, "confirmation did not write exactly one session");

  phase = "replay the pre-consumption flow on both servers";
  await rejectReplay(first, [axum, bandit]);
  check((await countRows("SESSION#")) === 1, "replay wrote another session");

  phase = "start nodes with a new active key and the old keys verify/read-only";
  const next = await secretDocument("browser-new");
  await startPair({ ...env, DD_BROWSER_ACTIVE: next, DD_BROWSER_PREVIOUS: active }, rollingAxum, rollingBandit);

  phase = "solve on an Axum challenge and validate on Bandit before requesting";
  const reverse = await newContext();
  const reversedPage = await reverse.newPage();
  routes.set("/auth/pow/validate", bandit);
  routes.set(requestPath, bandit);
  routes.set(openPath, bandit);
  const [reversedLink, mintedChallenge, redeemed] = await Promise.all([
    requestLink(reversedPage, bandit),
    reversedPage.waitForResponse((r) => r.url() === origin + "/auth/pow/create" && r.status() === 200),
    reversedPage.waitForResponse((r) => r.url() === origin + "/auth/pow/validate" && r.status() === 204),
  ]);
  check(
    mintedChallenge.request().method() === "POST" && redeemed.request().method() === "POST",
    "worker did not solve",
  );
  const proof = await cookie(reverse, "dd_pow");
  check(proof?.value.startsWith("v1.browser-old."), "Bandit did not issue an old-key proof");

  phase = "Bandit landing crosses to rotated Axum for an active-key confirmation";
  routes.set(statePath, rollingAxum);
  routes.set(consumePath, rollingAxum);
  routes.set(completePath, rollingBandit);
  routes.set("/dev/me", rollingAxum);
  routes.set("/me", rollingBandit);
  const second = await confirm(reversedPage, reverse, reversedLink, "browser-old", "browser-new", rollingBandit);
  check((await countRows("SESSION#")) === 2, "second confirmation did not write exactly one session");
  check((await countRows("USERID#")) === 1, "rotation split the user identity");
  await rejectReplay(second, [rollingAxum, rollingBandit]);

  phase = "existing session remains usable after both backends rotate";
  check(first.session.value.startsWith("v1.browser-old."), "initial session was not minted with the old key");
  await checkSession(page);
  check((await cookie(human, "dd_session"))?.value === first.session.value, "old session was not reused");

  phase = "alternate raw requests with the same proof until the shared budget is exhausted";
  // Use the request page, whose CSP allows a same-origin fetch.
  check((await reversedPage.goto(origin + "/")).status() === 200, "request page did not reload");
  // The pre-rotation Bandit request already spent one of four. No protectedFetch
  // here: automatic re-solves would conceal an exhausted proof.
  for (const [index, backend] of [rollingAxum, rollingBandit, rollingAxum, rollingBandit, rollingAxum].entries()) {
    routes.set(requestPath, backend);
    const [status, scheme] = await reversedPage.evaluate(async (path) => {
      const response = await fetch(path, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ email: "alice@example.test", terms_accepted: true, privacy_accepted: true }),
      });
      return [response.status, response.headers.get("www-authenticate")];
    }, requestPath);
    if (index < 3) check(status === 200, `Proof budget exhausted early on ${backend}`);
    else check(status === 401 && scheme === "DD-PoW", `Proof budget was not exhausted on ${backend}`);
  }
  check((await cookie(reverse, "dd_pow"))?.value === proof.value, "admission changed the proof");

  if (process.env.DD_AUTH_SESSION_BASELINE === "1") await measureSessionBaseline(second.session);

  phase = "logout on Bandit revokes the saved Axum session on both servers";
  routes.set("/auth/logout", rollingBandit);
  check((await reversedPage.goto(origin + "/me")).status() === 200, "Bandit could not read the session before logout");
  await Promise.all([
    reversedPage.waitForURL(origin + "/"),
    reversedPage.getByRole("button", { name: "Sign out" }).click(),
  ]);
  check(!(await cookie(reverse, "dd_session")), "logout did not clear the browser session");
  check((await cookie(reverse, "dd_pow"))?.value === proof.value, "logout changed the independent proof");
  const copied = await newContext();
  await copied.addCookies([second.session]);
  await checkSession(await copied.newPage(), 401);
  await checkSession(page);

  phase = "a PoW challenge minted before the roll validates on both rotated servers";
  const rolled = await newContext();
  const rolledPage = await rolled.newPage();
  check((await rolledPage.goto(origin + "/")).status() === 200, "request page did not load");
  for (const [minter, validator] of [
    [bandit, rollingAxum],
    [axum, rollingBandit],
  ]) {
    await admitAcrossRoll(rolledPage, rolled, minter, validator);
  }
  for (const [backend, email] of [
    [rollingAxum, "lost-axum@example.test"],
    [rollingBandit, "lost-bandit@example.test"],
  ]) {
    await checkLostCommitReply(backend, email);
  }
  console.log(
    "Chromium: handoffs, rotation, proof exhaustion, cross-server logout and unconfirmed commits on both servers passed.",
  );
} catch (error) {
  // Never dump Playwright errors or fixture logs: either can contain bearers.
  console.error(error instanceof CheckFailed ? error.message : `Browser compatibility failed: ${phase}.`);
  process.exitCode = 1;
} finally {
  await cleanup();
}
