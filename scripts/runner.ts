// Run commands on this host, or inside a running container through
// `docker exec`. The BEAM CI images have no Bun, so their steps are driven
// from the host with the same code that runs locally.
import { join } from "node:path";

export type Options = { cwd?: string; env?: Record<string, string> };

export class Runner {
  // `dir` is the default working directory; `container` is unset on this host.
  constructor(
    readonly dir: string,
    private readonly container?: string,
  ) {}

  // hex/datadeft_auth on this host.
  static local(): Runner {
    return new Runner(join(import.meta.dir, "../hex/datadeft_auth"));
  }

  private command(args: string[], options: Options) {
    const cwd = options.cwd ?? this.dir;
    const env = options.env ?? {};
    if (this.container === undefined) return { cmd: args, cwd, env: { ...process.env, ...env } };
    const flags = Object.entries(env).flatMap(([name, value]) => ["-e", `${name}=${value}`]);
    return { cmd: ["docker", "exec", "-i", "-w", cwd, ...flags, this.container, ...args] };
  }

  async succeeds(args: string[], options: Options = {}): Promise<boolean> {
    const child = Bun.spawn({ ...this.command(args, options), stdout: "inherit", stderr: "inherit" });
    return (await child.exited) === 0;
  }

  async run(args: string[], options: Options = {}): Promise<void> {
    if (!(await this.succeeds(args, options))) throw new Error(`${args.slice(0, 2).join(" ")} failed`);
  }

  // Trimmed standard output.
  async read(args: string[], options: Options = {}): Promise<string> {
    const child = Bun.spawn({ ...this.command(args, options), stdout: "pipe", stderr: "inherit" });
    const [text, code] = await Promise.all([new Response(child.stdout).text(), child.exited]);
    if (code !== 0) throw new Error(`${args.slice(0, 2).join(" ")} failed (${code})`);
    return text.trim();
  }

  async write(path: string, text: string): Promise<void> {
    const child = Bun.spawn({
      ...this.command(["tee", path], {}),
      stdin: new Blob([text]),
      stdout: "ignore",
      stderr: "inherit",
    });
    if ((await child.exited) !== 0) throw new Error(`writing ${path} failed`);
  }
}
