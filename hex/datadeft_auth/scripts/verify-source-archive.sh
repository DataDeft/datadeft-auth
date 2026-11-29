#!/usr/bin/env bash
set -euo pipefail

scripts=$(cd "$(dirname "$0")" && pwd -P)
consumer=$(mktemp -d)
trap 'rm -rf "$consumer"' EXIT

bash "$scripts/package-source.sh" "$consumer/datadeft_auth.tar"
mkdir "$consumer/datadeft_auth"
tar -xOf "$consumer/datadeft_auth.tar" contents.tar.gz | tar -xzf - -C "$consumer/datadeft_auth"
cd "$consumer"
cp datadeft_auth/native/Cargo.lock original-cargo.lock

# A separate project installed from the exact Hex contents, without any of
# the repository, local dependencies, optional Plug or optional SigV4 code.
cat > mix.exs <<'ELIXIR'
defmodule ArchiveConsumer.MixProject do
  use Mix.Project

  def project do
    [app: :archive_consumer, version: "0.0.0", deps: [{:datadeft_auth, path: "datadeft_auth"}]]
  end
end
ELIXIR

export MIX_ENV=prod
mix deps.get
mix release --overwrite
cmp original-cargo.lock datadeft_auth/native/Cargo.lock
DD_NATIVE_SMOKE="$scripts/native_smoke.exs" _build/prod/rel/archive_consumer/bin/archive_consumer eval '
  unless Code.ensure_loaded?(Plug.Conn) or Code.ensure_loaded?(:aws_signature) do
    Code.require_file(System.fetch_env!("DD_NATIVE_SMOKE"))
  else
    System.halt(1)
  end
'
