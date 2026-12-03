#!/bin/sh
set -eu

scripts=$(cd "$(dirname "$0")" && pwd -P)
consumer=$(mktemp -d)
trap 'rm -rf "$consumer"' EXIT

sh "$scripts/package-source.sh" "$consumer/datadeft_auth.tar"
mkdir "$consumer/datadeft_auth"
cd "$consumer"
tar -xf datadeft_auth.tar contents.tar.gz
tar -xzf contents.tar.gz -C datadeft_auth
test ! -e datadeft_auth/native
test ! -e datadeft_auth/priv
test ! -e datadeft_auth/Cargo.toml
test ! -e datadeft_auth/lib/datadeft_auth/native.ex

# Install the exact Hex contents in a separate Mix release, without Plug,
# SigV4 or Finch. The platform CI runs this with neither Rust nor Cargo on PATH.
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
DD_CRYPTO_SMOKE="$scripts/crypto_smoke.exs" _build/prod/rel/archive_consumer/bin/archive_consumer eval '
  absent = [Plug.Conn, :aws_signature, Finch, Rustler, DatadeftAuth.Native]
  if Enum.any?(absent, &Code.ensure_loaded?/1), do: System.halt(1)
  Code.require_file(System.fetch_env!("DD_CRYPTO_SMOKE"))
'
