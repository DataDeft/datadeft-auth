#!/bin/sh
set -eu

# Analyze production modules in a separate Mix build and incremental PLT for
# each Elixir/ERTS pair. Incremental PLTs require OTP 26+.
elixir_lib=$(elixir -e 'IO.write(Path.dirname(List.to_string(:code.lib_dir(:elixir))))')
beam=$(elixir -e 'IO.write("#{System.version()}-#{List.to_string(:erlang.system_info(:version))}")')
build="$PWD/_build/dialyzer/$beam"
export MIX_ENV=dev MIX_BUILD_PATH="$build"
mix compile --warnings-as-errors

set --
for ebin in "$elixir_lib"/*/ebin "$build"/lib/*/ebin; do
  set -- "$@" -pa "$ebin"
done

# Analyze dependencies for context, but report warnings only in this package.
# Avoid user-specific Dialyzer settings so CI and local runs use the same flags.
status=0
DIALYZER_CONFIG=/dev/null dialyzer "$@" --incremental --plt "$build/analysis.plt" \
  --fullpath -Wmissing_return \
  --apps erts kernel stdlib compiler crypto public_key ssl inets asn1 runtime_tools syntax_tools \
  "$elixir_lib"/*/ebin "$build"/lib/*/ebin \
  --warning_apps "$build/lib/datadeft_auth/ebin" || status=$?

case "$status" in
  0) ;;
  2) printf '%s\n' 'Dialyzer reported warnings (report-only baseline).' ;;
  *) exit "$status" ;;
esac
