#!/bin/sh
set -eu

mix format --check-formatted
# mix test reuses this test-env build instead of compiling a second env.
MIX_ENV=test mix compile --warnings-as-errors
mix test --warnings-as-errors
