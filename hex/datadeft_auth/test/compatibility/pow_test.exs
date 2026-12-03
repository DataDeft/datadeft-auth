defmodule DatadeftAuth.Compatibility.PoWTest do
  use ExUnit.Case, async: false

  alias DatadeftAuth.PoW.{Challenge, Hash, ProofCookie, Secret}
  alias DatadeftAuth.Token.Keyring

  @moduletag :repository
  # cargo builds the Rust side first, and may wait on the shared build lock
  # while `mise run verify` compiles other targets in parallel.
  @moduletag timeout: 600_000

  @now 1_783_598_400_010
  @seconds div(@now, 1_000)
  @ttl 10_800
  @kid "kid-12-bytes"

  test "Rust and Elixir accept each other's challenges and v1/v2 proof cookies" do
    dir = Path.join(System.tmp_dir!(), "dd-pow-" <> Base.encode16(:crypto.strong_rand_bytes(16)))
    File.mkdir!(dir)
    on_exit(fn -> File.rm_rf!(dir) end)

    {:ok, secret} = Secret.new(:binary.copy(<<0x42>>, 32))

    {:ok, ring} =
      Keyring.new(:pow_proof, [
        {:active, @kid, :binary.copy(<<0xA5>>, 32), @seconds, @seconds + 86_400}
      ])

    {:ok, %{"chg" => chg, "tim" => tim, "tag" => tag}} =
      Challenge.mint(secret, 2, @now, :binary.copy(<<0x19>>, 16))

    assert tim == "2026-07-09T12:00:00.01Z"

    {:ok, tid} = Hash.hex(chg)
    {:ok, v1} = ProofCookie.mint(ring, tid, nil, @seconds)
    {:ok, v2} = ProofCookie.mint(ring, tid, 255, @seconds)
    fields = [chg, tim, tag, ProofCookie.cookie_value(v1), ProofCookie.cookie_value(v2)]
    File.write!(Path.join(dir, "elixir.tsv"), [Enum.intersperse(fields, "\t"), "\n"])

    {output, status} =
      System.cmd(
        "cargo",
        [
          "test",
          "--locked",
          "-p",
          "datadeft-pow-core",
          "--test",
          "elixir_pow_parity",
          "--",
          "--ignored",
          "--exact",
          "elixir_pow_parity"
        ],
        cd: Path.expand("../../../..", __DIR__),
        env: [{"DD_AUTH_POW_FIXTURES", dir}],
        stderr_to_stdout: true
      )

    assert status == 0, output

    assert [^chg, ^tim, ^tag, sol, non, ^tid, rust_v1, rust_v2] =
             dir
             |> Path.join("rust.tsv")
             |> File.read!()
             |> String.trim_trailing("\n")
             |> String.split("\t")

    solution = %{"chg" => chg, "tim" => tim, "tag" => tag, "dif" => 2, "sol" => sol, "non" => non}

    assert {:ok, %{tid: ^tid, mint_to_verify_ms: 57}} =
             Challenge.verify(secret, solution, @now + 57, 120, 2)

    for {value, class} <- [{rust_v1, nil}, {rust_v2, 255}] do
      assert {:ok, %ProofCookie{tid: ^tid, solve_class: ^class}} =
               ProofCookie.verify(ring, value, @seconds + @ttl, @ttl)

      assert {:error, :invalid_token} = ProofCookie.verify(ring, value, @seconds + @ttl + 1, @ttl)
    end
  end
end
