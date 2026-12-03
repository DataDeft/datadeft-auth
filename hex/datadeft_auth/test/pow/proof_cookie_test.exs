defmodule DatadeftAuth.PoW.ProofCookieTest do
  use ExUnit.Case, async: true

  alias DatadeftAuth.PoW.ProofCookie
  alias DatadeftAuth.Token.{BoundCookie, Keyring}

  @now 1_781_438_700
  @ttl 10_800
  @tid String.duplicate("ab", 32)

  setup do
    %{ring: ring("kid-12-bytes")}
  end

  test "v1 and v2 carry exactly the Rust bodies and redact inspection", %{ring: ring} do
    for class <- [nil, 0, 255] do
      {:ok, minted} = ProofCookie.mint(ring, @tid, class, @now)
      cookie = ProofCookie.cookie_value(minted)

      assert {:ok, %ProofCookie{tid: @tid, solve_class: ^class} = proof} =
               ProofCookie.verify(ring, cookie, @now + @ttl, @ttl)

      assert inspect(minted) =~ "redacted"
      assert inspect(proof) =~ "redacted"
      refute inspect(minted) =~ cookie
      refute inspect(proof) =~ @tid

      {:ok, %BoundCookie{body: body, iat: @now, timestamp: @now}} =
        BoundCookie.open(cookie, ring, @now, {@ttl, @ttl})

      {:ok, tid} = Base.decode16(@tid, case: :lower)
      assert body == if(is_nil(class), do: <<1, tid::binary>>, else: <<2, tid::binary, class>>)

      assert {:error, :invalid_token} = ProofCookie.verify(ring, cookie, @now + @ttl + 1, @ttl)
    end
  end

  test "rejects class overflow, noncanonical identities, forged bodies and wrong purposes", %{
    ring: ring
  } do
    assert {:error, :invalid_token} = ProofCookie.mint(ring, String.upcase(@tid), nil, @now)
    assert {:error, :invalid_token} = ProofCookie.mint(ring, @tid, 256, @now)
    assert {:error, :invalid_timestamp} = ProofCookie.mint(ring, @tid, nil, 4_294_967_296)

    for body <- [<<1>>, <<2, 0::256>>, <<1, 0::256, 0>>, <<3, 0::256, 0>>] do
      {:ok, value} = BoundCookie.mint(body, ring, @now, @now, @now)
      assert {:error, :invalid_token} = ProofCookie.verify(ring, value, @now, @ttl)
    end

    {:ok, confirm_ring} =
      Keyring.new(:confirm, [{:active, "kid-12-bytes", <<0::256>>, @now, @now + 300}])

    {:ok, foreign} = BoundCookie.mint(<<1, 0::256>>, confirm_ring, @now, @now, @now)
    assert {:error, :invalid_token} = ProofCookie.verify(ring, foreign, @now, @ttl)
  end

  test "respects purpose key rotation, skew and configured TTL", %{ring: ring} do
    {:ok, minted} = ProofCookie.mint(ring, @tid, 0, @now)
    cookie = ProofCookie.cookie_value(minted)
    assert {:ok, _} = ProofCookie.verify(ring, cookie, @now - 30, @ttl, 30)
    assert {:error, :invalid_token} = ProofCookie.verify(ring, cookie, @now - 31, @ttl, 30)
    assert {:error, :invalid_timestamp} = ProofCookie.verify(ring, cookie, @now, @ttl, 301)
    assert {:error, :invalid_timestamp} = ProofCookie.verify(ring, cookie, @now, 86_401)
    assert {:error, :invalid_timestamp} = ProofCookie.verify(ring, cookie, @now, 0)

    rotated = ring("new", [{:verify_only, "kid-12-bytes", <<0::256>>, @now + 1}])
    assert {:ok, _} = ProofCookie.verify(rotated, cookie, @now + 1, @ttl)
    assert {:error, :invalid_token} = ProofCookie.verify(rotated, cookie, @now + 2, @ttl)
  end

  defp ring(kid, previous \\ []) do
    {:ok, ring} =
      Keyring.new(:pow_proof, [
        {:active, kid, <<0::256>>, @now, @now + 86_400} | previous
      ])

    ring
  end
end
