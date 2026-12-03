defmodule DatadeftAuth.PoW.FlowTest do
  use ExUnit.Case, async: true

  alias DatadeftAuth.PoW.{Flow, Policy, ProofCookie, Secret}
  alias DatadeftAuth.Token.Keyring

  @now 1_783_598_400
  @ms @now * 1_000
  @tid String.duplicate("ab", 32)

  setup do
    {:ok, policy} = Policy.new(2, 5)
    {:ok, secret} = Secret.new(:binary.list_to_bin(Enum.to_list(0..31)))
    {:ok, ring} = Keyring.new(:pow_proof, [{:active, "pow", <<0::256>>, @now, @now + 86_400}])
    %{policy: policy, secret: secret, ring: ring}
  end

  test "the HTTP wire request has five fields; server configuration supplies difficulty", ctx do
    entropy = :binary.list_to_bin(Enum.to_list(0..15))
    {:ok, challenge} = Flow.create(ctx.secret, ctx.policy, @ms, entropy)
    assert %{"dif" => 2} = challenge

    submitted =
      challenge
      |> Map.delete("dif")
      |> Map.merge(%{
        "non" => "89",
        "sol" => "007060c2f73f6b7ce87ad3eccac9692a27449d0f012b607359cac1fd8a96d716"
      })

    assert {:ok, %Flow.Minted{cookie: cookie, mint_to_verify_ms: 50} = minted} =
             Flow.verify(ctx.secret, ctx.policy, ctx.ring, submitted, @ms + 50, fn 50 -> 0 end)

    assert inspect(minted) =~ "redacted"

    assert {:ok, %ProofCookie{solve_class: 0}} =
             ProofCookie.verify(ctx.ring, ProofCookie.cookie_value(cookie), @now, 10_800)

    {:ok, active} = Secret.new(<<255::256>>)

    assert {:error, :solution_rejected} =
             Flow.verify(active, ctx.policy, ctx.ring, submitted, @ms)

    assert {:ok, rotated} =
             Flow.verify({active, ctx.secret}, ctx.policy, ctx.ring, submitted, @ms + 50)

    assert {:ok, %ProofCookie{tid: tid}} =
             ProofCookie.verify(ctx.ring, ProofCookie.cookie_value(cookie), @now, 10_800)

    assert {:ok, %ProofCookie{tid: ^tid}} =
             ProofCookie.verify(ctx.ring, ProofCookie.cookie_value(rotated.cookie), @now, 10_800)

    assert {:error, :solution_rejected} =
             Flow.verify(
               {active, ctx.secret},
               ctx.policy,
               ctx.ring,
               submitted,
               @ms + ctx.policy.challenge_max_age_secs * 1_000 + 1
             )

    assert {:error, :bad_request} =
             Flow.verify(ctx.secret, ctx.policy, ctx.ring, Map.put(submitted, "dif", 2), @ms)

    assert {:error, :solution_rejected} =
             Flow.verify(ctx.secret, ctx.policy, ctx.ring, %{submitted | "non" => "1"}, @ms)

    {:ok, raised} = Policy.new(3, 5)

    assert {:error, :solution_rejected} =
             Flow.verify(ctx.secret, raised, ctx.ring, submitted, @ms)

    assert {:error, :internal} =
             Flow.verify(ctx.secret, ctx.policy, ctx.ring, submitted, @ms, fn _ -> raise "app" end)
  end

  test "admission verifies before spending and fails closed on exhaustion or store faults", ctx do
    {:ok, minted} = ProofCookie.mint(ctx.ring, @tid, 255, @now)
    cookie = ProofCookie.cookie_value(minted)
    expiry = @now + 10_800 + 120 + 2 * 60

    assert {:error, :proof_required} =
             Flow.admit(ctx.policy, ctx.ring, "bogus", {__MODULE__, {self(), :spent}}, @now)

    refute_received {:spend, _, _, _, _}

    for {result, expected} <- [
          {:spent, {:ok, %ProofCookie{tid: @tid, solve_class: 255}}},
          {:exhausted, {:error, :budget_exhausted}},
          {:network, {:error, :unavailable}},
          {:fault, {:error, :unavailable}}
        ] do
      assert Flow.admit(ctx.policy, ctx.ring, cookie, {__MODULE__, {self(), result}}, @now) ==
               expected

      assert_received {:spend, @tid, 5, ^expiry, @now}
    end
  end

  test "policy has the Rust bounds and documented production difficulty" do
    for {difficulty, budget, opts} <- [
          {0, 1, []},
          {65, 1, []},
          {1, 0, []},
          {1, 1_001, []},
          {5, 1, [clock_skew_secs: 301]},
          {5, 1, [challenge_max_age_secs: 601]},
          {5, 1, [proof_ttl_secs: 86_401]}
        ] do
      assert {:error, :invalid_policy} = Policy.new(difficulty, budget, opts)
    end

    assert Policy.recommended_production_minimum() == 5
  end

  test "policy rejects malformed, unknown, and repeated options before applying defaults" do
    for opts <- [
          [:proof_ttl_secs],
          [unknown: 1],
          [proof_ttl_secs: 1, proof_ttl_secs: 1],
          [proof_ttl_secs: 1, proof_ttl_secs: 2]
        ] do
      assert Policy.new(5, 1, opts) == {:error, :invalid_policy}
    end

    assert {:ok,
            %Policy{challenge_max_age_secs: 120, proof_ttl_secs: 10_800, clock_skew_secs: 60}} =
             Policy.new(5, 1)

    assert {:ok, %Policy{challenge_max_age_secs: 120, proof_ttl_secs: 90, clock_skew_secs: 0}} =
             Policy.new(5, 1, proof_ttl_secs: 90, clock_skew_secs: 0)
  end

  def spend({owner, result}, tid, limit, expires, now) do
    send(owner, {:spend, tid, limit, expires, now})

    case result do
      :fault -> raise "store"
      :network -> {:error, :unavailable}
      decision -> {:ok, decision}
    end
  end
end
