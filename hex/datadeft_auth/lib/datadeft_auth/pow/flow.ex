defmodule DatadeftAuth.PoW.Flow do
  @moduledoc """
  Framework-neutral PoW issuance and admission. Challenges and proofs are
  independent of magic-link flows and sessions. Always use a shared budget
  store for admission in a multi-node deployment.
  """

  alias DatadeftAuth.PoW.{Challenge, Policy, ProofCookie, Secret}
  alias DatadeftAuth.Token.Keyring

  defmodule Minted do
    @moduledoc "A proof to set and the optional server-derived mint-to-verify delta."
    @enforce_keys [:cookie, :mint_to_verify_ms]
    defstruct [:cookie, :mint_to_verify_ms]

    @type t :: %__MODULE__{
            cookie: ProofCookie.Minted.t(),
            mint_to_verify_ms: non_neg_integer() | nil
          }
  end

  @doc "Create a challenge from 16 fresh CSPRNG bytes and an explicit millisecond time."
  @spec create(Secret.t(), Policy.t(), non_neg_integer(), binary()) ::
          {:ok, Challenge.wire()} | {:error, :internal}
  def create(secret, %Policy{difficulty: difficulty}, now_ms, entropy) do
    case Challenge.mint(secret, difficulty, now_ms, entropy) do
      {:ok, _} = challenge -> challenge
      {:error, _} -> {:error, :internal}
    end
  end

  @doc """
  Verify the exact browser wire fields (the server supplies difficulty), then
  mint a proof. The optional classifier sees only the verified server delta;
  it must not treat nil as a fast solve. This does not spend from the budget.
  Pass `{active, previous}` during rotation. The previous secret is used only
  on a tag mismatch and never extends the configured challenge lifetime.
  """
  @spec verify(
          Secret.t() | {Secret.t(), Secret.t()},
          Policy.t(),
          Keyring.t(),
          map(),
          non_neg_integer(),
          (non_neg_integer() | nil -> byte() | nil)
        ) :: {:ok, Minted.t()} | {:error, :bad_request | :solution_rejected | :internal}
  def verify(secret, policy, ring, request, now_ms, classify \\ fn _ -> nil end)

  def verify(
        secret,
        %Policy{} = policy,
        ring,
        %{"chg" => chg, "tim" => tim, "tag" => tag, "sol" => sol, "non" => non} = request,
        now_ms,
        classify
      )
      when map_size(request) == 5 and is_binary(chg) and is_binary(tim) and is_binary(tag) and
             is_binary(sol) and is_binary(non) do
    case check_solution(secret, request, policy, now_ms) do
      {:ok, %{tid: tid, mint_to_verify_ms: delta}} ->
        mint_proof(ring, tid, delta, now_ms, classify)

      {:error, :unavailable} ->
        {:error, :internal}

      {:error, _} ->
        {:error, :solution_rejected}
    end
  end

  def verify(_, _, _, _, _, _), do: {:error, :bad_request}

  @doc "Verify a cookie and atomically spend one admission. Store failure always refuses."
  @spec admit(Policy.t(), Keyring.t(), binary(), {module(), term()}, non_neg_integer()) ::
          {:ok, ProofCookie.t()} | {:error, :proof_required | :budget_exhausted | :unavailable}
  def admit(%Policy{} = policy, ring, cookie, store, now) do
    case ProofCookie.verify(ring, cookie, now, policy.proof_ttl_secs, policy.clock_skew_secs) do
      {:ok, proof} -> spend(store, proof, policy, now)
      {:error, :invalid_token} -> {:error, :proof_required}
      {:error, :invalid_timestamp} -> {:error, :unavailable}
    end
  end

  @doc "Stable internal label. Never send these reasons to the client."
  def reason(:proof_required), do: "pow_proof_required"
  def reason(:budget_exhausted), do: "pow_budget_exhausted"
  def reason(:unavailable), do: "pow_budget_unavailable"
  def reason(:solution_rejected), do: "pow_solution_rejected"
  def reason(:internal), do: "pow_internal"
  def reason(:bad_request), do: "pow_bad_request"

  defp check_solution({%Secret{} = active, %Secret{} = previous}, request, policy, now_ms) do
    case check_solution(active, request, policy, now_ms) do
      {:error, :invalid_tag} -> check_solution(previous, request, policy, now_ms)
      result -> result
    end
  end

  defp check_solution(secret, request, policy, now_ms) do
    solution = Map.put(request, "dif", policy.difficulty)

    Challenge.verify(
      secret,
      solution,
      now_ms,
      policy.challenge_max_age_secs,
      policy.difficulty,
      policy.clock_skew_secs
    )
  end

  defp mint_proof(ring, tid, delta, now_ms, classify) do
    class = classify.(delta)

    with {:ok, cookie} <- ProofCookie.mint(ring, tid, class, div(now_ms, 1_000)) do
      {:ok, %Minted{cookie: cookie, mint_to_verify_ms: delta}}
    else
      _ -> {:error, :internal}
    end
  rescue
    _ -> {:error, :internal}
  catch
    _, _ -> {:error, :internal}
  end

  defp spend({module, state}, proof, policy, now) do
    expires = Policy.budget_expiry(policy, now)

    case module.spend(state, proof.tid, policy.per_solve, expires, now) do
      {:ok, :spent} -> {:ok, proof}
      {:ok, :exhausted} -> {:error, :budget_exhausted}
      _ -> {:error, :unavailable}
    end
  rescue
    _ -> {:error, :unavailable}
  catch
    _, _ -> {:error, :unavailable}
  end

  defp spend(_, _, _, _), do: {:error, :unavailable}
end

defimpl Inspect, for: DatadeftAuth.PoW.Flow.Minted do
  def inspect(_, _), do: "#DatadeftAuth.PoW.Flow.Minted<redacted>"
end
