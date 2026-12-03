defmodule DatadeftAuth.PoW.Policy do
  @moduledoc """
  Validated PoW difficulty, per-solve budget, and freshness bounds.

  Tune production difficulty against real browsers. The recommended minimum is 5;
  smaller positive values are useful for development or tests.
  """

  @enforce_keys [
    :difficulty,
    :per_solve,
    :challenge_max_age_secs,
    :proof_ttl_secs,
    :clock_skew_secs
  ]
  defstruct @enforce_keys

  @type t :: %__MODULE__{
          difficulty: 1..64,
          per_solve: 1..1_000,
          challenge_max_age_secs: 1..600,
          proof_ttl_secs: 1..86_400,
          clock_skew_secs: 0..300
        }

  @opts [challenge_max_age_secs: 120, proof_ttl_secs: 10_800, clock_skew_secs: 60]
  @u64_max 18_446_744_073_709_551_615

  @doc "Options default to a 2-minute challenge, 3-hour proof, and 60-second future skew."
  @spec new(pos_integer(), pos_integer(), keyword()) :: {:ok, t()} | {:error, :invalid_policy}
  def new(difficulty, per_solve, opts \\ [])

  def new(difficulty, per_solve, opts)
      when is_integer(difficulty) and difficulty in 1..64 and
             is_integer(per_solve) and per_solve in 1..1_000 do
    with {:ok, opts} <- options(opts),
         %{challenge_max_age_secs: age, proof_ttl_secs: ttl, clock_skew_secs: skew} = policy <-
           Map.new(opts),
         true <-
           integer_in?(age, 1..600) and integer_in?(ttl, 1..86_400) and integer_in?(skew, 0..300) do
      {:ok,
       struct!(__MODULE__, Map.merge(policy, %{difficulty: difficulty, per_solve: per_solve}))}
    else
      _ -> {:error, :invalid_policy}
    end
  end

  def new(_, _, _), do: {:error, :invalid_policy}

  @doc "Recommended production floor; this is guidance, not a hard-coded policy."
  @spec recommended_production_minimum() :: 5
  def recommended_production_minimum, do: 5

  @doc false
  def budget_expiry(%__MODULE__{} = policy, now) do
    # A still-live challenge can produce another cookie. Hold the counter
    # through that entire window, including clock skew in both directions.
    min(
      now + policy.proof_ttl_secs + policy.challenge_max_age_secs + 2 * policy.clock_skew_secs,
      @u64_max
    )
  end

  defp options(opts) do
    with true <- Keyword.keyword?(opts),
         :ok <- reject_duplicate_options(opts) do
      Keyword.validate(opts, @opts)
    else
      _ -> :error
    end
  end

  defp reject_duplicate_options(opts) do
    keys = Keyword.keys(opts)

    if length(Enum.uniq(keys)) == length(keys) do
      :ok
    else
      :error
    end
  end

  defp integer_in?(value, range), do: is_integer(value) and value in range
end
