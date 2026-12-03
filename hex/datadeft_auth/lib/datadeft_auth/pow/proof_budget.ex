defmodule DatadeftAuth.PoW.ProofBudget do
  @moduledoc """
  A deployment-wide atomic per-solve counter. A store must pin expiry at the
  first spend, never refill before expiry, and never treat a store error as a
  spend. Store only the solve identity, not the bearer proof or personal data.
  """

  @type decision :: {:ok, :spent | :exhausted} | {:error, :unavailable}

  @callback spend(
              state :: term(),
              tid :: binary(),
              per_solve :: pos_integer(),
              expires_at_unix :: non_neg_integer(),
              now_unix :: non_neg_integer()
            ) :: decision()

  @doc "Get the shared Rust counter key for a canonical solve identity."
  @spec key(binary()) :: {:ok, binary()} | {:error, :invalid_tid}
  def key(tid) when is_binary(tid) and byte_size(tid) == 64 do
    case Base.decode16(tid, case: :lower) do
      {:ok, _} -> {:ok, "pow:budget:" <> tid}
      :error -> {:error, :invalid_tid}
    end
  end

  def key(_), do: {:error, :invalid_tid}
end
