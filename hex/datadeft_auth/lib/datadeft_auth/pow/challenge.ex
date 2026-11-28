defmodule DatadeftAuth.PoW.Challenge do
  @moduledoc """
  Deterministic Rust-compatible PoW challenge minting and solution verification.

  Use Unix milliseconds, independent CSPRNG entropy, and a separate challenge
  secret in production. Difficulty 5 is the recommended production minimum;
  tune it against representative browsers. Verification only proves work for
  one challenge. It does not grant admission or spend the per-solve budget.
  """

  alias DatadeftAuth.Native
  alias DatadeftAuth.PoW.{ChallengeTime, Secret}

  @max_difficulty 64
  @max_age 600
  @default_skew 60
  @max_skew 300
  @max_clock 18_446_744_073_709_551_615

  @type wire :: %{required(binary()) => binary() | non_neg_integer()}
  @type verified :: %{tid: binary(), mint_to_verify_ms: non_neg_integer() | nil}

  @doc "Mint the exact four-field wire challenge from 16 bytes of injected entropy."
  @spec mint(Secret.t(), non_neg_integer(), non_neg_integer(), binary()) ::
          {:ok, wire()} | {:error, atom()}
  def mint(%Secret{} = secret, difficulty, now_ms, <<_::128>> = entropy) do
    with :ok <- difficulty_bound(difficulty),
         :ok <- clock_bound(now_ms),
         {:ok, time} <- ChallengeTime.format(now_ms),
         {:ok, chg} <- digest_hex("Time=" <> time <> ":Nonce=" <> hex(entropy)) do
      tag = secret |> tag(chg, difficulty, time) |> hex()
      {:ok, %{"chg" => chg, "dif" => difficulty, "tim" => time, "tag" => tag}}
    end
  end

  def mint(_, _, _, _), do: {:error, :invalid_input}

  @doc """
  Authenticate the challenge, check freshness and difficulty, and verify work.

  The timing delta is nil when the authenticated mint time is in the allowed
  future skew. The solve identity is public and is not a bearer credential.
  """
  @spec verify(
          Secret.t(),
          wire(),
          non_neg_integer(),
          pos_integer(),
          non_neg_integer(),
          non_neg_integer()
        ) ::
          {:ok, verified()} | {:error, atom()}
  def verify(secret, solution, now_ms, max_age, min_difficulty, skew \\ @default_skew)

  def verify(
        %Secret{} = secret,
        %{"chg" => chg, "dif" => dif, "tim" => time, "tag" => mac, "sol" => sol, "non" => non},
        now_ms,
        max_age,
        min_difficulty,
        skew
      ) do
    with :ok <- difficulty_bound(min_difficulty),
         :ok <- skew_bound(skew),
         :ok <- age_bound(max_age),
         :ok <- clock_bound(now_ms),
         {:ok, client_mac} <- unhex(mac, :invalid_tag),
         {:ok, _} <- unhex(chg, :invalid_tag),
         {:ok, client_hash} <- unhex(sol, :invalid_solution),
         :ok <- string_bound(time, 32, :invalid_timestamp),
         :ok <- string_bound(non, 20, :invalid_solution),
         :ok <- difficulty_bound(dif),
         :ok <- equal(client_mac, tag(secret, chg, dif, time), :invalid_tag),
         {:ok, mint_ms} <- ChallengeTime.parse(time),
         age = now_ms - mint_ms,
         :ok <- fresh(age, max_age, skew),
         :ok <- difficulty_floor(dif, max(1, min_difficulty)),
         :ok <- check_work(chg, non, sol, dif, client_hash),
         {:ok, tid} <- digest_hex(chg) do
      {:ok, %{tid: tid, mint_to_verify_ms: if(age < 0, do: nil, else: age)}}
    end
  end

  def verify(_, _, _, _, _, _), do: {:error, :invalid_solution}

  defp tag(secret, chg, dif, time) do
    Secret.mac(secret, [
      "pow-tag-v1",
      <<0, byte_size(chg)::16>>,
      chg,
      <<dif, byte_size(time)::16>>,
      time
    ])
  end

  defp check_work(chg, non, sol, dif, client_hash) do
    if String.starts_with?(sol, :binary.copy("0", dif)) do
      equal(client_hash, :crypto.hash(:sha256, [chg, non]), :invalid_solution)
    else
      {:error, :invalid_solution}
    end
  end

  defp digest_hex(input) do
    case Native.blake3_hash(input) do
      {:ok, digest} -> {:ok, hex(digest)}
      {:error, _} -> {:error, :unavailable}
    end
  end

  defp hex(bytes), do: Base.encode16(bytes, case: :lower)

  defp unhex(value, error) when is_binary(value) and byte_size(value) == 64 do
    case Base.decode16(value, case: :lower) do
      {:ok, bytes} -> {:ok, bytes}
      :error -> {:error, error}
    end
  end

  defp unhex(_, error), do: {:error, error}

  defp equal(left, right, error) do
    if :crypto.hash_equals(left, right), do: :ok, else: {:error, error}
  end

  defp string_bound(value, cap, error) when is_binary(value) and byte_size(value) <= cap do
    if String.valid?(value), do: :ok, else: {:error, error}
  end

  defp string_bound(_, _, error), do: {:error, error}

  defp difficulty_bound(v) when is_integer(v) and v in 0..@max_difficulty, do: :ok
  defp difficulty_bound(_), do: {:error, :difficulty_too_high}

  defp difficulty_floor(v, floor) when v >= floor, do: :ok
  defp difficulty_floor(_, _), do: {:error, :difficulty_too_low}

  defp clock_bound(v) when is_integer(v) and v in 0..@max_clock, do: :ok
  defp clock_bound(_), do: {:error, :invalid_timestamp}

  defp skew_bound(v) when is_integer(v) and v in 0..@max_skew, do: :ok
  defp skew_bound(_), do: {:error, :clock_skew_too_large}

  defp age_bound(v) when is_integer(v) and v in 1..@max_age, do: :ok
  defp age_bound(_), do: {:error, :invalid_max_age}

  defp fresh(age, _max_age, skew) when age < -skew * 1_000, do: {:error, :future_timestamp}
  defp fresh(age, max_age, _skew) when age > max_age * 1_000, do: {:error, :expired}
  defp fresh(_, _, _), do: :ok
end
