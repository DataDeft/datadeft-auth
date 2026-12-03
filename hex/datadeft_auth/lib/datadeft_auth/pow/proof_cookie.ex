defmodule DatadeftAuth.PoW.ProofCookie do
  @moduledoc """
  Rust-compatible encrypted PoW proof cookies bound to the solve identity.

  A cookie authenticates recent work, not admission. Spend from the shared
  per-solve budget before protecting a route with this proof. The optional
  solve-class byte has application-defined meaning.
  """

  alias DatadeftAuth.Token.{BoundCookie, Keyring}

  @max_timestamp 4_294_967_295
  @max_age 86_400
  @default_skew 60

  @enforce_keys [:tid, :solve_class]
  defstruct [:tid, :solve_class]

  @type t :: %__MODULE__{tid: binary(), solve_class: byte() | nil}

  defmodule Minted do
    @moduledoc false
    @enforce_keys [:value]
    defstruct [:value]
    @opaque t :: %__MODULE__{value: binary()}
  end

  @doc "Mint a v1 proof without a class, or a v2 proof with an opaque class byte."
  @spec mint(Keyring.t(), binary(), byte() | nil, non_neg_integer()) ::
          {:ok, Minted.t()} | {:error, atom()}
  def mint(%Keyring{purpose: :pow_proof} = ring, tid, class, now) do
    with {:ok, body} <- body(tid, class),
         :ok <- timestamp(now),
         {:ok, value} <- BoundCookie.mint(body, ring, now, now, now) do
      {:ok, %Minted{value: value}}
    end
  end

  def mint(_, _, _, _), do: {:error, :invalid_token}

  @doc "Access the bearer cookie for the HTTP adapter. Do not log it."
  @spec cookie_value(Minted.t()) :: binary()
  def cookie_value(%Minted{value: value}), do: value

  @doc "Open a proof with the same inclusive idle and absolute lifetime."
  @spec verify(Keyring.t(), binary(), non_neg_integer(), pos_integer(), non_neg_integer()) ::
          {:ok, t()} | {:error, :invalid_timestamp | :invalid_token | :unavailable}
  def verify(ring, value, now, max_age, skew \\ @default_skew)

  def verify(%Keyring{purpose: :pow_proof} = ring, value, now, max_age, skew)
      when is_integer(max_age) and max_age in 1..@max_age do
    with {:ok, %BoundCookie{body: body}} <-
           BoundCookie.open(value, ring, now, {max_age, max_age}, skew) do
      parse_body(body)
    end
  end

  def verify(%Keyring{purpose: :pow_proof}, _, _, _, _), do: {:error, :invalid_timestamp}
  def verify(_, _, _, _, _), do: {:error, :invalid_token}

  defp body(tid, class) when is_binary(tid) and byte_size(tid) == 64 do
    case Base.decode16(tid, case: :lower) do
      {:ok, bytes} when is_nil(class) ->
        {:ok, <<1, bytes::binary>>}

      {:ok, bytes} when is_integer(class) and class in 0..255 ->
        {:ok, <<2, bytes::binary, class>>}

      _ ->
        {:error, :invalid_token}
    end
  end

  defp body(_, _), do: {:error, :invalid_token}

  defp parse_body(<<1, digest::binary-size(32)>>), do: proof(digest, nil)
  defp parse_body(<<2, digest::binary-size(32), class>>), do: proof(digest, class)
  defp parse_body(_), do: {:error, :invalid_token}

  defp proof(digest, class) do
    {:ok, %__MODULE__{tid: Base.encode16(digest, case: :lower), solve_class: class}}
  end

  defp timestamp(now) when is_integer(now) and now in 0..@max_timestamp, do: :ok
  defp timestamp(_), do: {:error, :invalid_timestamp}
end

defimpl Inspect, for: DatadeftAuth.PoW.ProofCookie do
  def inspect(_, _), do: "#DatadeftAuth.PoW.ProofCookie<redacted>"
end

defimpl Inspect, for: DatadeftAuth.PoW.ProofCookie.Minted do
  def inspect(_, _), do: "#DatadeftAuth.PoW.ProofCookie.Minted<redacted>"
end
