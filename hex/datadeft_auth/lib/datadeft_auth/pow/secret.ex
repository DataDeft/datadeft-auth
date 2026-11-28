defmodule DatadeftAuth.PoW.Secret do
  @moduledoc "An independent, loaded 32-byte key for PoW challenge authentication."

  @enforce_keys [:key]
  defstruct [:key]

  @opaque t :: %__MODULE__{key: <<_::256>>}

  @spec new(binary()) :: {:ok, t()} | {:error, :invalid_secret}
  def new(<<_::256>> = key), do: {:ok, %__MODULE__{key: key}}
  def new(_), do: {:error, :invalid_secret}

  @doc false
  def mac(%__MODULE__{key: key}, data), do: :crypto.mac(:hmac, :sha256, key, data)
end

defimpl Inspect, for: DatadeftAuth.PoW.Secret do
  def inspect(_, _), do: "#DatadeftAuth.PoW.Secret<redacted>"
end
