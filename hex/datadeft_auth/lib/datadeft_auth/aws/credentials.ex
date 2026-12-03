defmodule DatadeftAuth.AWS.Credentials do
  @moduledoc """
  Redacted temporary SigV4 credentials. Only `DatadeftAuth.AWS.CredentialSource`
  produces them; applications cannot pass keys to the client.
  """
  @enforce_keys [:access_key_id, :secret_access_key, :session_token]
  defstruct @enforce_keys
  @opaque t :: %__MODULE__{}

  @doc false
  @spec new(binary(), binary(), binary()) :: {:ok, t()} | {:error, :invalid_credentials}
  def new(access, secret, token) do
    if is_binary(access) and byte_size(access) in 1..128 and
         Regex.match?(~r/\A[A-Za-z0-9]+\z/, access) and
         valid_secret?(secret) and valid_token?(token) do
      {:ok, %__MODULE__{access_key_id: access, secret_access_key: secret, session_token: token}}
    else
      {:error, :invalid_credentials}
    end
  end

  defp valid_secret?(value) when is_binary(value) and byte_size(value) in 1..128,
    do: Regex.match?(~r/\A[\x20-\x7e]+\z/, value)

  defp valid_secret?(_), do: false

  defp valid_token?(value) when is_binary(value) and byte_size(value) in 1..32_768,
    do: Regex.match?(~r/\A[\x21-\x7e]+\z/, value)

  defp valid_token?(_), do: false
end

defimpl Inspect, for: DatadeftAuth.AWS.Credentials do
  def inspect(_, _), do: "#DatadeftAuth.AWS.Credentials<redacted>"
end
