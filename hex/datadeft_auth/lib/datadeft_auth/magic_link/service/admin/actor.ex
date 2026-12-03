defmodule DatadeftAuth.MagicLink.Service.Admin.Actor do
  @moduledoc "An app-authorized audit actor and optional reason. Neither is logged."
  @enforce_keys [:id, :reason]
  defstruct @enforce_keys
  @opaque t :: %__MODULE__{id: binary(), reason: binary() | nil}

  @controls ~r/[\x{0}-\x{1f}\x{7f}-\x{9f}\x{00ad}\x{061c}\x{180e}\x{200b}-\x{200f}\x{2028}-\x{202e}\x{2060}-\x{2069}\x{feff}]/u

  @doc "Validate the Rust input bounds: 1–128 bytes of ID and at most 512 bytes of reason."
  @spec new(binary(), binary() | nil) :: {:ok, t()} | {:error, :invalid_input}
  def new(id, reason \\ nil) do
    if is_binary(id) and byte_size(id) > 0 and text?(id, 128) and
         (is_nil(reason) or text?(reason, 512)) do
      {:ok, %__MODULE__{id: id, reason: reason}}
    else
      {:error, :invalid_input}
    end
  end

  defp text?(value, cap) do
    is_binary(value) and byte_size(value) <= cap and String.valid?(value) and
      not Regex.match?(@controls, value)
  end
end

defimpl Inspect, for: DatadeftAuth.MagicLink.Service.Admin.Actor do
  def inspect(_, _), do: "#DatadeftAuth.MagicLink.Service.Admin.Actor<redacted>"
end
