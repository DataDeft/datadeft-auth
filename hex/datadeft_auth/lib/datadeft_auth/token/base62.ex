defmodule DatadeftAuth.Token.Base62 do
  @moduledoc """
  Rust-compatible big-integer Base62 over `0-9A-Za-z`.

  Leading zero bytes are lost. Leading `0` digits are accepted by this primitive;
  token parsers must reject those noncanonical spellings and enforce input caps
  before decoding. Use hex/base64 for arbitrary byte strings.
  """
  @alphabet "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
  # Nine base-62 digits still fit in a small integer on 64-bit BEAM.
  @group_width 9
  @group_radix Integer.pow(62, @group_width)

  @spec encode(binary()) :: String.t()
  def encode(bytes) when is_binary(bytes) do
    bytes |> :binary.decode_unsigned() |> groups([]) |> IO.iodata_to_binary()
  end

  @spec decode(term()) :: {:ok, binary()} | {:error, :invalid_base62}
  def decode(encoded) when is_binary(encoded), do: number(encoded, 0)
  def decode(_), do: {:error, :invalid_base62}

  defp groups(value, acc) when value < @group_radix, do: digits(value, acc)

  defp groups(value, acc) do
    acc = fixed_digits(rem(value, @group_radix), @group_width, acc)
    groups(div(value, @group_radix), acc)
  end

  defp digits(0, acc), do: acc
  defp digits(value, acc), do: digits(div(value, 62), [digit(value) | acc])

  # Interior groups are zero-padded; the most significant one is not.
  defp fixed_digits(_, 0, acc), do: acc

  defp fixed_digits(value, left, acc),
    do: fixed_digits(div(value, 62), left - 1, [digit(value) | acc])

  defp digit(value), do: :binary.at(@alphabet, rem(value, 62))

  defp number(<<>>, 0), do: {:ok, <<>>}
  defp number(<<>>, integer), do: {:ok, :binary.encode_unsigned(integer)}

  defp number(<<byte, rest::binary>>, integer) when byte in ?0..?9,
    do: number(rest, integer * 62 + byte - ?0)

  defp number(<<byte, rest::binary>>, integer) when byte in ?A..?Z,
    do: number(rest, integer * 62 + byte - ?A + 10)

  defp number(<<byte, rest::binary>>, integer) when byte in ?a..?z,
    do: number(rest, integer * 62 + byte - ?a + 36)

  defp number(_, _), do: {:error, :invalid_base62}
end
