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
  def decode(encoded) when is_binary(encoded) do
    lead = rem(byte_size(encoded), @group_width)
    number(encoded, if(lead == 0, do: @group_width, else: lead), 0)
  end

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

  # Like encode: each group folds into a small integer, then costs one bignum
  # step. Only the most significant group may be shorter.
  defp number(<<>>, _, 0), do: {:ok, <<>>}
  defp number(<<>>, _, integer), do: {:ok, :binary.encode_unsigned(integer)}

  defp number(encoded, width, integer) do
    <<group::binary-size(width), rest::binary>> = encoded

    with {:ok, value} <- group_value(group, 0),
         do: number(rest, @group_width, integer * @group_radix + value)
  end

  defp group_value(<<>>, value), do: {:ok, value}

  defp group_value(<<byte, rest::binary>>, value) when byte in ?0..?9,
    do: group_value(rest, value * 62 + byte - ?0)

  defp group_value(<<byte, rest::binary>>, value) when byte in ?A..?Z,
    do: group_value(rest, value * 62 + byte - ?A + 10)

  defp group_value(<<byte, rest::binary>>, value) when byte in ?a..?z,
    do: group_value(rest, value * 62 + byte - ?a + 36)

  defp group_value(_, _), do: {:error, :invalid_base62}
end
