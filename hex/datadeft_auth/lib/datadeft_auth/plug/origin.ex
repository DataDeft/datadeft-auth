defmodule DatadeftAuth.Plug.Origin do
  @moduledoc false

  @max_origin_bytes 270
  @origin_pattern ~r/\A(https?):\/\/([a-z0-9.-]+)(?::([0-9]{1,5}))?\z/

  def valid?(origin, local) when is_binary(origin) and byte_size(origin) <= @max_origin_bytes do
    case Regex.run(@origin_pattern, origin, capture: :all_but_first) do
      [scheme, host | optional_port] ->
        valid_host?(host) and valid_scheme?(scheme, host, local) and
          valid_optional_port?(optional_port, scheme)

      _ ->
        false
    end
  end

  def valid?(_, _), do: false

  defp valid_scheme?("https", _, false), do: true
  defp valid_scheme?("http", host, true) when host in ["127.0.0.1", "localhost"], do: true
  defp valid_scheme?(_, _, _), do: false

  defp valid_host?(host) when byte_size(host) <= 253 do
    labels = :binary.split(host, ".", [:global])

    if Regex.match?(~r/\A[0-9.]+\z/, host) do
      length(labels) == 4 and Enum.all?(labels, &canonical_number?(&1, 0..255))
    else
      Enum.all?(labels, &Regex.match?(~r/\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\z/, &1))
    end
  end

  defp valid_host?(_), do: false

  defp valid_optional_port?([], _scheme), do: true

  defp valid_optional_port?([port], scheme) do
    canonical_number?(port, 1..65_535) and
      {port, scheme} not in [{"80", "http"}, {"443", "https"}]
  end

  defp canonical_number?(value, range) do
    case Integer.parse(value) do
      {n, ""} -> n in range and Integer.to_string(n) == value
      _ -> false
    end
  end
end
