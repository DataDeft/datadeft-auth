defmodule DatadeftAuth.PoW.ChallengeTime do
  @moduledoc false

  @rfc3339 ~r/\A([0-9]{4}-[0-9]{2}-[0-9]{2}).([0-9]{2}:[0-9]{2}):([0-9]{2})(?:\.([0-9]+))?([Zz]|[+-][0-9]{2}:[0-9]{2})\z/s

  def format(now_ms) do
    case DateTime.from_unix(div(now_ms, 1_000)) do
      {:ok, utc} ->
        time = DateTime.to_iso8601(utc)
        <<date_time::binary-size(19), "Z">> = time

        fraction =
          now_ms
          |> rem(1_000)
          |> Integer.to_string()
          |> String.pad_leading(3, "0")
          |> String.trim_trailing("0")

        {:ok, date_time <> suffix(fraction)}

      _ ->
        {:error, :invalid_timestamp}
    end
  end

  defp suffix(""), do: "Z"
  defp suffix(fraction), do: "." <> fraction <> "Z"

  # Rust's time::Rfc3339 accepts a one-byte separator and floors sub-ms
  # fractions. Parse offsets explicitly so -00:00 also agrees with Rust.
  def parse(value) when is_binary(value) and byte_size(value) <= 32 do
    with true <- String.valid?(value),
         [date, hour_minute, seconds, fraction, zone] <-
           Regex.run(@rfc3339, value, capture: :all_but_first),
         {:ok, offset} <- offset_seconds(zone),
         {:ok, local_time, 0} <-
           DateTime.from_iso8601(
             date <> "T" <> hour_minute <> ":" <> civil_second(seconds) <> "Z"
           ),
         unix = DateTime.to_unix(local_time) - offset,
         {:ok, ms} <- milliseconds(seconds, fraction, unix) do
      {:ok, unix * 1_000 + ms}
    else
      _ -> {:error, :invalid_timestamp}
    end
  end

  def parse(_), do: {:error, :invalid_timestamp}

  defp offset_seconds(zone) when zone in ["Z", "z"], do: {:ok, 0}

  defp offset_seconds(<<direction, hours::binary-size(2), ?:, minutes::binary-size(2)>>) do
    hh = String.to_integer(hours)
    mm = String.to_integer(minutes)
    sign = if direction == ?-, do: -1, else: 1

    if hh <= 23 and mm <= 59, do: {:ok, sign * (hh * 3_600 + mm * 60)}, else: :error
  end

  defp civil_second("60"), do: "59"
  defp civil_second(seconds), do: seconds

  defp milliseconds("60", _, unix) do
    # Rust represents a leap second as the preceding nanosecond, and only
    # accepts it if that nanosecond is the last in its UTC month.
    with {:ok, %{day: day, hour: 23, minute: 59, second: 59} = utc} <-
           DateTime.from_unix(unix),
         true <- Date.days_in_month(DateTime.to_date(utc)) == day do
      {:ok, 999}
    else
      _ -> :error
    end
  end

  defp milliseconds(_, fraction, _) do
    <<ms::binary-size(3), _::binary>> = fraction <> "000"
    {:ok, String.to_integer(ms)}
  end
end
