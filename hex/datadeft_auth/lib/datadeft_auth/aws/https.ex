defmodule DatadeftAuth.AWS.HTTPS do
  @moduledoc false

  # Calls only fixed AWS HTTPS endpoints from the signed client. No redirects
  # or automatic replay of an authenticated POST, including on a timeout.
  def post("https://" <> _ = url, headers, body) do
    {{"content-type", type}, headers} = List.keytake(headers, "content-type", 0)
    headers = Enum.map(headers, fn {k, v} -> {String.to_charlist(k), String.to_charlist(v)} end)
    request = {String.to_charlist(url), headers, String.to_charlist(type), body}

    ssl = [
      verify: :verify_peer,
      cacerts: :public_key.cacerts_get(),
      customize_hostname_check: [match_fun: :public_key.pkix_verify_hostname_match_fun(:https)]
    ]

    case :httpc.request(
           :post,
           request,
           [timeout: 10_000, connect_timeout: 3_000, autoredirect: false, ssl: ssl],
           body_format: :binary
         ) do
      {:ok, {{_, status, _}, headers, response}} ->
        headers =
          Enum.map(headers, fn {key, value} ->
            {key |> List.to_string() |> String.downcase(:ascii), List.to_string(value)}
          end)

        {:ok, status, headers, response}

      _ ->
        {:error, :unavailable}
    end
  end

  def post(_, _, _), do: {:error, :unavailable}
end
