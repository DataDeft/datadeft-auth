defmodule DatadeftAuth.AWS.HTTPS do
  @moduledoc false

  # Older inets transparently repeats a POST after 503 + Retry-After and
  # does not expose an option to disable it. 9.6.1 is the verified floor.
  def supported? do
    with version when is_list(version) <- Application.spec(:inets, :vsn),
         {:ok, version} <- Version.parse(List.to_string(version)) do
      Version.compare(version, "9.6.1") != :lt
    else
      _ -> false
    end
  end

  def post("https://" <> _ = url, headers, body) do
    if supported?(), do: https_post(url, headers, body), else: {:error, :unavailable}
  end

  def post(_, _, _), do: {:error, :unavailable}

  defp https_post(url, headers, body) do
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
           [timeout: 10_000, connect_timeout: 3_000, autoredirect: false, autoretry: 0, ssl: ssl],
           # httpc opens a dedicated non-persistent connection when per-request
           # socket options are set. Do not queue authenticated POSTs on pooled sockets.
           body_format: :binary,
           socket_opts: [nodelay: true]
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
end
