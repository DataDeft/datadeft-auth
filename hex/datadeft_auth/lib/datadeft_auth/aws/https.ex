defmodule DatadeftAuth.AWS.HTTPS do
  @moduledoc false

  # Older inets transparently repeats a POST after 503 + Retry-After and
  # does not expose an option to disable it. 9.6.1 is the verified floor.
  # Client.new/3 checks this once before handing out post/3.
  def supported?, do: supported?(Application.spec(:inets, :vsn))

  # OTP maintenance releases add a fourth part (9.6.1.1), which Version.parse/1
  # rejects. Lists compare element by element and a prefix sorts first.
  def supported?(version) when is_list(version) do
    parts = version |> List.to_string() |> String.split(".") |> Enum.map(&Integer.parse/1)

    Enum.all?(parts, &match?({part, ""} when part >= 0, &1)) and
      Enum.map(parts, &elem(&1, 0)) >= [9, 6, 1]
  end

  def supported?(_), do: false

  def post("https://" <> _ = url, headers, body) do
    {{"content-type", type}, headers} = List.keytake(headers, "content-type", 0)
    request = {String.to_charlist(url), charlists(headers), String.to_charlist(type), body}

    case :httpc.request(
           :post,
           request,
           [
             timeout: 10_000,
             connect_timeout: 3_000,
             autoredirect: false,
             autoretry: 0,
             ssl: ssl_options()
           ],
           # httpc opens a dedicated non-persistent connection when per-request
           # socket options are set. Do not queue authenticated POSTs on pooled sockets.
           body_format: :binary,
           socket_opts: [nodelay: true]
         ) do
      {:ok, {{_, status, _}, headers, response}} -> {:ok, status, normalize(headers), response}
      _ -> {:error, :unavailable}
    end
  end

  def post(_, _, _), do: {:error, :unavailable}

  # Shared with the credential source's own httpc profile.
  def ssl_options do
    [
      verify: :verify_peer,
      cacerts: :public_key.cacerts_get(),
      customize_hostname_check: [match_fun: :public_key.pkix_verify_hostname_match_fun(:https)]
    ]
  end

  def charlists(headers),
    do: Enum.map(headers, fn {k, v} -> {String.to_charlist(k), String.to_charlist(v)} end)

  def normalize(headers) do
    Enum.map(headers, fn {key, value} ->
      {key |> List.to_string() |> String.downcase(:ascii), List.to_string(value)}
    end)
  end
end
