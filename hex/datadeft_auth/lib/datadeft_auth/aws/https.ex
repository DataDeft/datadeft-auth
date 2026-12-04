defmodule DatadeftAuth.AWS.HTTPS do
  @moduledoc false

  # The package's only :httpc wrapper. Every request opens a dedicated
  # connection (httpc does so when per-request socket options are set, so
  # authenticated POSTs never queue on pooled sockets), never follows a
  # redirect and, on supported inets, never retries.

  # Older inets transparently repeats a POST after 503 + Retry-After and
  # does not expose an option to disable it. 9.6.1 is the verified floor:
  # request/5 never sends a POST below it, and Client.new/3 refuses the
  # built-in transport there.
  def supported?, do: supported?(Application.spec(:inets, :vsn))

  # OTP maintenance releases add a fourth part (9.6.1.1), which Version.parse/1
  # rejects. Lists compare element by element and a prefix sorts first.
  def supported?(version) when is_list(version) do
    parts = version |> List.to_string() |> String.split(".") |> Enum.map(&Integer.parse/1)

    Enum.all?(parts, &match?({part, ""} when part >= 0, &1)) and
      Enum.map(parts, &elem(&1, 0)) >= [9, 6, 1]
  end

  def supported?(_), do: false

  # The built-in transport for signed AWS API calls. It uses the default httpc
  # profile, so an application's egress proxy settings apply.
  def post("https://" <> _ = url, headers, body),
    do: request(:post, url, headers, body, timeout: 10_000, connect_timeout: 3_000)

  def post(_, _, _), do: {:error, :unavailable}

  # Options: `:profile` (default `:default`), `:timeout` and `:connect_timeout`
  # in milliseconds, which add up, and `:max_body` in bytes (default no limit).
  # A POST that inets could replay is refused with `{:error, :replay_unsafe}`.
  def request(method, url, headers, body, opts) do
    supported? = supported?()

    if method == :post and not supported?,
      do: {:error, :replay_unsafe},
      else: send_request(method, url, headers, body, opts, supported?)
  end

  defp send_request(method, url, headers, body, opts, supported?) do
    profile = Keyword.get(opts, :profile, :default)

    with :ok <- start_profile(profile),
         {:ok, {{_, status, _}, response_headers, response}} <-
           :httpc.request(
             method,
             httpc_request(method, url, headers, body),
             http_options(url, opts, supported?),
             [body_format: :binary, socket_opts: [nodelay: true]],
             profile
           ),
         true <- is_nil(opts[:max_body]) or byte_size(response) <= opts[:max_body] do
      {:ok, status, normalize(response_headers), response}
    else
      _ -> {:error, :unavailable}
    end
  catch
    _, _ -> {:error, :unavailable}
  end

  defp ssl_options do
    [
      verify: :verify_peer,
      cacerts: :public_key.cacerts_get(),
      customize_hostname_check: [match_fun: :public_key.pkix_verify_hostname_match_fun(:https)]
    ]
  end

  defp start_profile(:default), do: :ok

  defp start_profile(profile) do
    case :inets.start(:httpc, profile: profile) do
      {:ok, _} -> :ok
      {:error, {:already_started, _}} -> :ok
      _ -> {:error, :unavailable}
    end
  end

  defp http_options(url, opts, supported?) do
    base = [
      timeout: opts[:timeout],
      connect_timeout: opts[:connect_timeout],
      autoredirect: false
    ]

    base = if supported?, do: [{:autoretry, 0} | base], else: base
    if String.starts_with?(url, "https://"), do: [{:ssl, ssl_options()} | base], else: base
  end

  # A request with a body takes its content type out of the headers.
  defp httpc_request(:get, url, headers, _body), do: {String.to_charlist(url), charlists(headers)}

  defp httpc_request(_, url, headers, body) do
    {type, headers} =
      case List.keytake(headers, "content-type", 0) do
        {{_, type}, rest} -> {type, rest}
        nil -> {"application/octet-stream", headers}
      end

    {String.to_charlist(url), charlists(headers), String.to_charlist(type), body}
  end

  defp charlists(headers),
    do: Enum.map(headers, fn {k, v} -> {String.to_charlist(k), String.to_charlist(v)} end)

  defp normalize(headers) do
    Enum.map(headers, fn {key, value} ->
      {key |> List.to_string() |> String.downcase(:ascii), List.to_string(value)}
    end)
  end
end
