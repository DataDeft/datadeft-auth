defmodule DatadeftAuth.AWS.CredentialSource.HTTP do
  @moduledoc false

  # Credential requests use their own httpc profile, so an application's
  # default-profile proxy or cookie settings never apply to the metadata
  # endpoints. Each request opens a fresh connection, never follows a
  # redirect, and keeps at most 64 KiB of the response.

  alias DatadeftAuth.AWS.HTTPS

  @profile :datadeft_auth_credentials
  @max_body 64 * 1024

  @type response :: {:ok, non_neg_integer(), [{binary(), binary()}], binary()} | {:error, term()}

  @spec request(:get | :put | :post, binary(), [{binary(), binary()}], binary(), pos_integer()) ::
          response()
  def request(method, url, headers, body, timeout)
      when method in [:get, :put, :post] and is_binary(url) and is_list(headers) and
             is_binary(body) and is_integer(timeout) and timeout > 0 do
    disable_replay? = HTTPS.supported?()

    # OIDC CreateToken may rotate a refresh token. Old inets can resend a
    # POST on Retry-After even on a fresh connection, so never submit it there.
    with true <- method != :post or disable_replay?,
         :ok <- ensure_profile(),
         {:ok, {{_, status, _}, response_headers, response}} <-
           :httpc.request(
             method,
             request(method, url, headers, body),
             options(url, timeout, disable_replay?),
             [body_format: :binary, socket_opts: [nodelay: true]],
             @profile
           ),
         true <- byte_size(response) <= @max_body do
      {:ok, status, HTTPS.normalize(response_headers), response}
    else
      _ -> {:error, :unavailable}
    end
  catch
    _, _ -> {:error, :unavailable}
  end

  def request(_, _, _, _, _), do: {:error, :unavailable}

  defp ensure_profile do
    case :inets.start(:httpc, profile: @profile) do
      {:ok, _} -> :ok
      {:error, {:already_started, _}} -> :ok
      _ -> {:error, :unavailable}
    end
  end

  defp request(:get, url, headers, _), do: {String.to_charlist(url), HTTPS.charlists(headers)}

  defp request(_, url, headers, body) do
    {type, headers} =
      case List.keytake(headers, "content-type", 0) do
        {{_, type}, rest} -> {type, rest}
        nil -> {"application/octet-stream", headers}
      end

    {String.to_charlist(url), HTTPS.charlists(headers), String.to_charlist(type), body}
  end

  # Link-local metadata endpoints answer within a second; the SSO endpoints are
  # remote TLS hosts, so they get a longer connect budget.
  defp options(url, timeout, disable_replay?) do
    tls? = String.starts_with?(url, "https://")
    connect = if tls?, do: min(timeout, 3_000), else: min(timeout, 1_000)
    base = [timeout: timeout, connect_timeout: connect, autoredirect: false]
    base = if disable_replay?, do: [{:autoretry, 0} | base], else: base
    if tls?, do: [{:ssl, HTTPS.ssl_options()} | base], else: base
  end
end
