defmodule DatadeftAuth.AWS.CredentialSource.HTTP do
  @moduledoc false

  # Credential requests use their own httpc profile, so an application's
  # default-profile proxy or cookie settings never apply to the metadata
  # endpoints. They keep at most 64 KiB of the response.

  alias DatadeftAuth.AWS.HTTPS

  @type response :: {:ok, non_neg_integer(), [{binary(), binary()}], binary()} | {:error, term()}

  @spec request(:get | :put | :post, binary(), [{binary(), binary()}], binary(), pos_integer()) ::
          response()
  def request(method, url, headers, body, timeout)
      when method in [:get, :put, :post] and is_binary(url) and is_list(headers) and
             is_binary(body) and is_integer(timeout) and timeout > 0 do
    # OIDC CreateToken may rotate a refresh token. Old inets can resend a
    # POST on Retry-After even on a fresh connection, so never submit it there.
    if method == :post and not HTTPS.supported?() do
      {:error, :unavailable}
    else
      HTTPS.request(method, url, headers, body,
        profile: :datadeft_auth_credentials,
        timeout: timeout,
        connect_timeout: connect_timeout(url, timeout),
        max_body: 64 * 1024
      )
    end
  end

  def request(_, _, _, _, _), do: {:error, :unavailable}

  # Link-local metadata endpoints answer within a second; the SSO endpoints are
  # remote TLS hosts, so they get a longer connect budget.
  defp connect_timeout("https://" <> _, timeout), do: min(timeout, 2_000)
  defp connect_timeout(_, timeout), do: min(timeout, 1_000)
end
