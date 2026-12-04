defmodule DatadeftAuth.AWS.CredentialSource.HTTP do
  @moduledoc false

  # Credential requests use their own httpc profile, so an application's
  # default-profile proxy or cookie settings never apply to the metadata
  # endpoints. They keep at most 64 KiB of the response. On old inets, which
  # can replay a POST, the shared wrapper refuses the SSO token refresh.

  alias DatadeftAuth.AWS.HTTPS

  @type response :: {:ok, non_neg_integer(), [{binary(), binary()}], binary()} | {:error, term()}

  # `timeout` is the total for the request, connection included.
  @spec request(:get | :put | :post, binary(), [{binary(), binary()}], binary(), pos_integer()) ::
          response()
  def request(method, url, headers, body, timeout)
      when method in [:get, :put, :post] and is_binary(url) and is_list(headers) and
             is_binary(body) and is_integer(timeout) and timeout > 0 do
    connect = connect_timeout(url, timeout)

    HTTPS.request(method, url, headers, body,
      profile: :datadeft_auth_credentials,
      timeout: timeout - connect,
      connect_timeout: connect,
      max_body: 64 * 1024
    )
  end

  def request(_, _, _, _, _), do: {:error, :unavailable}

  # Link-local metadata endpoints connect within a second; the SSO endpoints
  # are remote TLS hosts, so they get a longer connect budget.
  defp connect_timeout("https://" <> _, timeout), do: min(2_000, div(timeout, 2))
  defp connect_timeout(_, timeout), do: min(1_000, div(timeout, 2))
end
