defmodule DatadeftAuth.AWS.CredentialSource.SSOProfile do
  @moduledoc false

  # IAM Identity Center (SSO) role credentials for a named profile in
  # `<aws_dir>/config`, using the token cache that an SSO login writes to
  # `<aws_dir>/sso/cache`. This follows the AWS SDK token provider:
  #
  #   * `sso_session` profiles: cache key is the session name, and an access
  #     token expiring within 5 minutes is refreshed through SSO OIDC
  #     `CreateToken`, then written back to the cache file. On inets older than
  #     9.6.1, which can resend that POST, the token is used until it expires.
  #   * legacy profiles (`sso_start_url` on the profile): cache key is the start
  #     URL, and the token is used until it expires.
  #
  # Profiles with static keys, `credential_process`, assume-role or web
  # identity settings are refused. Nothing is executed and ~/.aws/credentials
  # is never read. The profile is resolved once when the source starts; the
  # token cache is read on every refresh.

  alias DatadeftAuth.AWS.{Credentials, Region}

  # Total time per request, connection included.
  @timeout 5_000
  @refresh_window 300
  @usable_margin 60
  @unsupported ~w(aws_access_key_id aws_secret_access_key aws_session_token credential_process
                  role_arn source_profile credential_source web_identity_token_file)
  @name ~r/\A[A-Za-z0-9_][A-Za-z0-9_.@+-]{0,127}\z/
  @account ~r/\A[0-9]{12}\z/
  @role ~r/\A[\w+=,.@-]{1,64}\z/
  @start_url ~r/\Ahttps:\/\/[\x21-\x7e]{1,500}\z/
  @token ~r/\A[\x21-\x7e]{1,8192}\z/

  @spec resolve(Path.t(), binary()) :: {:ok, map()} | {:error, atom()}
  def resolve(dir, name) do
    with {:ok, _} <- match(@name, name),
         {:ok, text} <- read(Path.join(dir, "config")),
         sections = sections(text),
         {:ok, profile} <- profile(sections, name),
         :ok <- reject_unsupported_keys(profile),
         {:ok, account} <- match(@account, profile["sso_account_id"]),
         {:ok, role} <- match(@role, profile["sso_role_name"]),
         {:ok, cache_key, region, refreshable} <- session(sections, profile) do
      {:ok,
       %{
         cache: cache_file(dir, cache_key),
         region: region,
         refreshable: refreshable,
         account: account,
         role: role
       }}
    end
  end

  # Errors: `:sso_login_required` when only a new SSO login can help (no usable
  # token, or AWS rejected the token or its refresh), `:sso_access_denied` when
  # the signed-in user has no access to the account and role. A later retry may
  # fix the others: `:unreachable` without a usable HTTP response, `:rejected`
  # for another error status, `:invalid_response` for a malformed body.
  @type error ::
          {:error,
           :sso_login_required
           | :sso_access_denied
           | :unreachable
           | :rejected
           | :invalid_response}

  @spec fetch(map(), function(), (-> integer())) ::
          {:ok, Credentials.t(), non_neg_integer()} | error()
  def fetch(profile, http, clock) do
    now = clock.()

    with {:ok, cache, expires} <- read_cache(profile.cache),
         refresh_due? = profile.refreshable and expires - now <= @refresh_window,
         {:ok, token, refresh_error} <- token(profile, cache, expires, refresh_due?, http, now) do
      # One fetch refreshes at most once: only a token that was not just
      # refreshed is refreshed after the portal rejects it.
      retry? = profile.refreshable and not refresh_due?

      case role_credentials(profile, token, http) do
        # The old token was rejected, but a transient refresh failure is not
        # evidence that the refresh grant needs a new login.
        {:error, :sso_login_required} when not is_nil(refresh_error) ->
          refresh_error

        {:error, :sso_login_required} when retry? ->
          with {:ok, token} <- refresh(profile, cache, http, now),
               do: role_credentials(profile, token, http)

        result ->
          result
      end
    end
  end

  # Cache file name: lowercase hex SHA-1 of the session name or legacy start URL.
  def cache_file(dir, key),
    do:
      Path.join([
        dir,
        "sso",
        "cache",
        Base.encode16(:crypto.hash(:sha, key), case: :lower) <> ".json"
      ])

  defp token?(value), do: is_binary(value) and Regex.match?(@token, value)

  defp read(path) do
    case File.read(path) do
      {:ok, text} when byte_size(text) <= 1_048_576 -> {:ok, text}
      _ -> {:error, :invalid_config}
    end
  end

  # Minimal AWS config reader: `[section]` headers and `key = value` lines.
  # Comments, blank lines and indented sub-properties are skipped; a comment
  # after whitespace at the end of a value is removed. The last value wins.
  defp sections(text) do
    text
    |> String.split(["\r\n", "\n"])
    |> Enum.reduce({nil, %{}}, &parse_line/2)
    |> elem(1)
  end

  # The accumulator is the current section header (nil outside a valid one)
  # and the sections read so far.
  defp parse_line(line, {current, sections}) do
    cond do
      String.starts_with?(line, [" ", "\t"]) ->
        {current, sections}

      String.starts_with?(line, "[") ->
        case Regex.run(~r/\A\[\s*([^\]]+?)\s*\]\s*(?:[#;].*)?\z/, line) do
          [_, header] ->
            header = header |> String.split() |> Enum.join(" ")
            {header, Map.put_new(sections, header, %{})}

          _ ->
            {nil, sections}
        end

      current != nil and String.contains?(line, "=") and
          not String.starts_with?(line, ["#", ";"]) ->
        [key, value] = String.split(line, "=", parts: 2)
        key = key |> String.trim() |> String.downcase(:ascii)
        value = value |> String.replace(~r/\s[#;].*\z/, "") |> String.trim()
        {current, Map.update!(sections, current, &Map.put(&1, key, value))}

      true ->
        {current, sections}
    end
  end

  # As in the AWS SDKs, [profile default] takes priority and [default] is then ignored.
  defp profile(sections, "default") do
    with {:error, _} <- section(sections, "profile default"), do: section(sections, "default")
  end

  defp profile(sections, name), do: section(sections, "profile " <> name)

  defp section(sections, header) do
    case Map.fetch(sections, header) do
      {:ok, section} -> {:ok, section}
      :error -> {:error, :invalid_config}
    end
  end

  defp reject_unsupported_keys(profile) do
    if Map.take(profile, @unsupported) == %{} do
      :ok
    else
      {:error, :unsupported_profile}
    end
  end

  # Returns the cache key, the SSO region, and whether the token can be refreshed.
  defp session(sections, %{"sso_session" => name} = profile) do
    with {:ok, _} <- match(@name, name),
         {:ok, session} <- section(sections, "sso-session " <> name),
         {:ok, start_url} <- match(@start_url, session["sso_start_url"]),
         {:ok, region} <- region(session["sso_region"]),
         :ok <- unset_or_equal(profile["sso_start_url"], start_url),
         :ok <- unset_or_equal(profile["sso_region"], region) do
      {:ok, name, region, true}
    end
  end

  defp session(_, profile) do
    with {:ok, start_url} <- match(@start_url, profile["sso_start_url"]),
         {:ok, region} <- region(profile["sso_region"]) do
      {:ok, start_url, region, false}
    end
  end

  # A profile may repeat its sso-session's setting, but not contradict it.
  defp unset_or_equal(nil, _), do: :ok
  defp unset_or_equal(value, value), do: :ok
  defp unset_or_equal(_, _), do: {:error, :invalid_config}

  defp match(pattern, value) when is_binary(value) do
    if Regex.match?(pattern, value), do: {:ok, value}, else: {:error, :invalid_config}
  end

  defp match(_, _), do: {:error, :invalid_config}

  defp region(value),
    do: if(Region.valid?(value), do: {:ok, value}, else: {:error, :invalid_config})

  defp read_cache(path) do
    with {:ok, text} <- File.read(path),
         {:ok, %{"accessToken" => token, "expiresAt" => expires} = cache} <- Jason.decode(text),
         true <- token?(token),
         {:ok, expires} <- expires_at(expires) do
      {:ok, cache, expires}
    else
      _ -> {:error, :sso_login_required}
    end
  end

  # Older SSO logins wrote "2026-12-01T12:00:00UTC" instead of a trailing "Z".
  defp expires_at(value) when is_binary(value) do
    case DateTime.from_iso8601(String.replace_suffix(value, "UTC", "Z")) do
      {:ok, at, _} -> {:ok, DateTime.to_unix(at)}
      _ -> {:error, :invalid}
    end
  end

  defp expires_at(_), do: {:error, :invalid}

  # A refreshable token is renewed within 5 minutes of expiry. Any token,
  # including one whose refresh failed, is used while over 60 seconds remain.
  defp token(profile, cache, expires, refresh_due?, http, now) do
    usable? = expires - now > @usable_margin

    cond do
      refresh_due? ->
        case refresh(profile, cache, http, now) do
          {:ok, token} -> {:ok, token, nil}
          error when usable? -> {:ok, cache["accessToken"], error}
          error -> error
        end

      usable? ->
        {:ok, cache["accessToken"], nil}

      true ->
        {:error, :sso_login_required}
    end
  end

  # SSO OIDC CreateToken with the cached refresh token, then write the new
  # token back to the cache file.
  defp refresh(profile, cache, http, now) do
    with {:ok, grant} <- refresh_grant(cache, now),
         {:ok, token, rotated, seconds} <- create_token(profile, grant, http) do
      expires = now |> Kernel.+(seconds) |> DateTime.from_unix!() |> DateTime.to_iso8601()

      write_cache(
        profile.cache,
        Map.merge(cache, %{
          "accessToken" => token,
          "expiresAt" => expires,
          "refreshToken" => rotated || grant["refreshToken"]
        })
      )

      {:ok, token}
    end
  end

  # Without a valid client registration and refresh token, only a new login helps.
  defp refresh_grant(
         %{"refreshToken" => refresh, "clientId" => id, "clientSecret" => secret} = cache,
         now
       ) do
    if Enum.all?([refresh, id, secret], &token?/1) and
         registration_open?(cache["registrationExpiresAt"], now) do
      {:ok,
       %{
         "clientId" => id,
         "clientSecret" => secret,
         "grantType" => "refresh_token",
         "refreshToken" => refresh
       }}
    else
      {:error, :sso_login_required}
    end
  end

  defp refresh_grant(_, _), do: {:error, :sso_login_required}

  # A 4xx other than throttling rejects the grant or the client registration.
  # On inets older than 9.6.1 the transport refuses the POST, which it could
  # resend: the token is then used until it expires, and a login follows.
  defp create_token(profile, grant, http) do
    url = "https://" <> Region.host("oidc", profile.region) <> "/token"

    with {:ok, body} <- Jason.encode(grant) do
      case http.(:post, url, [{"content-type", "application/json"}], body, @timeout) do
        {:ok, 200, _, response} ->
          created_token(response)

        {:ok, status, headers, response} when status in 400..499 ->
          if throttled?(status, headers, response),
            do: {:error, :rejected},
            else: {:error, :sso_login_required}

        {:ok, _, _, _} ->
          {:error, :rejected}

        {:error, :replay_unsafe} ->
          {:error, :sso_login_required}

        _ ->
          {:error, :unreachable}
      end
    end
  end

  # SSO OIDC throttles with 400 SlowDownException ("slow_down") as well as 429.
  defp throttled?(429, _, _), do: true

  defp throttled?(_, headers, response) do
    Enum.any?(headers, &match?({"x-amzn-errortype", "SlowDownException" <> _}, &1)) or
      match?({:ok, %{"error" => "slow_down"}}, Jason.decode(response))
  end

  # Returns the access token, the rotated refresh token (or nil) and the lifetime.
  defp created_token(response) do
    with {:ok, %{"accessToken" => token, "expiresIn" => seconds} = created} <-
           Jason.decode(response),
         true <- token?(token),
         true <- is_integer(seconds) and seconds > @usable_margin and seconds <= 86_400 * 90 do
      rotated = if token?(created["refreshToken"]), do: created["refreshToken"]
      {:ok, token, rotated, seconds}
    else
      _ -> {:error, :invalid_response}
    end
  end

  defp registration_open?(nil, _), do: true

  defp registration_open?(value, now) do
    case expires_at(value) do
      {:ok, at} -> at > now
      _ -> false
    end
  end

  # Write the file inside a new directory that only this user can enter, then
  # rename it over the cache, so no one else can open it while it holds the
  # tokens (Erlang cannot set a file's mode when creating it). A failed write
  # keeps the refreshed token for this process; the next login repairs the file.
  defp write_cache(path, cache) do
    dir = path <> ".tmp-" <> Base.encode16(:crypto.strong_rand_bytes(6), case: :lower)
    temporary = Path.join(dir, "cache.json")

    result =
      with {:ok, json} <- Jason.encode(cache),
           :ok <- File.mkdir(dir),
           :ok <- File.chmod(dir, 0o700),
           :ok <- File.write(temporary, json, [:exclusive]),
           :ok <- File.chmod(temporary, 0o600),
           do: File.rename(temporary, path)

    File.rm(temporary)
    File.rmdir(dir)
    result
  end

  # A 401 rejects the token. A 403 means the signed-in user has no access to
  # this account and role, which a token refresh cannot fix.
  defp role_credentials(profile, token, http) do
    query = URI.encode_query(account_id: profile.account, role_name: profile.role)
    url = "https://" <> Region.host("portal.sso", profile.region) <> "/federation/credentials?"

    case http.(:get, url <> query, [{"x-amz-sso_bearer_token", token}], "", @timeout) do
      {:ok, 200, _, body} -> role_credentials_body(body)
      {:ok, 401, _, _} -> {:error, :sso_login_required}
      {:ok, 403, _, _} -> {:error, :sso_access_denied}
      {:ok, _, _, _} -> {:error, :rejected}
      _ -> {:error, :unreachable}
    end
  end

  defp role_credentials_body(body) do
    with {:ok,
          %{
            "roleCredentials" => %{
              "accessKeyId" => access,
              "secretAccessKey" => secret,
              "sessionToken" => session,
              "expiration" => expiration
            }
          }} <- Jason.decode(body),
         true <- is_integer(expiration) and expiration > 0,
         {:ok, credentials} <- Credentials.new(access, secret, session) do
      {:ok, credentials, div(expiration, 1_000)}
    else
      _ -> {:error, :invalid_response}
    end
  end
end
