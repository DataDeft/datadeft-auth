defmodule DatadeftAuth.AWS.CredentialSource.SSOProfile do
  @moduledoc false

  # IAM Identity Center (SSO) role credentials for a named profile in
  # `<aws_dir>/config`, using the token cache that an SSO login writes to
  # `<aws_dir>/sso/cache`. This follows the AWS SDK token provider:
  #
  #   * `sso_session` profiles: cache key is the session name, and an access
  #     token expiring within 5 minutes is refreshed through SSO OIDC
  #     `CreateToken`, then written back to the cache file.
  #   * legacy profiles (`sso_start_url` on the profile): cache key is the start
  #     URL, and the token is used until it expires.
  #
  # Profiles with static keys, `credential_process`, assume-role or web
  # identity settings are refused. Nothing is executed and ~/.aws/credentials
  # is never read. The profile is resolved once when the source starts; the
  # token cache is read on every refresh.

  alias DatadeftAuth.AWS.{Credentials, Region}

  @timeout 4_000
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

  @spec fetch(map(), function(), (-> integer())) ::
          {:ok, Credentials.t(), non_neg_integer()} | {:error, atom()}
  def fetch(profile, http, clock) do
    with {:ok, cache, expires} <- read_cache(profile.cache),
         {:ok, token, cache} <- token(profile, cache, expires, http, clock.()) do
      case role_credentials(profile, token, http) do
        {:error, :unauthorized} ->
          refresh_and_retry_role_credentials(profile, cache, http, clock)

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

  defp refresh_and_retry_role_credentials(profile, cache, http, clock) do
    with true <- profile.refreshable,
         {:ok, token, _} <- refresh(profile, cache, http, clock.()),
         {:ok, _, _} = ok <- role_credentials(profile, token, http) do
      ok
    else
      _ -> {:error, :sso_login_required}
    end
  end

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
    |> Enum.reduce({nil, %{}}, fn line, {current, sections} ->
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
    end)
    |> elem(1)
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
  defp token(profile, cache, expires, http, now) do
    refreshed =
      if profile.refreshable and expires - now <= @refresh_window,
        do: refresh(profile, cache, http, now)

    case refreshed do
      {:ok, _, _} -> refreshed
      _ when expires - now > @usable_margin -> {:ok, cache["accessToken"], cache}
      _ -> {:error, :sso_login_required}
    end
  end

  defp refresh(profile, cache, http, now) do
    with %{"refreshToken" => refresh, "clientId" => id, "clientSecret" => secret} <- cache,
         true <- Enum.all?([refresh, id, secret], &token?/1),
         true <- registration_open?(cache["registrationExpiresAt"], now),
         {:ok, body} <-
           Jason.encode(%{
             "clientId" => id,
             "clientSecret" => secret,
             "grantType" => "refresh_token",
             "refreshToken" => refresh
           }),
         {:ok, 200, _, response} <-
           http.(
             :post,
             "https://" <> Region.host("oidc", profile.region) <> "/token",
             [{"content-type", "application/json"}],
             body,
             @timeout
           ),
         {:ok, %{"accessToken" => token, "expiresIn" => seconds} = created} <-
           Jason.decode(response),
         true <- token?(token),
         true <- is_integer(seconds) and seconds > @usable_margin and seconds <= 86_400 * 90 do
      expires = now |> Kernel.+(seconds) |> DateTime.from_unix!() |> DateTime.to_iso8601()
      rotated = if token?(created["refreshToken"]), do: created["refreshToken"], else: refresh

      cache =
        Map.merge(cache, %{
          "accessToken" => token,
          "expiresAt" => expires,
          "refreshToken" => rotated
        })

      write_cache(profile.cache, cache)
      {:ok, token, cache}
    else
      _ -> {:error, :refresh_failed}
    end
  end

  defp registration_open?(nil, _), do: true

  defp registration_open?(value, now) do
    case expires_at(value) do
      {:ok, at} -> at > now
      _ -> false
    end
  end

  # Write a private temporary file and rename it over the cache. A failed write
  # keeps the refreshed token for this process; the next login repairs the file.
  # File.open/3 closes the file on every path.
  defp write_cache(path, cache) do
    temporary = path <> ".tmp-" <> Base.encode16(:crypto.strong_rand_bytes(6), case: :lower)

    with {:ok, json} <- Jason.encode(cache),
         {:ok, :ok} <-
           File.open(
             temporary,
             [:write, :exclusive, :binary],
             &write_private(&1, temporary, json)
           ),
         :ok <- File.rename(temporary, path) do
      :ok
    else
      _ ->
        File.rm(temporary)
        :error
    end
  end

  defp write_private(file, path, json) do
    with :ok <- File.chmod(path, 0o600), do: IO.binwrite(file, json)
  end

  defp role_credentials(profile, token, http) do
    query = URI.encode_query(account_id: profile.account, role_name: profile.role)
    url = "https://" <> Region.host("portal.sso", profile.region) <> "/federation/credentials?"

    with {:ok, 200, _, body} <-
           http.(:get, url <> query, [{"x-amz-sso_bearer_token", token}], "", @timeout),
         {:ok,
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
      {:ok, status, _, _} when status in [401, 403] -> {:error, :unauthorized}
      _ -> {:error, :unavailable}
    end
  end
end
