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
  # is never read.

  alias DatadeftAuth.AWS.Credentials

  @timeout 4_000
  @refresh_window 300
  @usable_margin 60
  @unsupported ~w(aws_access_key_id aws_secret_access_key aws_session_token credential_process
                  role_arn source_profile credential_source web_identity_token_file)
  @name ~r/\A[A-Za-z0-9_][A-Za-z0-9_.@+-]{0,127}\z/
  @account ~r/\A[0-9]{12}\z/
  @role ~r/\A[\w+=,.@-]{1,64}\z/
  @region ~r/\A[a-z]{2}(?:-[a-z0-9]+)+-[1-9][0-9]*\z/
  @start_url ~r/\Ahttps:\/\/[\x21-\x7e]{1,500}\z/
  @token ~r/\A[\x21-\x7e]{1,8192}\z/

  @spec name?(term()) :: boolean()
  def name?(name), do: is_binary(name) and Regex.match?(@name, name)

  @doc false
  @spec resolve(Path.t(), binary()) :: {:ok, map()} | {:error, atom()}
  def resolve(dir, name) do
    with true <- name?(name) || {:error, :invalid_config},
         {:ok, text} <- read(Path.join(dir, "config")),
         sections = sections(text),
         {:ok, profile} <- profile(sections, name),
         true <-
           Enum.all?(@unsupported, &(not Map.has_key?(profile, &1))) ||
             {:error, :unsupported_profile},
         {:ok, account} <- match(@account, profile["sso_account_id"]),
         {:ok, role} <- match(@role, profile["sso_role_name"]),
         {:ok, session} <- session(sections, profile) do
      {:ok, Map.merge(session, %{dir: dir, account: account, role: role})}
    end
  end

  @spec fetch(Path.t(), binary(), function(), (-> integer())) ::
          {:ok, Credentials.t(), non_neg_integer()} | {:error, atom()}
  def fetch(dir, name, http, clock) do
    with {:ok, profile} <- resolve(dir, name),
         {:ok, cache} <- read_cache(profile),
         {:ok, token, cache} <- token(profile, cache, http, clock.()) do
      case role_credentials(profile, token, http) do
        {:error, :unauthorized} when profile.refreshable ->
          with {:ok, token, _} <- refresh(profile, cache, http, clock.()),
               {:ok, _, _} = ok <- role_credentials(profile, token, http) do
            ok
          else
            _ -> {:error, :sso_login_required}
          end

        {:error, :unauthorized} ->
          {:error, :sso_login_required}

        result ->
          result
      end
    end
  end

  # Cache file name: lowercase hex SHA-1 of the session name or legacy start URL.
  @doc false
  def cache_file(dir, key),
    do:
      Path.join([
        dir,
        "sso",
        "cache",
        Base.encode16(:crypto.hash(:sha, key), case: :lower) <> ".json"
      ])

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

  defp profile(sections, "default") do
    case Map.fetch(sections, "default") do
      {:ok, profile} -> {:ok, profile}
      :error -> profile(sections, "profile default", :lookup)
    end
  end

  defp profile(sections, name), do: profile(sections, "profile " <> name, :lookup)

  defp profile(sections, header, :lookup) do
    case Map.fetch(sections, header) do
      {:ok, profile} -> {:ok, profile}
      :error -> {:error, :invalid_config}
    end
  end

  defp session(sections, %{"sso_session" => name} = profile) do
    with true <- name?(name) || {:error, :invalid_config},
         {:ok, session} <- profile(sections, "sso-session " <> name, :lookup),
         {:ok, start_url} <- match(@start_url, session["sso_start_url"]),
         {:ok, region} <- match(@region, session["sso_region"]),
         true <- profile["sso_start_url"] in [nil, start_url] || {:error, :invalid_config},
         true <- profile["sso_region"] in [nil, region] || {:error, :invalid_config} do
      {:ok, %{cache_key: name, region: region, refreshable: true}}
    end
  end

  defp session(_, profile) do
    with {:ok, start_url} <- match(@start_url, profile["sso_start_url"]),
         {:ok, region} <- match(@region, profile["sso_region"]) do
      {:ok, %{cache_key: start_url, region: region, refreshable: false}}
    end
  end

  defp match(pattern, value) when is_binary(value) do
    if Regex.match?(pattern, value), do: {:ok, value}, else: {:error, :invalid_config}
  end

  defp match(_, _), do: {:error, :invalid_config}

  defp read_cache(profile) do
    with {:ok, text} <- File.read(cache_file(profile.dir, profile.cache_key)),
         {:ok, %{"accessToken" => token, "expiresAt" => expires} = cache} <- Jason.decode(text),
         true <- is_binary(token) and Regex.match?(@token, token),
         {:ok, _} <- expires_at(expires) do
      {:ok, cache}
    else
      _ -> {:error, :sso_login_required}
    end
  end

  # Older SSO logins wrote "2026-12-01T12:00:00UTC" instead of a trailing "Z".
  defp expires_at(value) when is_binary(value) do
    value =
      if String.ends_with?(value, "UTC"),
        do: String.replace_suffix(value, "UTC", "Z"),
        else: value

    case DateTime.from_iso8601(value) do
      {:ok, at, _} -> {:ok, DateTime.to_unix(at)}
      _ -> {:error, :invalid}
    end
  end

  defp expires_at(_), do: {:error, :invalid}

  defp token(profile, cache, http, now) do
    {:ok, expires} = expires_at(cache["expiresAt"])

    cond do
      expires - now > @refresh_window ->
        {:ok, cache["accessToken"], cache}

      profile.refreshable ->
        case refresh(profile, cache, http, now) do
          {:ok, _, _} = refreshed -> refreshed
          _ when expires - now > @usable_margin -> {:ok, cache["accessToken"], cache}
          _ -> {:error, :sso_login_required}
        end

      expires - now > @usable_margin ->
        {:ok, cache["accessToken"], cache}

      true ->
        {:error, :sso_login_required}
    end
  end

  defp refresh(profile, cache, http, now) do
    with %{"refreshToken" => refresh, "clientId" => id, "clientSecret" => secret} <- cache,
         true <- Enum.all?([refresh, id, secret], &(is_binary(&1) and Regex.match?(@token, &1))),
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
             "https://oidc." <> profile.region <> "." <> domain(profile.region) <> "/token",
             [{"content-type", "application/json"}],
             body,
             @timeout
           ),
         {:ok, %{"accessToken" => token, "expiresIn" => seconds} = created} <-
           Jason.decode(response),
         true <- is_binary(token) and Regex.match?(@token, token),
         true <- is_integer(seconds) and seconds > @usable_margin and seconds <= 86_400 * 90 do
      expires = now |> Kernel.+(seconds) |> DateTime.from_unix!() |> DateTime.to_iso8601()

      cache =
        cache
        |> Map.put("accessToken", token)
        |> Map.put("expiresAt", expires)
        |> put_refresh_token(created["refreshToken"])

      write_cache(cache_file(profile.dir, profile.cache_key), cache)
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

  defp put_refresh_token(cache, token) when is_binary(token) do
    if Regex.match?(@token, token), do: Map.put(cache, "refreshToken", token), else: cache
  end

  defp put_refresh_token(cache, _), do: cache

  # Write a private temporary file and rename it over the cache. A failed write
  # keeps the refreshed token for this process; the next login repairs the file.
  defp write_cache(path, cache) do
    temporary = path <> ".tmp-" <> Base.encode16(:crypto.strong_rand_bytes(6), case: :lower)

    with {:ok, json} <- Jason.encode(cache),
         {:ok, file} <- File.open(temporary, [:write, :exclusive, :binary]),
         :ok <- File.chmod(temporary, 0o600),
         :ok <- IO.binwrite(file, json),
         :ok <- File.close(file),
         :ok <- File.rename(temporary, path) do
      :ok
    else
      _ ->
        File.rm(temporary)
        :error
    end
  end

  defp role_credentials(profile, token, http) do
    query = URI.encode_query(account_id: profile.account, role_name: profile.role)

    url =
      "https://portal.sso." <>
        profile.region <> "." <> domain(profile.region) <> "/federation/credentials?" <> query

    case http.(:get, url, [{"x-amz-sso_bearer_token", token}], "", @timeout) do
      {:ok, 200, _, body} ->
        with {:ok,
              %{
                "roleCredentials" => %{
                  "accessKeyId" => access,
                  "secretAccessKey" => secret,
                  "sessionToken" => session,
                  "expiration" => expiration
                }
              }} <- Jason.decode(body),
             true <- is_binary(session) and is_integer(expiration) and expiration > 0,
             {:ok, %Credentials{} = credentials} <- Credentials.new(access, secret, session) do
          {:ok, credentials, div(expiration, 1_000)}
        else
          _ -> {:error, :unavailable}
        end

      {:ok, status, _, _} when status in [401, 403] ->
        {:error, :unauthorized}

      _ ->
        {:error, :unavailable}
    end
  end

  defp domain("cn-" <> _), do: "amazonaws.com.cn"
  defp domain(_), do: "amazonaws.com"
end
