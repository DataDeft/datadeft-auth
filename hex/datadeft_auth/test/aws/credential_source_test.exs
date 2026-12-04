defmodule DatadeftAuth.AWS.CredentialSourceTest do
  use ExUnit.Case, async: true

  alias DatadeftAuth.AWS.CredentialSource
  alias DatadeftAuth.AWS.CredentialSource.SSOProfile
  alias DatadeftAuth.Test.AwsCredentials

  @now 1_900_000_000
  @imds "http://169.254.169.254"
  @portal "https://portal.sso.eu-west-1.amazonaws.com/federation/credentials?account_id=111122223333&role_name=Developer"
  @oidc "https://oidc.eu-west-1.amazonaws.com/token"
  @refresh_fields %{"refreshToken" => "r", "clientId" => "c", "clientSecret" => "s"}

  describe "instance role" do
    test "EC2 uses IMDSv2 only: token first, then the role and its credentials" do
      test = self()

      http = fn method, url, headers, _body, timeout ->
        send(test, {:http, method, url, Map.new(headers), timeout})

        case {method, url} do
          {:put, @imds <> "/latest/api/token"} ->
            {:ok, 200, [], "imds-session-token"}

          {:get, @imds <> "/latest/meta-data/iam/security-credentials/"} ->
            {:ok, 200, [], "app-role\n"}

          {:get, @imds <> "/latest/meta-data/iam/security-credentials/app-role"} ->
            {:ok, 200, [], instance_json("Ec2Key", @now + 3_600, %{"Code" => "Success"})}
        end
      end

      name = start_source(source: :ec2_instance_profile, http: http)
      assert {:ok, credentials} = CredentialSource.fetch(name)
      assert credentials.access_key_id == "Ec2Key"
      assert credentials.session_token == "token-Ec2Key"
      refute inspect(credentials) =~ "Ec2Key"

      token_path = @imds <> "/latest/api/token"
      role_path = @imds <> "/latest/meta-data/iam/security-credentials/"
      auth = %{"x-aws-ec2-metadata-token" => "imds-session-token"}

      for {method, url, headers} <- [
            {:put, token_path, %{"x-aws-ec2-metadata-token-ttl-seconds" => "60"}},
            {:get, role_path, auth},
            {:get, role_path <> "app-role", auth}
          ] do
        assert_received {:http, actual_method, actual_url, actual_headers, 3_000}
        assert {actual_method, actual_url, actual_headers} == {method, url, headers}
      end

      refute_received {:http, _, _, _, _}

      # Cached: no further metadata requests.
      assert {:ok, ^credentials} = CredentialSource.fetch(name)
      refute_received {:http, _, _, _, _}
      assert %{ready: true, expires_at: expires, last_error: nil} = CredentialSource.status(name)
      assert expires == @now + 3_600
    end

    test "a failed IMDSv2 token request or invalid token stops before any GET" do
      test = self()

      for {answer, reason} <- [
            {{:ok, 403, [], ""}, :rejected},
            {{:ok, 404, [], ""}, :rejected},
            {{:error, :timeout}, :unreachable},
            {{:ok, 200, [], ""}, :invalid_response},
            {{:ok, 200, [], "invalid\r\ntoken"}, :invalid_response}
          ] do
        http = fn method, url, _, _, _ ->
          send(test, {:http, method, url})
          answer
        end

        name = start_source(source: :ec2_instance_profile, http: http)
        assert {:error, :unavailable} = CredentialSource.fetch(name)
        assert CredentialSource.status(name).last_error == reason
        assert_received {:http, :put, @imds <> "/latest/api/token"}
        refute_received {:http, _, _}
      end
    end

    test "a failed IMDSv2 role lookup stops before the credentials request" do
      test = self()

      http = fn method, url, _, _, _ ->
        send(test, {:http, method, url})

        case method do
          :put -> {:ok, 200, [], "imds-session-token"}
          :get -> {:ok, 403, [], "app-role"}
        end
      end

      name = start_source(source: :ec2_instance_profile, http: http)
      assert {:error, :unavailable} = CredentialSource.fetch(name)
      assert CredentialSource.status(name).last_error == :rejected
      assert_received {:http, :put, @imds <> "/latest/api/token"}
      assert_received {:http, :get, @imds <> "/latest/meta-data/iam/security-credentials/"}
      refute_received {:http, _, _}
    end

    test "ECS uses the agent path and never falls back to the EC2 host role" do
      test = self()

      ok = fn method, url, headers, _, _ ->
        send(test, {:http, method, url, headers})
        {:ok, 200, [], instance_json("EcsKey", @now + 3_600)}
      end

      name =
        start_source(source: :ecs_task_role, ecs_relative_uri: "/v2/credentials/abc", http: ok)

      assert {:ok, %{access_key_id: "EcsKey"}} = CredentialSource.fetch(name)
      assert_received {:http, :get, "http://169.254.170.2/v2/credentials/abc", []}

      failing = fn method, url, _, _, _ ->
        send(test, {:http, method, url, []})
        {:ok, 500, [], ""}
      end

      name =
        start_source(
          source: :ecs_task_role,
          ecs_relative_uri: "/v2/credentials/abc",
          http: failing
        )

      assert {:error, :unavailable} = CredentialSource.fetch(name)
      refute_received {:http, _, @imds <> _, _}
    end

    test "malformed or incomplete metadata fails closed" do
      start_with = fn body ->
        http = fn
          :put, _, _, _, _ ->
            {:ok, 200, [], "imds-token"}

          :get, @imds <> "/latest/meta-data/iam/security-credentials/", _, _, _ ->
            {:ok, 200, [], "role"}

          :get, _, _, _, _ ->
            {:ok, 200, [], body}
        end

        name = start_source(source: :ec2_instance_profile, http: http)
        assert {:error, :unavailable} = CredentialSource.fetch(name), body
        name
      end

      # Apart from the "Code" cases, each document reports success, so only its
      # own defect can reject it.
      success = %{"Code" => "Success"}

      for body <- [
            "not json",
            instance_json("Key", @now + 3_600, %{"Code" => "Failure"}),
            instance_json("Key", @now + 3_600),
            Jason.encode!(%{
              "Code" => "Success",
              "AccessKeyId" => "Key",
              "SecretAccessKey" => "s"
            }),
            instance_json("Key", @now + 3_600, Map.put(success, "Expiration", "tomorrow")),
            instance_json("Key", @now + 3_600, Map.put(success, "Token", nil)),
            instance_json("Key with space", @now + 3_600, success)
          ] do
        assert CredentialSource.status(start_with.(body)).last_error == :invalid_response, body
      end

      expiring = start_with.(instance_json("Key", @now + 30, success))
      assert CredentialSource.status(expiring).last_error == :expired

      # An invalid role name stops before its credentials are requested. IAM
      # role names have at most 64 characters.
      test = self()
      role_path = @imds <> "/latest/meta-data/iam/security-credentials/"

      for roles <- ["", "\n", "bad role", String.duplicate("r", 65)] do
        http = fn
          :put, _, _, _, _ ->
            {:ok, 200, [], "imds-token"}

          :get, url, _, _, _ ->
            send(test, {:get, url})
            {:ok, 200, [], roles}
        end

        name = start_source(source: :ec2_instance_profile, http: http)
        assert {:error, :unavailable} = CredentialSource.fetch(name)
        assert CredentialSource.status(name).last_error == :invalid_response
        assert_received {:get, ^role_path}
        refute_received {:get, _}
      end
    end

    test "bad configuration fails start_link" do
      http = fn _, _, _, _, _ -> flunk("must not request") end

      for {source, seams} <- [
            {:ecs_task_role, [ecs_relative_uri: "relative/path"]},
            {:ecs_task_role, [ecs_relative_uri: "/with space"]},
            {:instance_role, [ecs_relative_uri: "/v2/credentials/abc"]},
            {nil, []},
            {:static_keys, []},
            {{:access_key, "AKIA", "secret"}, []},
            {{:sso_profile, "../escape"}, []}
          ] do
        assert {:error, :invalid_config} =
                 CredentialSource.start_link(
                   [name: unique(), source: source],
                   [http: http] ++ seams
                 )
      end

      for name <- [nil, true, "string"] do
        assert {:error, :invalid_config} =
                 CredentialSource.start_link([name: name, source: :ecs_task_role], http: http)
      end
    end

    test "start_link/1 refuses multiple configured sources" do
      assert {:error, :invalid_config} =
               CredentialSource.start_link(
                 name: unique(),
                 source: :ec2_instance_profile,
                 source: :ecs_task_role
               )
    end

    test "start_link/1 accepts only a name and a source, never a test seam" do
      for seam <- [
            http: fn _, _, _, _, _ -> flunk("must not request") end,
            clock: fn -> @now end,
            ecs_relative_uri: "/v2/credentials/abc",
            aws_dir: "/nonexistent"
          ] do
        assert {:error, :invalid_config} =
                 CredentialSource.start_link([seam, name: unique(), source: :ecs_task_role])
      end
    end
  end

  describe "cache and refresh" do
    setup do
      {:ok, clock} = Agent.start_link(fn -> @now end)
      {:ok, mode} = Agent.start_link(fn -> :ok end)
      {:ok, calls} = Agent.start_link(fn -> 0 end)

      http = fn :get, _, _, _, _ ->
        n = Agent.get_and_update(calls, &{&1 + 1, &1 + 1})

        case Agent.get(mode, & &1) do
          :ok ->
            {:ok, 200, [], instance_json("Key#{n}", Agent.get(clock, & &1) + 3_600)}

          :fail ->
            {:ok, 500, [], ""}

          {:slow, ms} ->
            Process.sleep(ms) &&
              {:ok, 200, [], instance_json("Key#{n}", Agent.get(clock, & &1) + 3_600)}
        end
      end

      %{clock: clock, mode: mode, calls: calls, http: http}
    end

    test "serves the cache without I/O, refreshes near expiry, fails closed after it", ctx do
      name = start_source(ctx, source: :ecs_task_role, ecs_relative_uri: "/x")
      assert {:ok, %{access_key_id: "Key1"}} = CredentialSource.fetch(name)
      assert {:ok, %{access_key_id: "Key1"}} = CredentialSource.fetch(name)
      assert Agent.get(ctx.calls, & &1) == 1

      # Inside the 60 s usable margin: the caller waits for one refresh.
      Agent.update(ctx.clock, &(&1 + 3_600 - 30))
      assert {:ok, %{access_key_id: "Key2"}} = CredentialSource.fetch(name)
      assert Agent.get(ctx.calls, & &1) == 2

      # A failed background refresh keeps serving still-usable credentials.
      Agent.update(ctx.clock, &(&1 + 3_600 - 200))
      Agent.update(ctx.mode, fn _ -> :fail end)
      fire_timer(name)
      assert {:ok, %{access_key_id: "Key2"}} = CredentialSource.fetch(name)
      assert %{ready: true, last_error: :rejected} = CredentialSource.status(name)

      # Past the margin with the source still down: no credentials at all.
      Agent.update(ctx.clock, &(&1 + 200))
      assert {:error, :unavailable} = CredentialSource.fetch(name)
      assert %{ready: false} = CredentialSource.status(name)
    end

    test "waiting callers share one refresh", ctx do
      name = start_source(ctx, source: :ecs_task_role, ecs_relative_uri: "/x")
      assert {:ok, %{access_key_id: "Key1"}} = CredentialSource.fetch(name)

      Agent.update(ctx.mode, fn _ -> {:slow, 200} end)
      Agent.update(ctx.clock, &(&1 + 3_600 - 30))
      results = concurrently(20, fn -> CredentialSource.fetch(name) end)

      assert Enum.all?(results, &match?({:ok, %{access_key_id: "Key2"}}, &1))
      assert Agent.get(ctx.calls, & &1) == 2
    end

    test "after a failure only the backoff retries, however many callers arrive", ctx do
      Agent.update(ctx.mode, fn _ -> :fail end)
      name = start_source(ctx, source: :ecs_task_role, ecs_relative_uri: "/x")
      settle(name)
      assert %{ready: false, last_error: :rejected} = CredentialSource.status(name)

      # Fail five more times, so the next backoff retry is at least 16 s away and
      # only a caller could start an attempt during this test. Callers more than
      # 1 s after a failure still must not.
      for _ <- 1..5, do: fire_timer(name)
      attempts = Agent.get(ctx.calls, & &1)
      Process.sleep(1_100)
      results = concurrently(20, fn -> CredentialSource.fetch(name) end)
      assert Enum.all?(results, &(&1 == {:error, :unavailable}))
      assert Agent.get(ctx.calls, & &1) == attempts
    end

    test "only the current timer refreshes, and a timer from 0.8.0 still does", ctx do
      name = start_source(ctx, source: :ecs_task_role, ecs_relative_uri: "/x")
      assert {:ok, %{access_key_id: "Key1"}} = CredentialSource.fetch(name)

      send(Process.whereis(name), {:timeout, make_ref(), :refresh})
      settle(name)
      assert Agent.get(ctx.calls, & &1) == 1

      fire_timer(name)
      assert Agent.get(ctx.calls, & &1) == 2

      send(Process.whereis(name), :refresh)
      settle(name)
      assert Agent.get(ctx.calls, & &1) == 3
    end

    test "the expiry check uses the time the fetch ended", ctx do
      # The fetch takes 12 s and returns credentials ending 70 s after it began.
      http = fn :get, _, _, _, _ ->
        started = Agent.get_and_update(ctx.clock, &{&1, &1 + 12})
        {:ok, 200, [], instance_json("Slow", started + 70)}
      end

      name = start_source(%{ctx | http: http}, source: :ecs_task_role, ecs_relative_uri: "/x")
      assert {:error, :unavailable} = CredentialSource.fetch(name)
      assert CredentialSource.status(name).last_error == :expired
    end

    test "a rejection refreshes only while the rejected credentials are still current", ctx do
      name = start_source(ctx, source: :ecs_task_role, ecs_relative_uri: "/x")
      {:ok, first} = CredentialSource.fetch(name)
      :ok = CredentialSource.rejected(name, first)
      {:ok, second} = CredentialSource.fetch(name)
      refute second == first

      :ok = CredentialSource.rejected(name, first)
      assert {:ok, ^second} = CredentialSource.fetch(name)
      assert Agent.get(ctx.calls, & &1) == 2
    end

    test "a stopped source fails closed and its state holds no secrets", ctx do
      name = start_source(ctx, source: :ecs_task_role, ecs_relative_uri: "/x")
      {:ok, credentials} = CredentialSource.fetch(name)
      refute inspect(:sys.get_state(name)) =~ credentials.secret_access_key
      refute inspect(:sys.get_state(name)) =~ credentials.session_token

      stop_supervised!({CredentialSource, name})
      assert {:error, :unavailable} = CredentialSource.fetch(name)
      assert %{ready: false, last_error: :not_running} = CredentialSource.status(name)
    end
  end

  describe "SSO profile" do
    @describetag :tmp_dir

    test "an sso_session profile gets role credentials with the cached token", %{tmp_dir: dir} do
      config(dir, session_profile())
      cache(dir, "corp", %{"accessToken" => "sso-access", "expiresAt" => iso(@now + 3_600)})
      test = self()

      http = fn :get, @portal, [{"x-amz-sso_bearer_token", "sso-access"}], "", 5_000 ->
        send(test, :portal)
        {:ok, 200, [], role_json("SsoKey", @now + 3_600)}
      end

      name = start_sso(dir, http)

      assert {:ok, %{access_key_id: "SsoKey", session_token: "session-SsoKey"}} =
               CredentialSource.fetch(name)

      assert_received :portal
      refute_received :portal
    end

    test "cache file names are the lowercase SHA-1 of the session name or start URL", %{
      tmp_dir: dir
    } do
      assert SSOProfile.cache_file(dir, "corp") ==
               Path.join(dir, "sso/cache/ee0bfd2552fbd840c02cc48b6e823320543c450f.json")

      assert SSOProfile.cache_file(dir, "https://d-1234567890.awsapps.com/start") ==
               Path.join(dir, "sso/cache/7487b5b67d5fa1132cf33fa93ae51ef38cc37752.json")
    end

    test "the default profile prefers [profile default] over [default], like the AWS SDKs", %{
      tmp_dir: dir
    } do
      config(dir, String.replace(session_profile(), "[profile dev]", "[default]"))
      assert {:ok, %{role: "Developer"}} = SSOProfile.resolve(dir, "default")

      profile_default = String.replace(session_profile(), "[profile dev]", "[profile default]")

      for ignored <- [
            "[default]\nsso_session = corp\nsso_account_id = 111122223333\nsso_role_name = Primary\n",
            "[default]\nregion = eu-west-1\n",
            "[default]\n"
          ] do
        config(dir, profile_default <> "\n" <> ignored)
        assert {:ok, %{role: "Developer"}} = SSOProfile.resolve(dir, "default")
      end
    end

    test "a legacy profile uses the start URL cache and never refreshes", %{tmp_dir: dir} do
      config(dir, """
      [profile dev]
      sso_start_url = https://d-1234567890.awsapps.com/start
      sso_region = eu-west-1
      sso_account_id = 111122223333
      sso_role_name = Developer
      """)

      key = "https://d-1234567890.awsapps.com/start"
      cache(dir, key, %{"accessToken" => "legacy", "expiresAt" => iso(@now + 3_600)})
      test = self()

      http = fn :get, @portal, [{"x-amz-sso_bearer_token", "legacy"}], "", _ ->
        send(test, :portal)
        {:ok, 200, [], role_json("LegacyKey", @now + 3_600)}
      end

      assert {:ok, %{access_key_id: "LegacyKey"}} = CredentialSource.fetch(start_sso(dir, http))

      cache(dir, key, %{
        "accessToken" => "legacy",
        "expiresAt" => iso(@now + 3_600),
        "refreshToken" => "ignored",
        "clientId" => "id",
        "clientSecret" => "secret"
      })

      assert {:ok, profile} = SSOProfile.resolve(dir, "dev")

      reject = fn method, _url, _, _, _ ->
        send(test, {:legacy_request, method})
        {:ok, 401, [], "{}"}
      end

      assert {:error, :sso_login_required} = SSOProfile.fetch(profile, reject, fn -> @now end)
      assert_received {:legacy_request, :get}
      refute_received {:legacy_request, _}

      cache(dir, key, %{
        "accessToken" => "legacy",
        "expiresAt" => iso(@now - 10),
        "refreshToken" => "ignored",
        "clientId" => "id",
        "clientSecret" => "secret"
      })

      name = start_sso(dir, fn _, _, _, _, _ -> flunk("must not request") end)
      assert {:error, :unavailable} = CredentialSource.fetch(name)
      assert %{last_error: :sso_login_required} = CredentialSource.status(name)
    end

    test "an expiring session token is refreshed and written back privately", %{tmp_dir: dir} do
      config(dir, session_profile())

      cache(dir, "corp", %{
        "accessToken" => "old-access",
        "expiresAt" => iso(@now + 120),
        "refreshToken" => "old-refresh",
        "clientId" => "client-id",
        "clientSecret" => "client-secret",
        "registrationExpiresAt" => iso(@now + 86_400),
        "region" => "eu-west-1",
        "startUrl" => "https://d-1234567890.awsapps.com/start"
      })

      test = self()

      http = fn
        :post, @oidc, [{"content-type", "application/json"}], body, 5_000 ->
          send(test, {:oidc, Jason.decode!(body)})

          {:ok, 200, [],
           Jason.encode!(%{
             "accessToken" => "new-access",
             "expiresIn" => 28_800,
             "refreshToken" => "new-refresh",
             "tokenType" => "Bearer"
           })}

        :get, @portal, [{"x-amz-sso_bearer_token", "new-access"}], "", _ ->
          {:ok, 200, [], role_json("RefreshedKey", @now + 3_600)}
      end

      assert {:ok, %{access_key_id: "RefreshedKey"}} =
               CredentialSource.fetch(start_sso(dir, http))

      assert_received {:oidc,
                       %{
                         "clientId" => "client-id",
                         "clientSecret" => "client-secret",
                         "grantType" => "refresh_token",
                         "refreshToken" => "old-refresh"
                       }}

      path = SSOProfile.cache_file(dir, "corp")
      written = path |> File.read!() |> Jason.decode!()
      assert written["accessToken"] == "new-access"
      assert written["refreshToken"] == "new-refresh"
      assert written["expiresAt"] == iso(@now + 28_800)
      assert written["clientId"] == "client-id"
      assert written["startUrl"] == "https://d-1234567890.awsapps.com/start"
      assert File.stat!(path).mode |> Bitwise.band(0o777) == 0o600
      assert File.ls!(Path.dirname(path)) == [Path.basename(path)]
    end

    test "a failed refresh keeps a usable token; an expired one needs a login", %{tmp_dir: dir} do
      config(dir, session_profile())

      cache(
        dir,
        "corp",
        Map.merge(@refresh_fields, %{"accessToken" => "still", "expiresAt" => iso(@now + 120)})
      )

      http = fn
        :post, @oidc, _, _, _ ->
          {:ok, 400, [], ~s({"error":"invalid_grant"})}

        :get, @portal, [{"x-amz-sso_bearer_token", "still"}], _, _ ->
          {:ok, 200, [], role_json("StillKey", @now + 3_600)}
      end

      assert {:ok, %{access_key_id: "StillKey"}} = CredentialSource.fetch(start_sso(dir, http))

      cache(
        dir,
        "corp",
        Map.merge(@refresh_fields, %{"accessToken" => "gone", "expiresAt" => iso(@now - 1)})
      )

      test = self()

      http = fn method, url, _, _, _ ->
        send(test, {:http, method, url})
        {:ok, 400, [], "{}"}
      end

      name = start_sso(dir, http)
      assert {:error, :unavailable} = CredentialSource.fetch(name)
      assert %{last_error: :sso_login_required} = CredentialSource.status(name)
      assert_received {:http, :post, @oidc}
      refute_received {:http, :get, _}
    end

    test "a portal 401 refreshes the token once and retries once; only a rejection needs a login",
         %{tmp_dir: dir} do
      config(dir, session_profile())

      revoked =
        Map.merge(@refresh_fields, %{"accessToken" => "revoked", "expiresAt" => iso(@now + 3_600)})

      cache(dir, "corp", revoked)

      http = fn
        :get, @portal, [{"x-amz-sso_bearer_token", "revoked"}], _, _ ->
          {:ok, 401, [], "{}"}

        :post, @oidc, _, _, _ ->
          {:ok, 200, [], ~s({"accessToken":"renewed","expiresIn":3600})}

        :get, @portal, [{"x-amz-sso_bearer_token", "renewed"}], _, _ ->
          {:ok, 200, [], role_json("RetriedKey", @now + 3_600)}
      end

      assert {:ok, %{access_key_id: "RetriedKey"}} = CredentialSource.fetch(start_sso(dir, http))

      assert {:ok, profile} = SSOProfile.resolve(dir, "dev")
      test = self()

      for {retry_answer, reason} <- [
            {{:ok, 401, [], "{}"}, :sso_login_required},
            {{:ok, 403, [], "{}"}, :sso_access_denied},
            {{:ok, 503, [], "{}"}, :rejected},
            {{:ok, 200, [], "{}"}, :invalid_response},
            {{:error, :timeout}, :unreachable}
          ] do
        cache(dir, "corp", revoked)

        http = fn
          :get, @portal, [{"x-amz-sso_bearer_token", "revoked"}], _, _ ->
            send(test, {:recovery, :first_portal})
            {:ok, 401, [], "{}"}

          :post, @oidc, _, _, _ ->
            send(test, {:recovery, :refresh})
            {:ok, 200, [], ~s({"accessToken":"renewed","expiresIn":3600})}

          :get, @portal, [{"x-amz-sso_bearer_token", "renewed"}], _, _ ->
            send(test, {:recovery, :retry_portal})
            retry_answer
        end

        assert SSOProfile.fetch(profile, http, fn -> @now end) == {:error, reason}

        for stage <- [:first_portal, :refresh, :retry_portal] do
          assert_received {:recovery, actual}
          assert actual == stage
        end

        refute_received {:recovery, _}
      end
    end

    test "where inets could replay the refresh POST, the token is used until a login is needed",
         %{tmp_dir: dir} do
      config(dir, session_profile())
      assert {:ok, profile} = SSOProfile.resolve(dir, "dev")

      # What the transport answers on inets older than 9.6.1.
      http = fn
        :post, @oidc, _, _, _ ->
          {:error, :replay_unsafe}

        :get, @portal, [{"x-amz-sso_bearer_token", "expiring"}], _, _ ->
          {:ok, 200, [], role_json("CachedKey", @now + 3_600)}
      end

      for {expires, result} <- [{@now + 120, :ok}, {@now - 1, {:error, :sso_login_required}}] do
        contents =
          Map.merge(@refresh_fields, %{"accessToken" => "expiring", "expiresAt" => iso(expires)})

        cache(dir, "corp", contents)

        case SSOProfile.fetch(profile, http, fn -> @now end) do
          {:ok, %{access_key_id: "CachedKey"}, _} -> assert result == :ok
          other -> assert other == result
        end
      end
    end

    test "a portal 403 is missing access to the role: no refresh and no retry", %{tmp_dir: dir} do
      config(dir, session_profile())

      cache(
        dir,
        "corp",
        Map.merge(@refresh_fields, %{"accessToken" => "valid", "expiresAt" => iso(@now + 3_600)})
      )

      test = self()

      http = fn method, url, _, _, _ ->
        send(test, {:http, method, url})
        {:ok, 403, [], ~s({"message":"No access"})}
      end

      name = start_sso(dir, http)
      assert {:error, :unavailable} = CredentialSource.fetch(name)
      assert %{last_error: :sso_access_denied} = CredentialSource.status(name)
      assert_received {:http, :get, @portal}
      refute_received {:http, _, _}
    end

    test "one fetch refreshes at most once, even when the portal then rejects the token",
         %{tmp_dir: dir} do
      config(dir, session_profile())
      assert {:ok, profile} = SSOProfile.resolve(dir, "dev")
      test = self()

      expiring =
        Map.merge(@refresh_fields, %{"accessToken" => "expiring", "expiresAt" => iso(@now + 120)})

      # A 401 after falling back to the cached token must not hide a failed refresh.
      for {oidc_answer, rejected_token, reason} <- [
            {{:ok, 200, [], ~s({"accessToken":"renewed","expiresIn":3600})}, "renewed",
             :sso_login_required},
            {{:ok, 400, [], "{}"}, "expiring", :sso_login_required},
            {{:ok, 500, [], "{}"}, "expiring", :rejected},
            {{:error, :timeout}, "expiring", :unreachable}
          ] do
        cache(dir, "corp", expiring)

        http = fn
          :post, @oidc, _, _, _ ->
            send(test, :refresh)
            oidc_answer

          :get, @portal, [{"x-amz-sso_bearer_token", ^rejected_token}], _, _ ->
            send(test, :portal)
            {:ok, 401, [], "{}"}
        end

        assert SSOProfile.fetch(profile, http, fn -> @now end) == {:error, reason}
        assert_received :refresh
        assert_received :portal
        refute_received _
      end
    end

    test "network, throttling and service failures do not ask for a new login",
         %{tmp_dir: dir} do
      config(dir, session_profile())
      assert {:ok, profile} = SSOProfile.resolve(dir, "dev")

      expired =
        Map.merge(@refresh_fields, %{"accessToken" => "expired", "expiresAt" => iso(@now - 1)})

      for {answer, reason} <- [
            {{:error, :timeout}, :unreachable},
            {{:ok, 429, [], "{}"}, :rejected},
            {{:ok, 400, [], ~s({"error":"slow_down"})}, :rejected},
            {{:ok, 400, [{"x-amzn-errortype", "SlowDownException:"}], "{}"}, :rejected},
            {{:ok, 500, [], "{}"}, :rejected},
            {{:ok, 200, [], "not json"}, :invalid_response}
          ] do
        cache(dir, "corp", expired)
        http = fn :post, @oidc, _, _, _ -> answer end
        assert SSOProfile.fetch(profile, http, fn -> @now end) == {:error, reason}
      end

      # An expired client registration needs a login before any request.
      cache(dir, "corp", Map.put(expired, "registrationExpiresAt", iso(@now - 1)))
      http = fn _, _, _, _, _ -> flunk("must not request") end
      assert SSOProfile.fetch(profile, http, fn -> @now end) == {:error, :sso_login_required}
    end

    test "the default profile can be written as [profile default]", %{tmp_dir: dir} do
      config(dir, String.replace(session_profile(), "[profile dev]", "[profile default]"))
      assert {:ok, %{role: "Developer"}} = SSOProfile.resolve(dir, "default")
    end

    test "profiles that hold or derive keys any other way are refused at start", %{tmp_dir: dir} do
      for line <- [
            "aws_access_key_id = AKIAEXAMPLE",
            "aws_secret_access_key = secret",
            "aws_session_token = token",
            "credential_process = /usr/local/bin/creds",
            "credential_process =",
            "role_arn = arn:aws:iam::111122223333:role/x",
            "source_profile = base",
            "credential_source = Ec2InstanceMetadata",
            "web_identity_token_file = /var/token"
          ] do
        config(
          dir,
          session_profile() |> String.replace("[profile dev]\n", "[profile dev]\n#{line}\n")
        )

        # `==`, not a match: a failed match raises before the message is shown.
        assert SSOProfile.resolve(dir, "dev") == {:error, :unsupported_profile}, line
        assert start_sso_link(dir) == {:error, :invalid_config}, line
      end

      # Refused before any SSO setting is read.
      config(
        dir,
        "[profile dev]\naws_access_key_id = AKIAEXAMPLE\naws_secret_access_key = secret\n"
      )

      assert SSOProfile.resolve(dir, "dev") == {:error, :unsupported_profile}
    end

    test "reads real-world config syntax and rejects inconsistent settings", %{tmp_dir: dir} do
      cache(dir, "corp", %{"accessToken" => "tok", "expiresAt" => "2031-01-01T00:00:00UTC"})

      http = fn :get, @portal, _, _, _ -> {:ok, 200, [], role_json("ParsedKey", @now + 3_600)} end

      config(
        dir,
        "# leading comment\r\n[default]\r\nregion = eu-central-1\r\n\r\n" <>
          "[profile   dev ]\r\n; another comment\r\nsso_session = corp\r\n" <>
          "sso_account_id = 111122223333\r\nsso_role_name = Developer   # inline\r\n" <>
          "s3 =\r\n  max_concurrent_requests = 10\r\n\r\n" <>
          "[sso-session corp]\r\nsso_start_url = https://d-1234567890.awsapps.com/start\r\n" <>
          "sso_region = eu-west-1 ; primary\r\nsso_registration_scopes = sso:account:access\r\n"
      )

      assert {:ok, %{access_key_id: "ParsedKey"}} = CredentialSource.fetch(start_sso(dir, http))

      for broken <- [
            String.replace(
              session_profile(),
              "sso_account_id = 111122223333",
              "sso_account_id = 1111"
            ),
            String.replace(
              session_profile(),
              "sso_role_name = Developer",
              "sso_role_name = Dev Ops"
            ),
            String.replace(session_profile(), "[sso-session corp]", "[sso-session other]"),
            String.replace(session_profile(), "sso_region = eu-west-1", "sso_region = west"),
            String.replace(session_profile(), "https://d-1234567890", "http://d-1234567890"),
            session_profile() <>
              "\n[profile dev]\nsso_start_url = https://elsewhere.example/start\n",
            String.replace(session_profile(), "[profile dev]", "[profile other]")
          ] do
        config(dir, broken)

        assert {:error, :invalid_config} = start_sso_link(dir),
               broken
      end
    end

    test "China regions use the .com.cn SSO endpoints", %{tmp_dir: dir} do
      config(dir, String.replace(session_profile(), "eu-west-1", "cn-north-1"))
      cache(dir, "corp", %{"accessToken" => "cn", "expiresAt" => iso(@now + 3_600)})

      http = fn :get,
                "https://portal.sso.cn-north-1.amazonaws.com.cn/federation/credentials?" <> _,
                _,
                _,
                _ ->
        {:ok, 200, [], role_json("ChinaKey", @now + 3_600)}
      end

      assert {:ok, %{access_key_id: "ChinaKey"}} = CredentialSource.fetch(start_sso(dir, http))
    end
  end

  defp concurrently(n, fun),
    do: 1..n |> Enum.map(fn _ -> Task.async(fun) end) |> Enum.map(&Task.await/1)

  # status/1 reads the table without waiting: let queued refreshes finish first.
  defp settle(name), do: :sys.get_state(name)

  # Deliver the pending refresh timer now instead of waiting for it.
  defp fire_timer(name) do
    %{timer: timer} = :sys.get_state(name)
    send(Process.whereis(name), {:timeout, timer, :refresh})
    settle(name)
  end

  defp unique, do: :"credential_source_#{System.unique_integer([:positive])}"

  defp start_source(%{http: http, clock: clock}, opts),
    do: start_source([http: http, clock: fn -> Agent.get(clock, & &1) end] ++ opts)

  defp start_source(opts) do
    name = unique()
    {source, seams} = Keyword.pop!(opts, :source)
    seams = Keyword.put_new(seams, :clock, fn -> @now end)

    start_supervised!(AwsCredentials.spec(name, source, seams))
    name
  end

  defp start_sso(dir, http),
    do: start_source(source: {:sso_profile, "dev"}, aws_dir: dir, http: http)

  # Starts outside the supervisor: these calls are expected to fail.
  defp start_sso_link(dir) do
    CredentialSource.start_link([name: unique(), source: {:sso_profile, "dev"}],
      aws_dir: dir,
      http: fn _, _, _, _, _ -> flunk("must not request") end
    )
  end

  defp session_profile do
    """
    [profile dev]
    sso_session = corp
    sso_account_id = 111122223333
    sso_role_name = Developer
    region = eu-central-1

    [sso-session corp]
    sso_start_url = https://d-1234567890.awsapps.com/start
    sso_region = eu-west-1
    sso_registration_scopes = sso:account:access
    """
  end

  defp config(dir, text), do: File.write!(Path.join(dir, "config"), text)

  defp cache(dir, key, contents) do
    path = SSOProfile.cache_file(dir, key)
    File.mkdir_p!(Path.dirname(path))
    File.write!(path, Jason.encode!(contents))
  end

  defp iso(unix), do: unix |> DateTime.from_unix!() |> DateTime.to_iso8601()

  defp instance_json(key, expires, overrides \\ %{}) do
    %{
      "AccessKeyId" => key,
      "SecretAccessKey" => "secret-#{key}",
      "Token" => "token-#{key}",
      "Expiration" => iso(expires)
    }
    |> Map.merge(overrides)
    |> Jason.encode!()
  end

  defp role_json(key, expires) do
    Jason.encode!(%{
      "roleCredentials" => %{
        "accessKeyId" => key,
        "secretAccessKey" => "secret-#{key}",
        "sessionToken" => "session-#{key}",
        "expiration" => expires * 1_000
      }
    })
  end
end
