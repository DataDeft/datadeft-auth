defmodule DatadeftAuth.AWS.CredentialSourceEnvTest do
  # Changes process environment variables, so it cannot run concurrently.
  use ExUnit.Case, async: false

  alias DatadeftAuth.AWS.CredentialSource
  alias DatadeftAuth.Test.AwsCredentials

  @ecs_uri "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI"
  @ecs_metadata "ECS_CONTAINER_METADATA_URI_V4"
  @container_markers [
    {@ecs_uri, "/v2/credentials/task"},
    {@ecs_metadata, "http://169.254.170.2/v4/task-fixture"},
    {"AWS_CONTAINER_CREDENTIALS_FULL_URI", "http://169.254.170.23/v1/credentials"},
    {"AWS_WEB_IDENTITY_TOKEN_FILE", "/var/run/secrets/token"}
  ]

  setup do
    saved = for {var, _} <- @container_markers, do: {var, System.get_env(var)}
    Enum.each(saved, fn {var, _} -> System.delete_env(var) end)

    on_exit(fn ->
      Enum.each(saved, fn
        {var, nil} -> System.delete_env(var)
        {var, value} -> System.put_env(var, value)
      end)
    end)
  end

  test "explicit ECS uses the agent path and never tries EC2 after an outage" do
    System.put_env(@ecs_uri, "/v2/credentials/task")
    System.put_env(@ecs_metadata, "http://169.254.170.2/v4/task-fixture")
    test = self()

    http = fn method, url, _, _, _ ->
      send(test, {:http, method, url})
      {:ok, 500, [], ""}
    end

    start_supervised!(AwsCredentials.spec(:env_ecs, :ecs_task_role, http: http))

    assert {:error, :unavailable} = CredentialSource.fetch(:env_ecs)
    assert_received {:http, :get, "http://169.254.170.2/v2/credentials/task"}
    refute_received {:http, _, "http://169.254.169.254" <> _}
  end

  test "explicit ECS refuses a missing, empty or invalid agent path before any request" do
    test = self()

    http = fn method, url, _, _, _ ->
      send(test, {:http, method, url})
      {:error, :unavailable}
    end

    # The setup left the path unset for the first attempt.
    for value <- [nil, "", "https://other.example/credentials"] do
      if value, do: System.put_env(@ecs_uri, value)

      assert {:error, :invalid_config} =
               CredentialSource.start_link([name: :env_ecs, source: :ecs_task_role], http: http)
    end

    refute_received {:http, _, _}
  end

  test "explicit EC2 refuses each container marker before any request" do
    test = self()

    http = fn method, url, _, _, _ ->
      send(test, {:http, method, url})
      {:error, :timeout}
    end

    for {var, value} <- @container_markers ++ [{@ecs_metadata, ""}] do
      System.put_env(var, value)

      result =
        CredentialSource.start_link(
          [name: :env_ec2, source: :ec2_instance_profile],
          http: http
        )

      assert result == {:error, :invalid_config}, "expected EC2 startup to refuse #{var}"

      System.delete_env(var)
    end

    refute_received {:http, _, _}
  end
end
