defmodule DatadeftAuth.AWS.CredentialSourceEnvTest do
  # Changes process environment variables, so it cannot run concurrently.
  use ExUnit.Case, async: false

  alias DatadeftAuth.AWS.CredentialSource
  alias DatadeftAuth.Test.AwsCredentials

  @ecs_uri "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI"

  setup do
    saved = System.get_env(@ecs_uri)
    System.delete_env(@ecs_uri)

    on_exit(fn ->
      if is_nil(saved), do: System.delete_env(@ecs_uri), else: System.put_env(@ecs_uri, saved)
    end)
  end

  test "explicit ECS uses the agent path and never tries EC2 after an outage" do
    System.put_env(@ecs_uri, "/v2/credentials/task")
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

  test "explicit EC2 uses IMDSv2 even when an ECS agent path is present" do
    System.put_env(@ecs_uri, "/v2/credentials/task")
    test = self()

    http = fn method, url, _, _, _ ->
      send(test, {:http, method, url})
      {:error, :timeout}
    end

    start_supervised!(AwsCredentials.spec(:env_ec2, :ec2_instance_profile, http: http))

    assert {:error, :unavailable} = CredentialSource.fetch(:env_ec2)
    assert_received {:http, :put, "http://169.254.169.254/latest/api/token"}
    refute_received {:http, _, _}
  end
end
