defmodule DatadeftAuth.AWS.CredentialSourceEnvTest do
  # Changes process environment variables, so it cannot run concurrently.
  use ExUnit.Case, async: false

  alias DatadeftAuth.AWS.CredentialSource

  @vars ~w(AWS_CONTAINER_CREDENTIALS_RELATIVE_URI AWS_CONTAINER_CREDENTIALS_FULL_URI AWS_WEB_IDENTITY_TOKEN_FILE)

  setup do
    saved = Map.new(@vars, &{&1, System.get_env(&1)})
    Enum.each(@vars, &System.delete_env/1)

    on_exit(fn ->
      Enum.each(saved, fn
        {var, nil} -> System.delete_env(var)
        {var, value} -> System.put_env(var, value)
      end)
    end)
  end

  test "the ECS agent path selects the task role" do
    System.put_env("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "/v2/credentials/task")
    test = self()

    http = fn method, url, _, _, _ ->
      send(test, {:http, method, url})
      {:ok, 500, [], ""}
    end

    start_supervised!(%{
      id: {CredentialSource, :env_ecs},
      start:
        {CredentialSource, :start_link, [[name: :env_ecs, source: :instance_role], [http: http]]}
    })

    assert {:error, :unavailable} = CredentialSource.fetch(:env_ecs)
    assert_received {:http, :get, "http://169.254.170.2/v2/credentials/task"}
    refute_received {:http, _, "http://169.254.169.254" <> _}
  end

  test "EKS pod identity or IRSA refuses to start instead of using the node role" do
    http = fn _, _, _, _, _ -> flunk("must not request") end

    for {var, value} <- [
          {"AWS_CONTAINER_CREDENTIALS_FULL_URI", "http://169.254.170.23/v1/credentials"},
          {"AWS_WEB_IDENTITY_TOKEN_FILE", "/var/run/secrets/token"}
        ] do
      System.put_env(var, value)

      assert {:error, :invalid_config} =
               CredentialSource.start_link([name: :env_eks, source: :instance_role], http: http)

      System.delete_env(var)
    end
  end
end
