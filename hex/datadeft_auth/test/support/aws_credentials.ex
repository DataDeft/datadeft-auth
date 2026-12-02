defmodule DatadeftAuth.Test.AwsCredentials do
  @moduledoc false

  # Synthetic temporary credentials through a real CredentialSource whose ECS
  # endpoint is a test function. Tests never construct credentials directly.
  # Options: :access, :secret and :token for the fixed answer, or :http to
  # replace the ECS endpoint entirely.

  alias DatadeftAuth.AWS.CredentialSource

  @path "/synthetic"

  def start(opts \\ []) do
    name = :"aws_credentials_#{System.unique_integer([:positive])}"
    ExUnit.Callbacks.start_supervised!(child_spec(name, opts))
    name
  end

  def child_spec(name, opts \\ []) do
    http = Keyword.get_lazy(opts, :http, fn -> ecs(opts) end)
    spec(name, :instance_role, ecs_relative_uri: @path, http: http)
  end

  # Any source with test seams. The id is what stop_supervised/1 expects.
  def spec(name, source, seams) do
    %{
      id: {CredentialSource, name},
      start: {CredentialSource, :start_link, [[name: name, source: source], seams]}
    }
  end

  # The ECS credentials document with a one-hour expiry.
  def document(access, secret, token) do
    Jason.encode!(%{
      "AccessKeyId" => access,
      "SecretAccessKey" => secret,
      "Token" => token,
      "Expiration" => DateTime.utc_now() |> DateTime.add(3_600) |> DateTime.to_iso8601()
    })
  end

  defp ecs(opts) do
    access = Keyword.get(opts, :access, "SyntheticAccessKey")
    secret = Keyword.get(opts, :secret, "synthetic secret")
    token = Keyword.get(opts, :token, "synthetic-session-token")

    fn :get, "http://169.254.170.2" <> @path, [], "", _timeout ->
      {:ok, 200, [], document(access, secret, token)}
    end
  end
end
