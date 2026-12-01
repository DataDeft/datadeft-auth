defmodule DatadeftAuth.Test.AwsCredentials do
  @moduledoc false

  # Synthetic temporary credentials through a real CredentialSource whose ECS
  # endpoint is a test function. Tests never construct credentials directly.

  alias DatadeftAuth.AWS.CredentialSource

  def start(opts \\ []) do
    name = :"aws_credentials_#{System.unique_integer([:positive])}"
    ExUnit.Callbacks.start_supervised!(child_spec([name: name] ++ opts))
    name
  end

  def child_spec(opts) do
    CredentialSource.child_spec(
      name: Keyword.fetch!(opts, :name),
      source: :instance_role,
      ecs_relative_uri: "/synthetic",
      http:
        ecs(
          Keyword.get(opts, :access, "SyntheticAccessKey"),
          Keyword.get(opts, :secret, "synthetic secret"),
          Keyword.get(opts, :token, "synthetic-session-token")
        )
    )
  end

  def ecs(access, secret, token) do
    fn :get, "http://169.254.170.2/synthetic", [], "", _timeout ->
      expiration = DateTime.utc_now() |> DateTime.add(3_600) |> DateTime.to_iso8601()

      {:ok, 200, [],
       Jason.encode!(%{
         "AccessKeyId" => access,
         "SecretAccessKey" => secret,
         "Token" => token,
         "Expiration" => expiration
       })}
    end
  end
end
