defmodule DatadeftAuth.AWS.CredentialSource.InstanceRole do
  @moduledoc false

  # The configured source selects one endpoint. An ECS lookup must never
  # fall back to EC2, which could return the host's role on ECS-on-EC2.

  alias DatadeftAuth.AWS.Credentials

  @ecs "http://169.254.170.2"
  @imds "http://169.254.169.254"
  @credentials_path "/latest/meta-data/iam/security-credentials/"
  @timeout 2_000
  @path ~r/\A\/[\x21-\x7e]{0,1023}\z/
  @role ~r/\A[\w+=,.@-]{1,128}\z/
  @imds_token ~r/\A[\x21-\x7e]{1,1024}\z/
  @ecs_path_var "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI"
  @container_markers [
    @ecs_path_var,
    "ECS_CONTAINER_METADATA_URI_V4",
    "AWS_CONTAINER_CREDENTIALS_FULL_URI",
    "AWS_WEB_IDENTITY_TOKEN_FILE"
  ]

  # Reject known container environments, even if a marker is empty.
  # These markers never select a different provider.
  @spec ec2_allowed?() :: boolean()
  def ec2_allowed?, do: Enum.all?(@container_markers, &is_nil(System.get_env(&1)))

  # The ECS agent sets the relative URI in every container with a task role.
  @spec ecs_path(:environment | nil | binary()) :: {:ok, binary()} | {:error, :invalid_config}
  def ecs_path(:environment), do: ecs_path(System.get_env(@ecs_path_var))

  def ecs_path(path) when is_binary(path) do
    if Regex.match?(@path, path), do: {:ok, path}, else: {:error, :invalid_config}
  end

  def ecs_path(_), do: {:error, :invalid_config}

  @spec fetch_ecs(binary(), function()) ::
          {:ok, Credentials.t(), non_neg_integer()} | {:error, :unavailable}
  def fetch_ecs(path, http) do
    with {:ok, 200, _, body} <- http.(:get, @ecs <> path, [], "", @timeout),
         {:ok, %{} = document} <- Jason.decode(body) do
      credentials(document)
    else
      _ -> {:error, :unavailable}
    end
  end

  # IMDSv2 only: no metadata request is made without a session token.
  @spec fetch_ec2(function()) ::
          {:ok, Credentials.t(), non_neg_integer()} | {:error, :unavailable}
  def fetch_ec2(http) do
    with {:ok, token} <- fetch_token(http),
         {:ok, roles} <- metadata_get(http, @credentials_path, token),
         {:ok, role} <- first_role(roles),
         {:ok, body} <- metadata_get(http, @credentials_path <> role, token),
         {:ok, %{"Code" => "Success"} = document} <- Jason.decode(body) do
      credentials(document)
    else
      _ -> {:error, :unavailable}
    end
  end

  defp fetch_token(http) do
    headers = [{"x-aws-ec2-metadata-token-ttl-seconds", "21600"}]

    with {:ok, 200, _, token} <- http.(:put, @imds <> "/latest/api/token", headers, "", @timeout),
         true <- Regex.match?(@imds_token, token) do
      {:ok, token}
    else
      _ -> {:error, :unavailable}
    end
  end

  defp metadata_get(http, path, token) do
    headers = [{"x-aws-ec2-metadata-token", token}]

    case http.(:get, @imds <> path, headers, "", @timeout) do
      {:ok, 200, _, body} -> {:ok, body}
      _ -> {:error, :unavailable}
    end
  end

  defp first_role(roles) do
    role = roles |> String.split(["\r\n", "\n"], trim: true) |> List.first("") |> String.trim()
    if Regex.match?(@role, role), do: {:ok, role}, else: {:error, :unavailable}
  end

  defp credentials(%{
         "AccessKeyId" => access,
         "SecretAccessKey" => secret,
         "Token" => token,
         "Expiration" => expiration
       })
       when is_binary(expiration) do
    with {:ok, credentials} <- Credentials.new(access, secret, token),
         {:ok, expires_at, _} <- DateTime.from_iso8601(expiration) do
      {:ok, credentials, DateTime.to_unix(expires_at)}
    else
      _ -> {:error, :unavailable}
    end
  end

  defp credentials(_), do: {:error, :unavailable}
end
