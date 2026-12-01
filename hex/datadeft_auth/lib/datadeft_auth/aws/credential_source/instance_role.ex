defmodule DatadeftAuth.AWS.CredentialSource.InstanceRole do
  @moduledoc false

  # ECS task role when the ECS agent has set the container credentials path,
  # otherwise the EC2 instance profile through IMDSv2. A failing ECS lookup
  # never falls back to EC2: on ECS-on-EC2 that would be the host's role.

  alias DatadeftAuth.AWS.Credentials

  @ecs "http://169.254.170.2"
  @imds "http://169.254.169.254"
  @timeout 2_000
  @path ~r/\A\/[\x21-\x7e]{0,1023}\z/
  @role ~r/\A[\w+=,.@-]{1,128}\z/
  @imds_token ~r/\A[\x21-\x7e]{1,1024}\z/

  # The ECS agent sets the relative URI in every container with a task role.
  # The two EKS variables are only checked: a pod whose role comes from Pod
  # Identity or IRSA must not silently get the node's role from IMDS, so the
  # source refuses to start there instead.
  @spec ecs_path(:environment | nil | binary()) ::
          {:ok, nil | binary()} | {:error, :invalid_config}
  def ecs_path(:environment) do
    case System.get_env("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI") do
      path when path in [nil, ""] ->
        if eks_identity?(), do: {:error, :invalid_config}, else: {:ok, nil}

      path ->
        ecs_path(path)
    end
  end

  def ecs_path(nil), do: {:ok, nil}
  def ecs_path(""), do: {:ok, nil}

  def ecs_path(path) when is_binary(path) do
    if Regex.match?(@path, path), do: {:ok, path}, else: {:error, :invalid_config}
  end

  def ecs_path(_), do: {:error, :invalid_config}

  defp eks_identity? do
    Enum.any?(
      ["AWS_CONTAINER_CREDENTIALS_FULL_URI", "AWS_WEB_IDENTITY_TOKEN_FILE"],
      &(System.get_env(&1) not in [nil, ""])
    )
  end

  @spec fetch(nil | binary(), function()) ::
          {:ok, Credentials.t(), non_neg_integer()} | {:error, :unavailable}
  def fetch(nil, http), do: ec2(http)
  def fetch(path, http), do: ecs(path, http)

  defp ecs(path, http) do
    with {:ok, 200, _, body} <- http.(:get, @ecs <> path, [], "", @timeout),
         {:ok, %{} = document} <- Jason.decode(body) do
      credentials(document)
    else
      _ -> {:error, :unavailable}
    end
  end

  # IMDSv2 only: no metadata request is made without a session token.
  defp ec2(http) do
    with {:ok, 200, _, token} <-
           http.(
             :put,
             @imds <> "/latest/api/token",
             [{"x-aws-ec2-metadata-token-ttl-seconds", "21600"}],
             "",
             @timeout
           ),
         true <- Regex.match?(@imds_token, token),
         auth = [{"x-aws-ec2-metadata-token", token}],
         base = @imds <> "/latest/meta-data/iam/security-credentials/",
         {:ok, 200, _, roles} <- http.(:get, base, auth, "", @timeout),
         {:ok, role} <- first_role(roles),
         {:ok, 200, _, body} <- http.(:get, base <> role, auth, "", @timeout),
         {:ok, %{"Code" => "Success"} = document} <- Jason.decode(body) do
      credentials(document)
    else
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
       when is_binary(token) and is_binary(expiration) do
    with {:ok, %Credentials{} = credentials} <- Credentials.new(access, secret, token),
         {:ok, expires_at, _} <- DateTime.from_iso8601(expiration) do
      {:ok, credentials, DateTime.to_unix(expires_at)}
    else
      _ -> {:error, :unavailable}
    end
  end

  defp credentials(_), do: {:error, :unavailable}
end
