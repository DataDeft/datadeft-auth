defmodule DatadeftAuth.AWS.SecretsManager do
  @moduledoc """
  Load Rust-compatible auth documents at application setup. Specify previous
  material explicitly; only an absent AWSPREVIOUS stage for the same secret
  is optional. The AWS client owns signing and credentials.
  """
  alias DatadeftAuth.AWS.{AuthSecrets, Client}

  @type manager :: :aws_secrets_manager
  @type version :: {:stage, binary()} | {:version_id, binary()}

  defmodule Reference do
    @moduledoc false
    @enforce_keys [:manager, :name, :version]
    defstruct @enforce_keys
    @opaque t :: %__MODULE__{}
  end

  defmodule Documents do
    @moduledoc false
    @enforce_keys [:active, :previous]
    defstruct @enforce_keys
    @opaque t :: %__MODULE__{}
  end

  @doc "Configure an AWS Secrets Manager name or ARN and explicit stage or version ID."
  @spec reference(binary(), version()) :: {:ok, Reference.t()} | {:error, :invalid_config}
  def reference(name, version \\ {:stage, "AWSCURRENT"})

  def reference(name, {kind, value} = version) when kind in [:stage, :version_id] do
    if metadata?(name, 2048) and metadata?(value, 256) do
      {:ok, %Reference{manager: :aws_secrets_manager, name: name, version: version}}
    else
      {:error, :invalid_config}
    end
  end

  def reference(_, _), do: {:error, :invalid_config}

  @doc "Fetch each configured document once, preserving app-owned JSON fields."
  @spec fetch_auth_secret_documents(Client.t(), Reference.t(), Reference.t() | nil) ::
          {:ok, Documents.t()} | {:error, atom()}
  def fetch_auth_secret_documents(client, active, previous \\ nil)

  def fetch_auth_secret_documents(%Client{} = client, %Reference{} = active, previous)
      when is_struct(previous, Reference) or is_nil(previous) do
    with {:ok, current} <- fetch(client, active, false),
         {:ok, old} <- fetch_previous(client, active, previous) do
      {:ok, %Documents{active: current, previous: old}}
    end
  end

  def fetch_auth_secret_documents(_, _, _), do: {:error, :invalid_config}

  @doc "Get the active JSON for app-owned fields. Contains secrets: do not log."
  @spec active_json(Documents.t()) :: binary()
  def active_json(%Documents{active: active}), do: active

  @doc "Get the previous JSON, if any. Contains secrets: do not log."
  @spec previous_json(Documents.t()) :: binary() | nil
  def previous_json(%Documents{previous: previous}), do: previous

  @doc "Load the library's typed key material from already-fetched documents."
  @spec load(Documents.t()) :: {:ok, AuthSecrets.t()} | {:error, :internal}
  def load(%Documents{active: active, previous: previous}),
    do: AuthSecrets.from_json(active, previous)

  @doc "Fetch and load typed active and optional previous keys in one step."
  @spec resolve_auth_secrets(Client.t(), Reference.t(), Reference.t() | nil) ::
          {:ok, AuthSecrets.t()} | {:error, atom()}
  def resolve_auth_secrets(client, active, previous \\ nil) do
    with {:ok, documents} <- fetch_auth_secret_documents(client, active, previous),
         do: load(documents)
  end

  defp fetch_previous(_, _, nil), do: {:ok, nil}

  defp fetch_previous(
         client,
         %Reference{name: name},
         %Reference{name: name, version: {:stage, "AWSPREVIOUS"}} = previous
       ),
       do: fetch(client, previous, true)

  defp fetch_previous(client, _, previous), do: fetch(client, previous, false)

  defp fetch(
         client,
         %Reference{manager: :aws_secrets_manager, name: name, version: {kind, value}},
         optional?
       ) do
    input = %{"SecretId" => name, version_field(kind) => value}

    case Client.post(client, :secrets_manager, "secretsmanager.GetSecretValue", input) do
      {:ok, 200, _, body} -> secret_string(body)
      {:ok, 400, headers, body} when optional? -> missing_previous(body, headers)
      _ -> {:error, :unavailable}
    end
  end

  defp fetch(_, _, _), do: {:error, :invalid_config}

  defp secret_string(body) do
    case Client.decode_map(body) do
      {:ok, %{"SecretString" => json}} when is_binary(json) and byte_size(json) in 1..65_536 ->
        {:ok, json}

      _ ->
        {:error, :internal}
    end
  end

  defp missing_previous(body, headers) do
    with {:ok, payload} <- Client.decode_map(body),
         "ResourceNotFoundException" <- Client.error_code(payload, headers) do
      {:ok, nil}
    else
      _ -> {:error, :unavailable}
    end
  end

  defp version_field(:stage), do: "VersionStage"
  defp version_field(:version_id), do: "VersionId"

  defp metadata?(value, cap) when is_binary(value) and byte_size(value) in 1..cap//1,
    do: String.valid?(value) and not Regex.match?(~r/[\x00-\x1f\x7f]/, value)

  defp metadata?(_, _), do: false
end

defimpl Inspect, for: DatadeftAuth.AWS.SecretsManager.Reference do
  def inspect(_, _), do: "#DatadeftAuth.AWS.SecretsManager.Reference<redacted>"
end

defimpl Inspect, for: DatadeftAuth.AWS.SecretsManager.Documents do
  def inspect(_, _), do: "#DatadeftAuth.AWS.SecretsManager.Documents<redacted>"
end
