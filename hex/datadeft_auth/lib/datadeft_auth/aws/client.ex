defmodule DatadeftAuth.AWS.Client do
  @moduledoc """
  Signed client configuration shared by the DynamoDB, SES and Secrets Manager
  adapters. Add the optional `:aws_signature` dependency to enable it.
  Credentials come only from a running `DatadeftAuth.AWS.CredentialSource`
  (SSO profile or instance role). The client never follows redirects or
  rewrites ambiguous requests.
  """
  alias DatadeftAuth.AWS.{CredentialSource, Credentials, HTTPS, Region}

  @enforce_keys [:region, :source, :transport, :clock]
  defstruct @enforce_keys
  @opaque t :: %__MODULE__{}
  @type headers :: [{binary(), binary()}]
  @type transport ::
          (binary(), headers(), binary() ->
             {:ok, non_neg_integer(), headers(), binary()} | {:error, term()})

  @response_cap 25 * 1024 * 1024
  # Fixed at compile time for both new/3 and sign/7: an app that adds
  # :aws_signature later must run `mix deps.compile datadeft_auth --force`.
  @signing Code.ensure_loaded?(:aws_signature)

  @doc """
  Configure a standard AWS endpoint in the supplied region, signing with the
  credential source registered as `source`. The optional `:transport` and
  `:clock` are injection points for tests or a caller-managed HTTPS client.
  The default needs OTP inets >= 9.6.1 to disable automatic retries. On older
  OTP pass a custom transport that enforces TLS peer/hostname validation and
  does not retry, follow redirects or log credentials or payloads.
  """
  @spec new(binary(), CredentialSource.name(), keyword()) ::
          {:ok, t()} | {:error, :invalid_config}
  def new(region, source, opts \\ []) do
    with true <-
           Region.valid?(region) and CredentialSource.name?(source) and Keyword.keyword?(opts),
         {:ok, opts} <- Keyword.validate(opts, transport: nil, clock: &DateTime.utc_now/0),
         {:ok, transport} <- transport(opts[:transport]),
         clock when is_function(clock, 0) <- opts[:clock],
         true <- @signing do
      {:ok, %__MODULE__{region: region, source: source, transport: transport, clock: clock}}
    else
      _ -> {:error, :invalid_config}
    end
  end

  defp transport(nil) do
    if HTTPS.supported?(), do: {:ok, &HTTPS.post/3}, else: {:error, :invalid_config}
  end

  defp transport(transport) when is_function(transport, 3), do: {:ok, transport}
  defp transport(_), do: {:error, :invalid_config}

  @doc false
  @spec post(term(), :dynamodb | :secrets_manager | :ses, binary() | nil, map()) ::
          {:ok, integer(), headers(), binary()} | {:error, :unavailable}
  def post(%__MODULE__{} = client, service, target, input) when is_map(input) do
    {host, path, scope, type} = endpoint(service, client.region)
    url = "https://" <> host <> path
    headers = [{"content-type", type}, {"host", host}]
    headers = if is_binary(target), do: [{"x-amz-target", target} | headers], else: headers

    with {:ok, body} <- Jason.encode(input),
         deliver = &send_signed(client, scope, url, headers, body, &1),
         {:ok, credentials} <- CredentialSource.fetch(client.source),
         {:ok, response} <- deliver.(credentials),
         {:ok, {status, response_headers, response}} <-
           retry_if_expired(response, client.source, credentials, deliver) do
      {:ok, status, response_headers, response}
    else
      _ -> {:error, :unavailable}
    end
  catch
    _, _ -> {:error, :unavailable}
  end

  def post(_, _, _, _), do: {:error, :unavailable}

  defp send_signed(client, scope, url, headers, body, %Credentials{} = credentials) do
    with %DateTime{utc_offset: 0, std_offset: 0} = now <- client.clock.(),
         {:ok, signed} <- sign(client.region, scope, now, url, headers, body, credentials),
         {:ok, status, response_headers, response} <- client.transport.(url, signed, body),
         true <-
           is_integer(status) and is_list(response_headers) and
             is_binary(response) and byte_size(response) <= @response_cap do
      {:ok, {status, response_headers, response}}
    else
      _ -> {:error, :unavailable}
    end
  end

  # AWS checks the security token before it runs the operation, so a request
  # rejected as expired did not execute. Refresh once and send it once more,
  # only if the source now has different credentials.
  defp retry_if_expired(response, source, credentials, deliver) do
    if expired_token?(response) do
      :ok = CredentialSource.rejected(source, credentials)

      with {:ok, fresh} <- CredentialSource.fetch(source),
           false <- fresh == credentials,
           {:ok, response} <- deliver.(fresh),
           false <- expired_token?(response) do
        {:ok, response}
      else
        _ -> {:error, :unavailable}
      end
    else
      {:ok, response}
    end
  end

  defp expired_token?({status, headers, body}) when status in [400, 403] do
    payload =
      case decode_map(body) do
        {:ok, payload} -> payload
        _ -> %{}
      end

    error_code(payload, headers) in ["ExpiredTokenException", "ExpiredToken"]
  end

  defp expired_token?(_), do: false

  @doc false
  @spec decode_map(binary()) :: {:ok, map()} | {:error, :internal}
  def decode_map(body) do
    case Jason.decode(body) do
      {:ok, value} when is_map(value) -> {:ok, value}
      _ -> {:error, :internal}
    end
  end

  @doc false
  @spec error_code(map(), headers()) :: binary() | nil
  def error_code(payload, headers) do
    candidate =
      payload["__type"] || payload["code"] || payload["Code"] ||
        Enum.find_value(headers, fn
          {"x-amzn-errortype", value} -> value
          _ -> nil
        end)

    if is_binary(candidate) and byte_size(candidate) <= 256 do
      candidate |> :binary.split("#", [:global]) |> List.last() |> :binary.split(":") |> hd()
    end
  end

  if @signing do
    defp sign(region, service, utc, url, headers, body, credentials) do
      headers = [{"x-amz-security-token", credentials.session_token} | headers]

      signed =
        :aws_signature.sign_v4(
          credentials.access_key_id,
          credentials.secret_access_key,
          region,
          service,
          utc |> DateTime.to_naive() |> NaiveDateTime.to_erl(),
          "POST",
          url,
          headers,
          body
        )

      {:ok, Enum.map(signed, fn {name, value} -> {String.downcase(name, :ascii), value} end)}
    end
  else
    defp sign(_, _, _, _, _, _, _), do: {:error, :unavailable}
  end

  defp endpoint(:dynamodb, region),
    do: {Region.host("dynamodb", region), "/", "dynamodb", "application/x-amz-json-1.0"}

  defp endpoint(:secrets_manager, region),
    do:
      {Region.host("secretsmanager", region), "/", "secretsmanager", "application/x-amz-json-1.1"}

  defp endpoint(:ses, region),
    do: {Region.host("email", region), "/v2/email/outbound-emails", "ses", "application/json"}
end

defimpl Inspect, for: DatadeftAuth.AWS.Client do
  def inspect(_, _), do: "#DatadeftAuth.AWS.Client<redacted>"
end
