defmodule DatadeftAuth.Test.LocalDynamo do
  @moduledoc false
  @behaviour DatadeftAuth.AWS.DynamoDB.Client

  alias DatadeftAuth.AWS.{Client, HTTPS}
  alias DatadeftAuth.AWS.DynamoDB.SignedClient

  # The real signed operation and response decoder, with test-only transport
  # to the loopback DynamoDB server. The AWS client never has a local endpoint
  # or an unsigned production mode.
  def signed(endpoint, credential_source) do
    case URI.parse(endpoint) do
      %URI{scheme: "http", host: "127.0.0.1", port: port, path: path}
      when is_integer(port) and path in [nil, "", "/"] ->
        options = [timeout: 5_000, autoredirect: false]
        options = if HTTPS.supported?(), do: [{:autoretry, 0} | options], else: options

        transport = fn "https://dynamodb.eu-central-1.amazonaws.com/", headers, body ->
          {{"content-type", mime}, headers} = List.keytake(headers, "content-type", 0)
          headers = List.keydelete(headers, "host", 0)

          erl_headers =
            Enum.map(headers, fn {k, v} -> {String.to_charlist(k), String.to_charlist(v)} end)

          request = {String.to_charlist(endpoint), erl_headers, String.to_charlist(mime), body}

          # A fresh socket keeps transport replay out of service retry tests.
          case :httpc.request(:post, request, options,
                 body_format: :binary,
                 socket_opts: [nodelay: true]
               ) do
            {:ok, {{_, status, _}, _, response}} -> {:ok, status, [], response}
            _ -> {:error, :unavailable}
          end
        end

        with {:ok, client} <-
               Client.new("eu-central-1", credential_source, transport: transport) do
          {:ok, {SignedClient, client}}
        end

      _ ->
        {:error, :internal}
    end
  end

  # Test-only, loopback-only, unsigned setup operations. Never use with AWS.
  @impl true
  def request(endpoint, operation, input) do
    case URI.parse(endpoint) do
      %URI{scheme: "http", host: "127.0.0.1", port: port, path: path}
      when is_integer(port) and path in [nil, "", "/"] ->
        post(endpoint, operation, input)

      _ ->
        {:error, :internal}
    end
  end

  defp post(endpoint, operation, input) do
    headers = [
      {~c"x-amz-target", String.to_charlist("DynamoDB_20120810." <> operation)},
      {~c"authorization",
       ~c"AWS4-HMAC-SHA256 Credential=local/19700101/local/dynamodb/aws4_request, SignedHeaders=host, Signature=0000000000000000000000000000000000000000000000000000000000000000"}
    ]

    request =
      {String.to_charlist(endpoint), headers, ~c"application/x-amz-json-1.0",
       Jason.encode!(input)}

    case :httpc.request(:post, request, [timeout: 5_000, connect_timeout: 2_000],
           body_format: :binary
         ) do
      {:ok, {{_, 200, _}, _, body}} ->
        case Jason.decode(body) do
          {:ok, output} when is_map(output) -> {:ok, output}
          _ -> {:error, :internal}
        end

      {:ok, {{_, 400, _}, _, body}} ->
        case Jason.decode(body) do
          {:ok, %{"__type" => type} = output} ->
            cond do
              String.ends_with?(type, "#ConditionalCheckFailedException") ->
                {:error, :conditional_write_failed}

              String.ends_with?(type, "#TransactionCanceledException") ->
                {:error,
                 {:transaction_canceled,
                  Enum.map(Map.get(output, "CancellationReasons", []), &Map.get(&1, "Code"))}}

              true ->
                {:error, :internal}
            end

          _ ->
            {:error, :internal}
        end

      _ ->
        {:error, :unavailable}
    end
  end
end
