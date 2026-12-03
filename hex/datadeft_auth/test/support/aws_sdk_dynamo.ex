defmodule DatadeftAuth.Test.AwsSdkDynamo do
  @moduledoc false
  @behaviour DatadeftAuth.AWS.DynamoDB.Client
  @behaviour AWS.HTTPClient

  alias DatadeftAuth.AWS.{Client, CredentialSource, Region}

  @operations %{
    "GetItem" => :get_item,
    "PutItem" => :put_item,
    "UpdateItem" => :update_item,
    "Query" => :query,
    "Scan" => :scan,
    "TransactWriteItems" => :transact_write_items
  }
  @reason_codes ~w(None ConditionalCheckFailed ItemCollectionSizeLimitExceeded TransactionConflict ProvisionedThroughputExceeded ThrottlingError ValidationError)
  @response_cap 25 * 1024 * 1024

  @impl DatadeftAuth.AWS.DynamoDB.Client
  def request(%Client{} = config, operation, input)
      when is_map_key(@operations, operation) and is_map(input) do
    action = Map.fetch!(@operations, operation)

    with {:ok, credentials} <- CredentialSource.fetch(config.source) do
      signed_request = &send_once(config, action, input, &1)

      signed_request.(credentials)
      |> retry_if_expired(config.source, credentials, signed_request)
      |> classify(operation)
    end
  catch
    _, _ -> {:error, :unavailable}
  end

  def request(_, _, _), do: {:error, :internal}

  defp send_once(config, action, input, credentials) do
    client =
      AWS.Client.create(
        credentials.access_key_id,
        credentials.secret_access_key,
        credentials.session_token,
        config.region,
        Region.host("dynamodb", config.region)
      )
      |> AWS.Client.put_http_client({__MODULE__, transport: config.transport})

    case apply(AWS.DynamoDB, action, [client, input, [enable_retries?: false]]) do
      {:ok, output, _} when is_map(output) -> {:ok, output}
      {:ok, _, _} -> {:error, :internal}
      {:error, {:unexpected_response, wire}} -> {:http_error, wire}
      _ -> {:error, :unavailable}
    end
  rescue
    Jason.DecodeError -> {:error, :internal}
  end

  # AWS says it did not run an operation with expired credentials. All other
  # failures are final here, even if they might be safe for a higher-level retry.
  defp retry_if_expired({:http_error, wire} = result, source, credentials, send_once) do
    if expired?(wire) do
      :ok = CredentialSource.rejected(source, credentials)

      with {:ok, fresh} <- CredentialSource.fetch(source),
           false <- fresh == credentials do
        send_once.(fresh)
      else
        _ -> {:error, :unavailable}
      end
    else
      result
    end
  end

  defp retry_if_expired(result, _, _, _), do: result

  defp expired?(%{status_code: status, headers: headers, body: body}) when status in [400, 403] do
    payload =
      case Client.decode_map(body) do
        {:ok, map} -> map
        _ -> %{}
      end

    Client.error_code(payload, headers) in ["ExpiredTokenException", "ExpiredToken"]
  end

  defp expired?(_), do: false

  @impl AWS.HTTPClient
  def request(:post, "https://" <> _ = url, body, headers, opts) do
    transport = Keyword.fetch!(opts, :transport)
    headers = lower_header_names(headers)

    with {:ok, status, response_headers, response} <-
           transport.(url, headers, IO.iodata_to_binary(body)),
         true <-
           is_integer(status) and is_list(response_headers) and
             is_binary(response) and byte_size(response) <= @response_cap do
      {:ok, %{status_code: status, headers: lower_header_names(response_headers), body: response}}
    else
      _ -> {:error, :unavailable}
    end
  end

  def request(_, _, _, _, _), do: {:error, :unavailable}

  defp lower_header_names(headers),
    do: Enum.map(headers, fn {name, value} -> {String.downcase(name, :ascii), value} end)

  defp classify({:http_error, %{status_code: 400, headers: headers, body: body}}, operation),
    do: decode_error(operation, body, headers)

  defp classify({:http_error, _}, _), do: {:error, :unavailable}
  defp classify(result, _), do: result

  # Same mapping as SignedClient: keep this copy in test support so the
  # experiment cannot change the currently shipped AWS boundary.
  defp decode_error(operation, body, headers) do
    case Client.decode_map(body) do
      {:ok, payload} -> classify_error(operation, payload, Client.error_code(payload, headers))
      _ -> {:error, :unavailable}
    end
  end

  defp classify_error(_, _, code)
       when code in ["ConditionalCheckFailed", "ConditionalCheckFailedException"],
       do: {:error, :conditional_write_failed}

  defp classify_error("TransactWriteItems", payload, "TransactionCanceledException"),
    do: cancellation(payload["CancellationReasons"])

  defp classify_error("TransactWriteItems", _, code)
       when code in ["IdempotentParameterMismatchException", "ValidationException"],
       do: {:error, :internal}

  defp classify_error(_, _, _), do: {:error, :unavailable}

  defp cancellation(reasons) when is_list(reasons) and length(reasons) <= 100,
    do: {:error, {:transaction_canceled, Enum.map(reasons, &reason/1)}}

  # As in the Rust SDK: absent or null reasons read as none, and a value that
  # is not a list does not parse, so the response counts as unavailable.
  defp cancellation(reasons) when is_list(reasons) or is_nil(reasons),
    do: {:error, {:transaction_canceled, []}}

  defp cancellation(_), do: {:error, :unavailable}

  defp reason(%{"Code" => code}) when code in @reason_codes, do: code
  defp reason(%{"Code" => code}) when not is_nil(code), do: "Unknown"
  defp reason(entry) when is_map(entry), do: nil
  defp reason(_), do: "Unknown"
end
