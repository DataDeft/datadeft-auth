defmodule DatadeftAuth.AWS.DynamoDB.SignedClient do
  @moduledoc """
  Production DynamoDB JSON 1.0 adapter. Use
  `{DatadeftAuth.AWS.DynamoDB.SignedClient, aws_client}` as the repository client.
  A timeout or transport failure is ambiguous; this adapter never retries it.
  """
  @behaviour DatadeftAuth.AWS.DynamoDB.Client
  alias DatadeftAuth.AWS.Client
  alias DatadeftAuth.AWS.DynamoDB.Client, as: DynamoDBClient

  @operations ~w(GetItem PutItem UpdateItem Query Scan TransactWriteItems)
  @reason_codes ~w(None ConditionalCheckFailed ItemCollectionSizeLimitExceeded TransactionConflict ProvisionedThroughputExceeded ThrottlingError ValidationError)

  @impl true
  @spec request(Client.t(), String.t(), map()) :: DynamoDBClient.result()
  def request(client, operation, input) when operation in @operations and is_map(input) do
    case Client.post(client, :dynamodb, "DynamoDB_20120810." <> operation, input) do
      {:ok, 200, _, body} -> Client.decode_map(body)
      {:ok, 400, headers, body} -> decode_error(operation, body, headers)
      _ -> {:error, :unavailable}
    end
  end

  def request(_, _, _), do: {:error, :internal}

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
