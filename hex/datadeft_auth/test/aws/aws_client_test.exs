defmodule DatadeftAuth.AWS.ClientTest do
  use ExUnit.Case, async: true

  alias DatadeftAuth.AWS.{Client, Credentials, HTTPS}
  alias DatadeftAuth.AWS.DynamoDB.SignedClient

  @date ~U[2026-07-09 12:00:00Z]
  @id "SyntheticAccessKey"
  @secret "synthetic test key, never a credential"
  @token "synthetic/session+token=="

  setup do
    credentials = fn ->
      send(self(), :credentials_requested)
      Credentials.new(@id, @secret, @token)
    end

    %{credentials: credentials}
  end

  test "DynamoDB signs the exact HTTPS JSON request including temporary credentials", ctx do
    transport = fn url, headers, body ->
      send(self(), {:wire, url, Map.new(headers), body})
      {:ok, 200, [], ~s({"Item":{"pk":{"S":"synthetic"}}})}
    end

    {:ok, client} = client(ctx.credentials, transport)

    assert {:ok, %{"Item" => %{"pk" => %{"S" => "synthetic"}}}} =
             SignedClient.request(client, "GetItem", %{"TableName" => "synthetic"})

    assert_received :credentials_requested
    assert_received {:wire, "https://dynamodb.eu-central-1.amazonaws.com/", headers, body}
    assert headers["host"] == "dynamodb.eu-central-1.amazonaws.com"
    assert headers["content-type"] == "application/x-amz-json-1.0"
    assert headers["x-amz-target"] == "DynamoDB_20120810.GetItem"
    assert headers["x-amz-security-token"] == @token
    assert headers["x-amz-date"] == "20260709T120000Z"
    assert body == ~s({"TableName":"synthetic"})

    assert headers["authorization"] ==
             "AWS4-HMAC-SHA256 Credential=SyntheticAccessKey/20260709/eu-central-1/dynamodb/aws4_request,SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date;x-amz-security-token;x-amz-target,Signature=36573cf4b1582701bed7d8c1ef3b27f746133c6c9c4c0bed1df5dc6c4c7f3ee3"

    refute inspect(client) =~ @id
  end

  test "DynamoDB maps only verified ordered error codes and never retries ambiguous writes",
       ctx do
    for {status, body, expected} <- [
          {400, ~s({"__type":"aws#ConditionalCheckFailedException","message":"sensitive"}),
           {:error, :conditional_write_failed}},
          {400,
           ~s({"__type":"aws#TransactionCanceledException","CancellationReasons":[{},{"Code":"ConditionalCheckFailed","Item":{"secret":{"S":"sensitive"}}},{"Code":"TransactionConflict"}]}),
           {:error,
            {:transaction_canceled, [nil, "ConditionalCheckFailed", "TransactionConflict"]}}},
          {400,
           ~s({"__type":"aws#TransactionCanceledException","CancellationReasons":[{"Code":"sensitive unrecognized data"}]}),
           {:error, {:transaction_canceled, ["Unknown"]}}},
          {400, ~s({"__type":"aws#IdempotentParameterMismatchException"}), {:error, :internal}},
          {400, ~s({"__type":"aws#ThrottlingException"}), {:error, :unavailable}},
          {503, ~s({"__type":"aws#ConditionalCheckFailedException"}), {:error, :unavailable}},
          {307, "redirect", {:error, :unavailable}}
        ] do
      transport = fn _, _, _ ->
        send(self(), :posted)
        {:ok, status, [], body}
      end

      {:ok, client} = client(ctx.credentials, transport)
      assert SignedClient.request(client, "TransactWriteItems", %{}) == expected
      assert_received :posted
      refute_received :posted
    end
  end

  test "default HTTPS refuses OTP releases whose HTTP client cannot disable POST replay", ctx do
    for version <- ["9.6.1", "9.6.1.1", "9.6.2", "9.7", "10.0"] do
      assert HTTPS.supported?(String.to_charlist(version)), version
    end

    for version <- ["9.6", "9.6.0", "9.6.0.9", "9.3.2.1", "9.6.x", "9..6.1", "", nil] do
      refute HTTPS.supported?(version && String.to_charlist(version)), inspect(version)
    end

    expected = if HTTPS.supported?(), do: {:ok, :client}, else: {:error, :invalid_config}

    result =
      case Client.new("eu-central-1", ctx.credentials) do
        {:ok, _} -> {:ok, :client}
        error -> error
      end

    assert result == expected
  end

  test "bad providers fail closed and never attempt transport; input is a fixed API", ctx do
    transporter = fn _, _, _ -> flunk("must not send") end
    {:ok, client} = client(fn -> raise "secret provider raised" end, transporter)
    assert SignedClient.request(client, "GetItem", %{}) == {:error, :unavailable}

    {:ok, client} = client(ctx.credentials, transporter)
    assert SignedClient.request(client, "Unrecognized", %{}) == {:error, :internal}

    assert {:error, :invalid_config} = Client.new("eu-central-1/redirect", ctx.credentials)
    assert {:error, :invalid_credentials} = Credentials.new("test\n", @secret)
    assert {:error, :invalid_credentials} = Credentials.new(@id, @secret, "\r\n")
  end

  defp client(credentials, transport) do
    Client.new("eu-central-1", credentials, clock: fn -> @date end, transport: transport)
  end
end
