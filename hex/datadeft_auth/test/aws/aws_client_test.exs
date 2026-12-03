defmodule DatadeftAuth.AWS.ClientTest do
  use ExUnit.Case, async: true

  alias DatadeftAuth.AWS.{Client, Credentials, HTTPS}
  alias DatadeftAuth.AWS.DynamoDB.SignedClient
  alias DatadeftAuth.Test.{AwsCredentials, AwsSdkDynamo}

  @implementations [SignedClient, AwsSdkDynamo]

  @date ~U[2026-07-09 12:00:00Z]
  @id "SyntheticAccessKey"
  @secret "synthetic test key, never a credential"
  @token "synthetic/session+token=="

  setup do
    %{credentials: AwsCredentials.start(access: @id, secret: @secret, token: @token)}
  end

  test "DynamoDB signs the exact HTTPS JSON request including temporary credentials", ctx do
    transport = fn url, headers, body ->
      send(self(), {:wire, url, Map.new(headers), body})
      {:ok, 200, [], ~s({"Item":{"pk":{"S":"synthetic"}}})}
    end

    {:ok, client} = client(ctx.credentials, transport)

    assert {:ok, %{"Item" => %{"pk" => %{"S" => "synthetic"}}}} =
             SignedClient.request(client, "GetItem", %{"TableName" => "synthetic"})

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
          {400, ~s({"__type":"aws#TransactionCanceledException"}),
           {:error, {:transaction_canceled, []}}},
          {400, ~s({"__type":"aws#TransactionCanceledException","CancellationReasons":"x"}),
           {:error, :unavailable}},
          {400, ~s({"__type":"aws#IdempotentParameterMismatchException"}), {:error, :internal}},
          {400, ~s({"__type":"aws#ThrottlingException"}), {:error, :unavailable}},
          {400, ~s({"__type":"aws#UnrecognizedClientException"}), {:error, :unavailable}},
          {503, ~s({"__type":"aws#ConditionalCheckFailedException"}), {:error, :unavailable}},
          {307, "redirect", {:error, :unavailable}}
        ] do
      transport = fn _, _, _ ->
        send(self(), :posted)
        {:ok, status, [], body}
      end

      {:ok, client} = client(ctx.credentials, transport)

      for mod <- @implementations do
        assert mod.request(client, "TransactWriteItems", %{}) == expected, inspect(mod)
        assert_received :posted
        refute_received :posted
      end
    end
  end

  test "an expired-token rejection refreshes once and resends once with new credentials" do
    for mod <- @implementations,
        {rejection, headers} <- [
          {~s({"__type":"com.amazonaws.dynamodb.v20120810#ExpiredTokenException"}), []},
          {"not json", [{"x-amzn-errortype", "ExpiredTokenException:http://internal"}]}
        ] do
      source = rotating_source()
      Process.put(:responses, [{400, headers, rejection}, {200, [], ~s({"Item":{}})}])
      {:ok, client} = client(source, &scripted/3)

      assert {:ok, %{"Item" => %{}}} = mod.request(client, "GetItem", %{})
      assert_received {:sent, first}
      assert_received {:sent, second}
      refute_received {:sent, _}
      assert first =~ "Credential=RotatingKey0/"
      assert second =~ "Credential=RotatingKey1/"
    end
  end

  test "an explicit expiry retry sends the identical transaction and request token" do
    input = %{
      "ClientRequestToken" => "aid-00000000000000000000000000000000",
      "TransactItems" => [%{"Delete" => %{"TableName" => "synthetic"}}]
    }

    for mod <- @implementations do
      Process.put(:responses, [{400, [], ~s({"__type":"ExpiredTokenException"})}, {200, [], "{}"}])

      transport = fn url, headers, body ->
        send(self(), {:transaction, body})
        scripted(url, headers, body)
      end

      {:ok, client} = client(rotating_source(), transport)
      assert mod.request(client, "TransactWriteItems", input) == {:ok, %{}}
      assert_received {:transaction, first}
      assert Jason.decode!(first) == input
      assert_received {:transaction, ^first}
      refute_received {:transaction, _}
    end
  end

  test "a second expired-token rejection, or unchanged credentials, is not retried again" do
    for mod <- @implementations do
      expired = ~s({"__type":"ExpiredTokenException"})
      Process.put(:responses, [{400, [], expired}, {400, [], expired}, {200, [], "{}"}])
      {:ok, client} = client(rotating_source(), &scripted/3)
      assert {:error, :unavailable} = mod.request(client, "GetItem", %{})
      assert_received {:sent, _}
      assert_received {:sent, _}
      refute_received {:sent, _}

      # The source keeps answering with the same credentials: no resend at all.
      Process.put(:responses, [{400, [], expired}, {200, [], "{}"}])
      {:ok, client} = client(AwsCredentials.start(), &scripted/3)
      assert {:error, :unavailable} = mod.request(client, "GetItem", %{})
      assert_received {:sent, _}
      refute_received {:sent, _}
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

  test "only a credential source name is accepted; a missing source fails closed", ctx do
    transporter = fn _, _, _ -> flunk("must not send") end
    {:ok, client} = client(:no_such_credential_source, transporter)
    assert SignedClient.request(client, "GetItem", %{}) == {:error, :unavailable}

    {:ok, client} = client(ctx.credentials, transporter)
    assert SignedClient.request(client, "Unrecognized", %{}) == {:error, :internal}

    assert {:error, :invalid_config} = Client.new("eu-central-1/redirect", ctx.credentials)

    for not_a_source <- [nil, true, "MyApp.Credentials", fn -> :keys end, {:keys, "a", "b"}] do
      assert {:error, :invalid_config} = Client.new("eu-central-1", not_a_source)
    end

    assert {:error, :invalid_credentials} = Credentials.new("test\n", @secret, @token)
    assert {:error, :invalid_credentials} = Credentials.new(@id, @secret, "\r\n")
    assert {:error, :invalid_credentials} = Credentials.new(@id, @secret, nil)
  end

  defp client(credentials, transport) do
    Client.new("eu-central-1", credentials, clock: fn -> @date end, transport: transport)
  end

  # Each refresh answers with the next key: RotatingKey0, RotatingKey1, ...
  defp rotating_source do
    {:ok, counter} = Agent.start_link(fn -> 0 end)

    AwsCredentials.start(
      http: fn :get, "http://169.254.170.2/synthetic", [], "", _ ->
        n = Agent.get_and_update(counter, &{&1, &1 + 1})

        {:ok, 200, [],
         AwsCredentials.document("RotatingKey#{n}", "synthetic", "synthetic-token-#{n}")}
      end
    )
  end

  defp scripted(_url, headers, _body) do
    send(self(), {:sent, Map.new(headers)["authorization"]})
    [{status, response_headers, body} | rest] = Process.get(:responses)
    Process.put(:responses, rest)
    {:ok, status, response_headers, body}
  end
end
