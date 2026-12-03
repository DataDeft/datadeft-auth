Code.require_file("../../../datadeft_auth/test/support/aws_sdk_dynamo.ex", __DIR__)

defmodule AwsTransports.AwsSdkDynamoTest do
  use ExUnit.Case, async: true

  alias AwsTransports.{TLSFixture, Transport}
  alias DatadeftAuth.AWS.Client
  alias DatadeftAuth.AWS.DynamoDB.SignedClient
  alias DatadeftAuth.Test.{AwsCredentials, AwsSdkDynamo}

  @implementations [SignedClient, AwsSdkDynamo]
  @input %{
    "ClientRequestToken" => "aid-00000000000000000000000000000000",
    "TransactItems" => [
      %{"Delete" => %{"TableName" => "synthetic", "Key" => %{"pk" => %{"S" => "synthetic"}}}}
    ]
  }

  test "the same lost-response fixture sees one POST with the original transaction token and input" do
    {port, certs, close} = TLSFixture.start(self())
    on_exit(close)
    start_supervised!(Transport.finch_child(__MODULE__.LostResponse, certs))
    source = AwsCredentials.start()

    for mod <- @implementations do
      client = tls_client(source, __MODULE__.LostResponse, port, "/retry")
      assert mod.request(client, "TransactWriteItems", @input) == {:error, :unavailable}
      assert_received {:received_post, "/retry", connection, response_body}
      assert Jason.decode!(response_body) == @input

      client = tls_client(source, __MODULE__.LostResponse, port, "/drop")
      assert mod.request(client, "TransactWriteItems", @input) == {:error, :unavailable}
      assert_received {:received_post, "/drop", ^connection, sent_body}
      assert Jason.decode!(sent_body) == @input
      refute_receive {:received_post, _, _, _}, 1_100

      client = tls_client(source, __MODULE__.LostResponse, port, "/after-drop")
      assert mod.request(client, "TransactWriteItems", @input) == {:ok, %{}}
      assert_received {:received_post, "/after-drop", next, sent_body}
      assert next != connection
      assert Jason.decode!(sent_body) == @input
    end
  end

  test "the same stream transport accepts the cap and refuses one byte more" do
    {port, certs, close} = TLSFixture.start(self())
    on_exit(close)
    start_supervised!(Transport.finch_child(__MODULE__.ResponseCap, certs))
    source = AwsCredentials.start()

    for mod <- @implementations do
      client = tls_client(source, __MODULE__.ResponseCap, port, "/at-cap")
      assert mod.request(client, "GetItem", %{}) == {:ok, %{}}
      assert_received {:received_post, "/at-cap", _, "{}"}

      client = tls_client(source, __MODULE__.ResponseCap, port, "/over-cap")
      assert mod.request(client, "GetItem", %{}) == {:error, :unavailable}
      assert_received {:received_post, "/over-cap", _, "{}"}
      refute_received {:received_post, _, _, _}
    end
  end

  test "both clients reject an over-cap result before JSON decoding, even with an injected transport" do
    source = AwsCredentials.start()
    body = :binary.copy(" ", 25 * 1024 * 1024 + 1)
    transport = fn _, _, _ -> {:ok, 200, [], body} end
    assert {:ok, client} = Client.new("eu-central-1", source, transport: transport)

    for mod <- @implementations do
      assert mod.request(client, "GetItem", %{}) == {:error, :unavailable}
    end
  end

  defp tls_client(source, name, port, path) do
    transport = fn url, headers, body ->
      assert url == "https://dynamodb.eu-central-1.amazonaws.com/"
      Transport.finch_post(name, "https://localhost:#{port}#{path}", headers, body)
    end

    assert {:ok, client} = Client.new("eu-central-1", source, transport: transport)
    client
  end
end
