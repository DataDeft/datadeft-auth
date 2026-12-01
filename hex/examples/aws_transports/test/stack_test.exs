defmodule AwsTransports.StackTest do
  use ExUnit.Case, async: true

  alias AwsTransports.Stack
  alias DatadeftAuth.AWS.{Client, Credentials, SES}
  alias DatadeftAuth.MagicLink.Core.Email

  @table "dd-auth-acceptance-table"
  @secret "dd-auth-acceptance-secret"
  @recipient "recipient@example.com"

  test "one signed client wires secrets, the auth repository and the SES outbox" do
    client = client(&aws_fixture/3)
    {:ok, inbox} = Email.normalize(@recipient)

    render = fn _mail ->
      {:ok, %SES.Rendered{to: @recipient, subject: "Synthetic smoke", text: "No bearer data"}}
    end

    assert {:ok, stack} = Stack.load(client, @secret, @table, "sender@example.com", render)
    assert stack.keys.previous_storage_hmac_key
    assert {:ok, _request} = Stack.magic_link_request(stack, {"terms-v1", "privacy-v1"})

    now = System.system_time(:second)
    assert :ok = Stack.counter(stack, "synthetic-run", now)
    assert :ok = Stack.send_test_mail(stack, inbox, now)

    for operation <- [:current, :previous, :increment, :get, :send] do
      assert_receive {:operation, ^operation}
    end

    refute_received {:operation, _}
  end

  test "missing previous material is optional, but never falls back on access denied" do
    for code <- ["ResourceNotFoundException", "AccessDeniedException"] do
      transport = fn url, headers, raw ->
        case Jason.decode!(raw) do
          %{"VersionStage" => "AWSPREVIOUS"} ->
            true = url =~ "secretsmanager" and signed?(headers, "secretsmanager")
            response(:previous_error, 400, %{"__type" => code})

          _ ->
            aws_fixture(url, headers, raw)
        end
      end

      render = fn _ -> {:error, :internal} end
      result = Stack.load(client(transport), @secret, @table, "sender@example.com", render)

      case code do
        "ResourceNotFoundException" ->
          assert {:ok, stack} = result
          assert is_nil(stack.keys.previous_storage_hmac_key)

        "AccessDeniedException" ->
          assert {:error, :secrets} = result
      end

      assert_received {:operation, :current}
      assert_received {:operation, :previous_error}
      refute_received {:operation, _}
    end
  end

  defp client(transport) do
    {:ok, client} =
      Client.new("eu-central-1", fn -> Credentials.new("synthetic", "synthetic", "synthetic") end,
        transport: transport
      )

    client
  end

  defp aws_fixture(url, headers, raw) do
    headers = Map.new(headers)
    body = Jason.decode!(raw)

    case {url, headers["x-amz-target"], body} do
      {"https://secretsmanager.eu-central-1.amazonaws.com/", "secretsmanager.GetSecretValue",
       %{"SecretId" => @secret, "VersionStage" => "AWSCURRENT"}} ->
        true = signed?(headers, "secretsmanager")
        response(:current, 200, %{"SecretString" => document("current", 1)})

      {"https://secretsmanager.eu-central-1.amazonaws.com/", "secretsmanager.GetSecretValue",
       %{"SecretId" => @secret, "VersionStage" => "AWSPREVIOUS"}} ->
        true = signed?(headers, "secretsmanager")
        response(:previous, 200, %{"SecretString" => document("previous", 12)})

      {"https://dynamodb.eu-central-1.amazonaws.com/", "DynamoDB_20120810.UpdateItem",
       %{"TableName" => @table, "Key" => key}} ->
        true = signed?(headers, "dynamodb")
        send(self(), {:synthetic_key, key})
        response(:increment, 200, %{})

      {"https://dynamodb.eu-central-1.amazonaws.com/", "DynamoDB_20120810.GetItem",
       %{"TableName" => @table, "Key" => key, "ConsistentRead" => true}} ->
        true = signed?(headers, "dynamodb")
        assert_received {:synthetic_key, ^key}
        response(:get, 200, %{"Item" => %{"count" => %{"N" => "1"}}})

      {"https://email.eu-central-1.amazonaws.com/v2/email/outbound-emails", nil,
       %{
         "Destination" => %{"ToAddresses" => [@recipient]},
         "Content" => %{"Simple" => %{"Body" => %{"Text" => %{"Data" => "No bearer data"}}}}
       }} ->
        true = signed?(headers, "ses")
        response(:send, 200, %{"MessageId" => "synthetic"})
    end
  end

  defp signed?(headers, scope) do
    headers = Map.new(headers)

    String.contains?(headers["authorization"], "/eu-central-1/#{scope}/aws4_request") and
      headers["x-amz-security-token"] == "synthetic"
  end

  defp response(operation, status, body) do
    send(self(), {:operation, operation})
    {:ok, status, [], Jason.encode!(body)}
  end

  defp document(kid, byte) do
    now = System.system_time(:second)

    roots =
      ~w(magic_link_lookup_hmac_b64 storage_hmac_b64 session_cookie_root_b64 magic_link_confirm_cookie_root_b64 pow_challenge_secret_b64 pow_proof_cookie_root_b64)
      |> Enum.with_index(byte)
      |> Map.new(fn {key, value} -> {key, Base.encode64(:binary.copy(<<value>>, 32))} end)

    Map.merge(roots, %{
      "kid" => kid,
      "mint_until_unix" => now + 1_000,
      "verify_until_unix" => now + 3_000_000
    })
    |> Jason.encode!()
  end
end
