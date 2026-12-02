defmodule AwsTransports.FakeAws do
  # Synthetic AWS for the smoke tests: two secret stages, a conditional
  # counter and SES. Every request reports {:aws, operation} to the test.
  #
  # Options:
  #   previous: :document (default), :missing or :same as AWSCURRENT
  #   fail: an operation that answers HTTP 500
  #   lost_write: true makes UpdateItem answer 200 without counting

  @region "eu-central-1"
  @table "dd-auth-acceptance-table"
  @secret "dd-auth-acceptance-secret"
  @recipient "recipient@example.com"

  def env do
    %{
      "AWS_REGION" => @region,
      "DD_AUTH_AWS_SANDBOX" => "isolated-sandbox-only",
      "DD_AUTH_AWS_TABLE" => @table,
      "DD_AUTH_AWS_SECRET" => @secret,
      "DD_AUTH_AWS_FROM" => "sender@example.com",
      "DD_AUTH_AWS_INBOX" => @recipient
    }
  end

  # A real CredentialSource whose ECS endpoint answers with synthetic
  # temporary credentials (session token "synthetic"), or fails.
  def credential_source(name, result \\ :ok) do
    seams = [ecs_relative_uri: "/synthetic", http: ecs(result)]

    %{
      id: {DatadeftAuth.AWS.CredentialSource, name},
      start:
        {DatadeftAuth.AWS.CredentialSource, :start_link,
         [[name: name, source: :instance_role], seams]}
    }
  end

  # Smoke seam: start the synthetic source under the configured name.
  def start_credentials(result \\ :ok) do
    fn config ->
      ExUnit.Callbacks.stop_supervised({DatadeftAuth.AWS.CredentialSource, config.credentials})
      ExUnit.Callbacks.start_supervised(credential_source(config.credentials, result))
    end
  end

  defp ecs(:fail), do: fn _, _, _, _, _ -> {:ok, 500, [], ""} end

  defp ecs(:ok) do
    fn :get, "http://169.254.170.2/synthetic", [], "", _ ->
      expiration = DateTime.utc_now() |> DateTime.add(3_600) |> DateTime.to_iso8601()

      json(200, %{
        "AccessKeyId" => "synthetic",
        "SecretAccessKey" => "synthetic",
        "Token" => "synthetic",
        "Expiration" => expiration
      })
    end
  end

  def transport(opts \\ []) do
    test = self()
    {:ok, counts} = Agent.start_link(fn -> %{} end)

    fn url, headers, raw ->
      headers = Map.new(headers)
      {operation, reply} = route(url, headers["x-amz-target"], Jason.decode!(raw), counts, opts)
      send(test, {:aws, operation})

      cond do
        operation == :unexpected or not signed?(url, headers) -> {:ok, 400, [], "{}"}
        opts[:fail] == operation -> {:ok, 500, [], "{}"}
        true -> reply.()
      end
    end
  end

  defp route(
         "https://secretsmanager.eu-central-1.amazonaws.com/",
         "secretsmanager.GetSecretValue",
         %{"SecretId" => @secret, "VersionStage" => stage},
         _,
         opts
       ) do
    case {stage, Keyword.get(opts, :previous, :document)} do
      {"AWSCURRENT", _} ->
        {:current, fn -> secret("current", 1) end}

      {"AWSPREVIOUS", :document} ->
        {:previous, fn -> secret("previous", 12) end}

      {"AWSPREVIOUS", :same} ->
        {:previous, fn -> secret("current", 1) end}

      {"AWSPREVIOUS", :missing} ->
        {:previous, fn -> json(400, %{"__type" => "ResourceNotFoundException"}) end}
    end
  end

  defp route(
         "https://dynamodb.eu-central-1.amazonaws.com/",
         "DynamoDB_20120810.UpdateItem",
         %{
           "TableName" => @table,
           "Key" => key,
           "ExpressionAttributeValues" => %{":limit" => %{"N" => limit}}
         },
         counts,
         opts
       ) do
    {:update,
     fn ->
       count = Agent.get(counts, &Map.get(&1, key, 0))

       cond do
         count >= String.to_integer(limit) ->
           json(400, %{"__type" => "ConditionalCheckFailedException"})

         opts[:lost_write] ->
           json(200, %{})

         true ->
           Agent.update(counts, &Map.put(&1, key, count + 1))
           json(200, %{})
       end
     end}
  end

  defp route(
         "https://dynamodb.eu-central-1.amazonaws.com/",
         "DynamoDB_20120810.GetItem",
         %{"TableName" => @table, "Key" => key, "ConsistentRead" => true},
         counts,
         _
       ) do
    {:get,
     fn ->
       count = Agent.get(counts, &Map.get(&1, key, 0))
       json(200, %{"Item" => %{"count" => %{"N" => Integer.to_string(count)}}})
     end}
  end

  defp route(
         "https://email.eu-central-1.amazonaws.com/v2/email/outbound-emails",
         nil,
         %{"Destination" => %{"ToAddresses" => [@recipient]}},
         _,
         _
       ),
       do: {:send, fn -> json(200, %{"MessageId" => "synthetic"}) end}

  defp route(_, _, _, _, _), do: {:unexpected, nil}

  defp signed?(url, headers) do
    [_, service] = Regex.run(~r{\Ahttps://([a-z]+)\.}, url)
    service = if service == "email", do: "ses", else: service

    String.contains?(headers["authorization"] || "", "/#{@region}/#{service}/aws4_request") and
      headers["x-amz-security-token"] == "synthetic"
  end

  defp secret(kid, byte), do: json(200, %{"SecretString" => document(kid, byte)})

  defp json(status, body), do: {:ok, status, [], Jason.encode!(body)}

  def document(kid, byte) do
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
