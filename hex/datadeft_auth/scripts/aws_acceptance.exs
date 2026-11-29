# Maintainer-only live acceptance; run via mise, not as an ordinary unit test.
defmodule DatadeftAuth.AwsAcceptance do
  @moduledoc false
  alias DatadeftAuth.AWS.{AuthSecrets, Client, Credentials, DynamoDB, SecretsManager, SES}
  alias DatadeftAuth.AWS.DynamoDB.{Keys, SignedClient}
  alias DatadeftAuth.MagicLink.Core.{Email, Token}
  alias DatadeftAuth.MagicLink.Service.{Mail, SessionCookie, SessionId}

  @sandbox_ack "isolated-sandbox-only"
  @resource_prefix ~r/\Add-auth-acceptance-[A-Za-z0-9_-]{1,64}\z/
  @session_ages {86_400, 2_592_000}

  def run(args) do
    config = step("validate sandbox configuration and built-in HTTPS", &configuration/0)

    case args do
      ["--preflight"] -> IO.puts("Preflight only: no AWS requests made.")
      ["--live"] -> live(config)
      _ -> fail("expected --preflight or --live")
    end
  end

  defp configuration do
    table = System.get_env("DD_AUTH_AWS_TABLE", "")
    secret = System.get_env("DD_AUTH_AWS_SECRET", "")

    with @sandbox_ack <- System.get_env("DD_AUTH_AWS_SANDBOX"),
         true <- Regex.match?(@resource_prefix, table) and Regex.match?(@resource_prefix, secret),
         {:ok, _} <- credentials(),
         {:ok, from} <- Email.normalize(System.get_env("DD_AUTH_AWS_FROM", "")),
         {:ok, inbox} <- Email.normalize(System.get_env("DD_AUTH_AWS_INBOX", "")),
         {:ok, client} <- Client.new(System.get_env("AWS_REGION", ""), &credentials/0) do
      {:ok, %{client: client, table: table, secret: secret, from: from, inbox: inbox}}
    end
  end

  defp credentials do
    # Require an STS session token; never fall back to long-lived credentials.
    Credentials.new(
      System.get_env("AWS_ACCESS_KEY_ID"),
      System.get_env("AWS_SECRET_ACCESS_KEY"),
      System.get_env("AWS_SESSION_TOKEN", "")
    )
  end

  defp live(config) do
    run_id = random_hex(8)
    IO.puts("Acceptance run: " <> run_id)

    {old, rotated} =
      step("Secrets Manager AWSCURRENT and AWSPREVIOUS over signed regional HTTPS", fn ->
        load_rotation(config)
      end)

    step("previous session cookie verifies; only the active key mints", fn ->
      check_rotation(old, rotated)
    end)

    step("DynamoDB signed writes, consistent read, and shared limit after rotation", fn ->
      check_dynamo(config, old, rotated, run_id)
    end)

    step("SES accepted one synthetic message", fn -> send_mail(config, run_id) end)
    IO.puts("Awaiting inbox confirmation for subject: Datadeft auth sandbox smoke " <> run_id)
  end

  defp load_rotation(%{client: client, secret: name}) do
    with {:ok, active} <- SecretsManager.reference(name),
         {:ok, previous} <- SecretsManager.reference(name, {:stage, "AWSPREVIOUS"}),
         {:ok, docs} <- SecretsManager.fetch_auth_secret_documents(client, active, previous),
         old_json when is_binary(old_json) <- SecretsManager.previous_json(docs),
         {:ok, old} <- AuthSecrets.from_json(old_json),
         {:ok, rotated} <- SecretsManager.load(docs),
         %DatadeftAuth.AWS.StorageKey{} <- rotated.previous_storage_hmac_key do
      {:ok, {old, rotated}}
    end
  end

  defp check_rotation(old, rotated) do
    now = System.system_time(:second)
    old_ring = old.session_keyring
    new_ring = rotated.session_keyring

    with {:ok, id} <- SessionId.parse("sid-" <> random_hex(32)),
         {:ok, prior} <- SessionCookie.mint(old_ring, id, nil, now, now),
         {:ok, %SessionCookie{session_id: ^id}} <-
           SessionCookie.open(new_ring, prior, now, @session_ages),
         {:ok, fresh} <- SessionCookie.mint(new_ring, id, nil, now, now),
         {:ok, %SessionCookie{session_id: ^id}} <-
           SessionCookie.open(new_ring, fresh, now, @session_ages),
         {:error, :invalid_token} <- SessionCookie.open(old_ring, fresh, now, @session_ages) do
      :ok
    else
      _ -> {:error, :rotation}
    end
  end

  defp check_dynamo(config, old, rotated, run_id) do
    now = System.system_time(:second)
    expires = now + 300
    key = "acceptance:" <> run_id
    client = {SignedClient, config.client}

    with {:ok, before} <- DynamoDB.new(config.table, old.storage_hmac_key, client),
         {:ok, after_rotation} <- DynamoDB.new(config.table, rotated.storage_hmac_key, client),
         {:ok, after_rotation} <-
           DynamoDB.with_previous_storage_key(after_rotation, rotated.previous_storage_hmac_key),
         {:ok, :allowed} <- DynamoDB.check_lifetime_limit(before, key, 2, expires, now),
         {:ok, :allowed} <- DynamoDB.check_lifetime_limit(after_rotation, key, 2, expires, now),
         {:ok, :denied} <- DynamoDB.check_lifetime_limit(after_rotation, key, 2, expires, now),
         {:ok, item_key} <- Keys.lifetime_rate(key),
         {:ok, %{"Item" => %{"count" => %{"N" => "2"}}}} <-
           SignedClient.request(config.client, "GetItem", %{
             "TableName" => config.table,
             "Key" => item_key,
             "ConsistentRead" => true
           }) do
      :ok
    else
      _ -> {:error, :dynamodb}
    end
  end

  defp send_mail(%{client: client, from: from, inbox: inbox}, run_id) do
    now = System.system_time(:second)

    render = fn %Mail{email: ^inbox} ->
      {:ok,
       %SES.Rendered{
         to: Email.value(inbox),
         subject: "Datadeft auth sandbox smoke " <> run_id,
         text: "Synthetic acceptance message. No authentication link or customer data."
       }}
    end

    with {:ok, token} <- Token.generate(fn size -> {:ok, :crypto.strong_rand_bytes(size)} end),
         {:ok, outbox} <- SES.new(client, Email.value(from), render) do
      SES.enqueue_magic_link(outbox, %Mail{
        email: inbox,
        token: token,
        expires_at_unix: now + 600,
        locale: "en"
      })
    end
  end

  defp random_hex(bytes), do: Base.encode16(:crypto.strong_rand_bytes(bytes), case: :lower)

  defp step(label, fun) do
    result =
      try do
        fun.()
      rescue
        _ -> :error
      catch
        _, _ -> :error
      end

    case result do
      {:ok, value} ->
        IO.puts("PASS: " <> label)
        value

      :ok ->
        IO.puts("PASS: " <> label)

      _ ->
        fail(label)
    end
  end

  defp fail(label) do
    IO.puts(:stderr, "FAIL: " <> label)
    System.halt(1)
  end
end

DatadeftAuth.AwsAcceptance.run(System.argv())
