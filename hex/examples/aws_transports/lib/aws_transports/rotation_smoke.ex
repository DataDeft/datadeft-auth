defmodule AwsTransports.RotationSmoke do
  @moduledoc false

  # Live key-rotation acceptance (spec/compatibility/LIVE-AWS.md). It uses the
  # package's built-in HTTPS client without a transport override. The `:client`
  # and `:credentials` seams are for tests only.

  alias AwsTransports.Sandbox
  alias DatadeftAuth.AWS.{AuthSecrets, Client, DynamoDB, SecretsManager, SES, StorageKey}
  alias DatadeftAuth.AWS.DynamoDB.{Keys, SignedClient}
  alias DatadeftAuth.MagicLink.Service.{SessionCookie, SessionId}

  @session_ages {86_400, 2_592_000}

  def run(args, env, seams \\ [])

  def run([flag | credential_args], env, seams) when flag in ["--preflight", "--live"] do
    client = Keyword.get(seams, :client, &Client.new/2)

    with {:ok, config} <-
           Sandbox.step("validate sandbox configuration and built-in HTTPS", fn ->
             configure(env, credential_args, client)
           end) do
      if flag == "--live", do: live(config, seams), else: Sandbox.preflight()
    end
  end

  def run(_, _, _),
    do: Sandbox.fail("expected --preflight or --live, then --sso-profile NAME or --instance-role")

  defp configure(env, credential_args, client) do
    with {:ok, config} <- Sandbox.config(env, credential_args),
         {:ok, aws} <- client.(config.region, config.credentials) do
      {:ok, Map.put(config, :client, aws)}
    end
  end

  defp live(config, seams) do
    run_id = Sandbox.run_id()
    subject = "Datadeft auth sandbox smoke " <> run_id
    IO.puts("Acceptance run: " <> run_id)

    with {:ok, _} <-
           Sandbox.step("temporary credentials from the configured source", fn ->
             Sandbox.start_credentials(config, seams)
           end),
         {:ok, {old, rotated}} <-
           Sandbox.step(
             "Secrets Manager AWSCURRENT and AWSPREVIOUS over signed regional HTTPS",
             fn ->
               load_rotation(config)
             end
           ),
         {:ok, _} <-
           Sandbox.step("previous session cookie verifies; only the active key mints", fn ->
             check_rotation(old, rotated)
           end),
         {:ok, _} <-
           Sandbox.step(
             "DynamoDB signed writes, consistent read, and shared limit after rotation",
             fn ->
               check_dynamo(config, old, rotated, run_id)
             end
           ),
         {:ok, _} <-
           Sandbox.step("SES accepted one synthetic message", fn -> send_mail(config, subject) end) do
      IO.puts("Awaiting inbox confirmation for subject: " <> subject)
    end
  end

  defp load_rotation(%{client: client, secret: name}) do
    with {:ok, active} <- SecretsManager.reference(name),
         {:ok, previous} <- SecretsManager.reference(name, {:stage, "AWSPREVIOUS"}),
         {:ok, docs} <- SecretsManager.fetch_auth_secret_documents(client, active, previous),
         old_json when is_binary(old_json) <- SecretsManager.previous_json(docs),
         {:ok, old} <- AuthSecrets.from_json(old_json),
         {:ok, rotated} <- SecretsManager.load(docs),
         %StorageKey{} <- rotated.previous_storage_hmac_key do
      {:ok, {old, rotated}}
    end
  end

  defp check_rotation(old, rotated) do
    now = System.system_time(:second)
    old_ring = old.session_keyring
    new_ring = rotated.session_keyring

    with {:ok, id} <-
           SessionId.parse("sid-" <> Base.encode16(:crypto.strong_rand_bytes(32), case: :lower)),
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

  defp send_mail(config, subject) do
    text = "Synthetic acceptance message. No authentication link or customer data."

    with {:ok, outbox} <-
           SES.new(config.client, config.sender, Sandbox.renderer(config.inbox, subject, text)) do
      Sandbox.send_test_mail(outbox, config.inbox, System.system_time(:second))
    end
  end
end
