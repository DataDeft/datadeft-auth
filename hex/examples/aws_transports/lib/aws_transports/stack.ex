defmodule AwsTransports.Stack do
  @moduledoc false

  alias DatadeftAuth.AWS.{DynamoDB, SecretsManager, SES}
  alias DatadeftAuth.AWS.DynamoDB.{Keys, SignedClient}
  alias DatadeftAuth.MagicLink.Core.Token
  alias DatadeftAuth.MagicLink.Service.{Mail, Request}

  # The same signed AWS client backs all three adapters.
  def load(client, secret, table, sender, renderer) do
    with {:ok, keys} <- load_keys(client, secret),
         {:ok, store} <- repository(client, table, keys),
         {:ok, outbox} <- SES.new(client, sender, renderer) do
      {:ok, %{client: client, keys: keys, store: store, outbox: outbox, table: table}}
    end
  end

  defp load_keys(client, secret) do
    with {:ok, active} <- SecretsManager.reference(secret),
         {:ok, previous} <- SecretsManager.reference(secret, {:stage, "AWSPREVIOUS"}),
         {:ok, keys} <- SecretsManager.resolve_auth_secrets(client, active, previous) do
      {:ok, keys}
    else
      _ -> {:error, :secrets}
    end
  end

  defp repository(client, table, keys) do
    with {:ok, store} <-
           DynamoDB.new(table, keys.storage_hmac_key, {SignedClient, client}) do
      case keys.previous_storage_hmac_key do
        nil -> {:ok, store}
        previous -> DynamoDB.with_previous_storage_key(store, previous)
      end
    else
      _ -> {:error, :repository}
    end
  end

  # In an application, use these same components to issue a real auth request
  # with app-owned consent versions and mail rendering.
  def magic_link_request(stack, versions) do
    repository = {DynamoDB, stack.store}

    Request.new(stack.keys.lookup_hmac_key, versions, %{
      repository: repository,
      limiter: repository,
      outbox: {SES, stack.outbox},
      clock: fn -> {:ok, System.system_time(:second)} end
    })
  end

  # A fresh synthetic row exercises the real DynamoDB-backed limiter and signer.
  def counter(stack, run_id, now) do
    key = "transport-acceptance:" <> run_id

    with {:ok, :allowed} <-
           DynamoDB.check_lifetime_limit(stack.store, key, 1, now + 300, now),
         {:ok, item_key} <- Keys.lifetime_rate(key),
         {:ok, %{"Item" => %{"count" => %{"N" => "1"}}}} <-
           SignedClient.request(stack.client, "GetItem", %{
             "TableName" => stack.table,
             "Key" => item_key,
             "ConsistentRead" => true
           }) do
      :ok
    else
      _ -> {:error, :counter}
    end
  end

  # Mail's token is required for the typed outbox interface. The smoke-only
  # renderer omits it; there is no persisted auth challenge behind this email.
  def send_test_mail(stack, inbox, now) do
    with {:ok, token} <- Token.generate(fn size -> {:ok, :crypto.strong_rand_bytes(size)} end) do
      SES.enqueue_magic_link(stack.outbox, %Mail{
        email: inbox,
        token: token,
        expires_at_unix: now + 600,
        locale: "en"
      })
    end
  end
end
